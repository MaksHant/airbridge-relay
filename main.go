// airbridge-relay is a self-hosted rendezvous and data relay for AirBridge.
//
// It does two things, and nothing else:
//
//  1. Rooms over HTTPS. A device creates a room (a name and a 6-digit PIN) and
//     gets a token; a second device joins it with the same name and PIN and gets
//     the second token.
//  2. A byte pipe over TCP. The two devices holding the two tokens of one room
//     connect to the data port, send their token, and the server copies bytes
//     between them until one of them hangs up.
//
// The pipe is opaque. AirBridge's own handshake (docs/protocol.md) runs inside
// it unchanged: both peers send a fresh P-256 key in `hello`, and the transcript
// covered by the HMACs in `auth` / `pair_ok` contains both of those keys. A relay
// that swapped them would fail that check instead of reading anything. After
// `ready`, every frame is AES-256-GCM ciphertext. So the server cannot see a
// clipboard, a file name or a screen, and it writes nothing down: no logs, no
// database, everything lives in memory and goes away when the room expires.
package main

import (
	"bufio"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	roomNameMaxLen = 20
	pinLen         = 6
	tokenBytes     = 32
	maxBodyBytes   = 4096
	dataHandshake  = 10 * time.Second
)

// Config holds everything an operator may want to change. All of it comes from
// the environment, so the container stays the same everywhere.
type Config struct {
	HTTPAddr      string
	DataAddr      string
	RoomTTL       time.Duration // a room nobody used for this long is forgotten
	MaxRooms      int
	MaxFailPerPin int // wrong PINs before the room locks
	Lockout       time.Duration
	Key           string // when set, every API call must carry it in X-Relay-Key
}

func envStr(key, def string) string {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		return v
	}
	return def
}

func envInt(key string, def int) int {
	if v := strings.TrimSpace(os.Getenv(key)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func loadConfig() Config {
	return Config{
		HTTPAddr:      envStr("HTTP_ADDR", ":8080"),
		DataAddr:      envStr("DATA_ADDR", ":9443"),
		RoomTTL:       time.Duration(envInt("ROOM_TTL_HOURS", 24*30)) * time.Hour,
		MaxRooms:      envInt("MAX_ROOMS", 5000),
		MaxFailPerPin: envInt("MAX_PIN_FAILS", 5),
		Lockout:       time.Duration(envInt("LOCKOUT_MINUTES", 10)) * time.Minute,
		Key:           envStr("RELAY_KEY", ""),
	}
}

type Room struct {
	Name       string
	Pin        string
	Tokens     map[string]string // role ("host" | "guest") -> token
	Created    time.Time
	LastActive time.Time
	Fails      int
	LockedTill time.Time
}

type tokenRef struct {
	roomKey string
	role    string
}

type Hub struct {
	cfg    Config
	mu     sync.Mutex
	rooms  map[string]*Room               // key: room name, lowercased
	tokens map[string]tokenRef            // token -> where it belongs
	wait   map[string]map[string]net.Conn // room key -> role -> waiting connection
}

func newHub(cfg Config) *Hub {
	return &Hub{
		cfg:    cfg,
		rooms:  map[string]*Room{},
		tokens: map[string]tokenRef{},
		wait:   map[string]map[string]net.Conn{},
	}
}

func newToken() (string, error) {
	b := make([]byte, tokenBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func validRoomName(s string) bool {
	if s == "" || len([]rune(s)) > roomNameMaxLen {
		return false
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return false
		}
	}
	return true
}

func validPIN(s string) bool {
	if len(s) != pinLen {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// sweepLocked forgets rooms that fell out of use. Called with the lock held.
func (h *Hub) sweepLocked(now time.Time) {
	for key, r := range h.rooms {
		if now.Sub(r.LastActive) <= h.cfg.RoomTTL {
			continue
		}
		for _, tok := range r.Tokens {
			delete(h.tokens, tok)
		}
		for _, c := range h.wait[key] {
			_ = c.Close()
		}
		delete(h.wait, key)
		delete(h.rooms, key)
	}
}

func (h *Hub) Sweep() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sweepLocked(time.Now())
}

func (h *Hub) RoomCount() int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return len(h.rooms)
}

// CreateRoom opens a room. The device that calls this is the host: it runs the
// AirBridge WebSocket server inside the pipe, as it already does on the LAN.
func (h *Hub) CreateRoom(name, pin string) (*Room, string, error) {
	if !validRoomName(name) {
		return nil, "", errors.New("bad_room_name")
	}
	if !validPIN(pin) {
		return nil, "", errors.New("bad_pin")
	}
	tok, err := newToken()
	if err != nil {
		return nil, "", err
	}
	key := strings.ToLower(name)
	now := time.Now()

	h.mu.Lock()
	defer h.mu.Unlock()
	h.sweepLocked(now)
	if len(h.rooms) >= h.cfg.MaxRooms {
		return nil, "", errors.New("busy")
	}
	if _, exists := h.rooms[key]; exists {
		return nil, "", errors.New("room_exists")
	}
	r := &Room{
		Name:       name,
		Pin:        pin,
		Tokens:     map[string]string{"host": tok},
		Created:    now,
		LastActive: now,
	}
	h.rooms[key] = r
	h.tokens[tok] = tokenRef{roomKey: key, role: "host"}
	return r, tok, nil
}

// JoinRoom is the second device. It becomes the guest: the AirBridge client, the
// one that dials. Wrong PINs add up and lock the room for a while, so a 6-digit
// PIN cannot be guessed online.
func (h *Hub) JoinRoom(name, pin string) (*Room, string, error) {
	key := strings.ToLower(name)
	now := time.Now()

	h.mu.Lock()
	defer h.mu.Unlock()
	h.sweepLocked(now)

	r, ok := h.rooms[key]
	if !ok {
		return nil, "", errors.New("no_such_room")
	}
	if now.Before(r.LockedTill) {
		return nil, "", errors.New("locked")
	}
	if subtle.ConstantTimeCompare([]byte(r.Pin), []byte(pin)) != 1 {
		r.Fails++
		if r.Fails >= h.cfg.MaxFailPerPin {
			r.Fails = 0
			r.LockedTill = now.Add(h.cfg.Lockout)
		}
		return nil, "", errors.New("wrong_pin")
	}
	if _, taken := r.Tokens["guest"]; taken {
		return nil, "", errors.New("room_full")
	}
	tok, err := newToken()
	if err != nil {
		return nil, "", err
	}
	r.Tokens["guest"] = tok
	r.LastActive = now
	h.tokens[tok] = tokenRef{roomKey: key, role: "guest"}
	return r, tok, nil
}

// Here is a device saying "I am online at this id": a room keyed by the device id, with no PIN,
// so a peer that already knows that id can reach it through the relay. Announcing again replaces
// the device's own room, so a restarted app is never locked out by its own old session.
func (h *Hub) Here(id string) (string, error) {
	if len(id) < 16 {
		return "", errors.New("no_such_room")
	}
	key := "id:" + strings.ToLower(id)
	tok, err := newToken()
	if err != nil {
		return "", err
	}
	now := time.Now()
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sweepLocked(now)
	if old, ok := h.rooms[key]; ok {
		for _, t := range old.Tokens {
			delete(h.tokens, t)
		}
		for _, c := range h.wait[key] {
			_ = c.Close()
		}
		delete(h.wait, key)
		delete(h.rooms, key)
	}
	r := &Room{Name: key, Pin: "-", Tokens: map[string]string{"host": tok}, Created: now, LastActive: now}
	h.rooms[key] = r
	h.tokens[tok] = tokenRef{roomKey: key, role: "host"}
	return tok, nil
}

// Find hands a peer the second token of a device that announced itself with Here.
func (h *Hub) Find(id string) (string, error) {
	key := "id:" + strings.ToLower(id)
	now := time.Now()
	tok, err := newToken()
	if err != nil {
		return "", err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.sweepLocked(now)
	r, ok := h.rooms[key]
	if !ok {
		return "", errors.New("no_such_room")
	}
	if old, taken := r.Tokens["guest"]; taken {
		delete(h.tokens, old)
		for _, c := range h.wait[key] {
			_ = c.Close()
		}
		delete(h.wait, key)
	}
	r.Tokens["guest"] = tok
	r.LastActive = now
	h.tokens[tok] = tokenRef{roomKey: key, role: "guest"}
	return tok, nil
}

// ----------------------------------------------------------------- data pipe

func (h *Hub) ServeData(l net.Listener) error {
	for {
		c, err := l.Accept()
		if err != nil {
			return err
		}
		go h.handleData(c)
	}
}

// bufrConn replays the bytes already read into the buffer, so nothing sent right
// after the token line is lost.
type bufrConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufrConn) Read(p []byte) (int, error) { return b.r.Read(p) }

// handleData is the whole of the data port. It is on the open internet, so most
// connections here are port scanners that never say `ABR1 <token>`: they are
// dropped in silence, and only the two devices that really meet in a room are
// worth a line in the log.
func (h *Hub) handleData(c net.Conn) {
	bc := &bufrConn{Conn: c, r: bufio.NewReaderSize(c, 16*1024)}

	_ = c.SetReadDeadline(time.Now().Add(dataHandshake))
	line, err := bc.r.ReadString('\n')
	if err != nil {
		_ = c.Close()
		return
	}
	_ = c.SetReadDeadline(time.Time{})

	// The only thing a device says on this port: "ABR1 <token>".
	parts := strings.Fields(strings.TrimRight(line, "\r\n"))
	if len(parts) != 2 || parts[0] != "ABR1" {
		_ = c.Close()
		return
	}

	key, role, ok := h.lookup(parts[1])
	if !ok {
		_ = c.Close() // a token nobody handed out: not worth a line either
		return
	}
	peer := h.waitPeer(key, role, bc)
	if peer == nil {
		log.Printf("data: %s connected from %s, waiting for its peer", role, c.RemoteAddr())
		return // first of the pair, now waiting
	}
	log.Printf("data: paired %s (%s) with its peer (%s)", role, c.RemoteAddr(), peer.RemoteAddr())
	pipe(bc, peer)
}

func (h *Hub) lookup(token string) (string, string, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	// Tokens are 256 random bits, so a map lookup cannot be timed usefully.
	ref, ok := h.tokens[token]
	if !ok {
		return "", "", false
	}
	if _, alive := h.rooms[ref.roomKey]; !alive {
		return "", "", false
	}
	return ref.roomKey, ref.role, true
}

// waitPeer parks a connection until the peer of the same room turns up, and then
// hands that peer back so the two can be copied into each other.
func (h *Hub) waitPeer(key, role string, c net.Conn) net.Conn {
	h.mu.Lock()
	defer h.mu.Unlock()

	r := h.rooms[key]
	if r == nil {
		_ = c.Close()
		return nil
	}
	r.LastActive = time.Now()

	w := h.wait[key]
	if w == nil {
		w = map[string]net.Conn{}
		h.wait[key] = w
	}
	other := "guest"
	if role == "guest" {
		other = "host"
	}
	if p, ok := w[other]; ok {
		delete(w, other)
		if mine, ok := w[role]; ok {
			_ = mine.Close()
			delete(w, role)
		}
		return p
	}
	if old, ok := w[role]; ok {
		_ = old.Close() // the device reconnected before its peer arrived
	}
	w[role] = c
	return nil
}

func pipe(a, b net.Conn) {
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(a, b); done <- struct{}{} }()
	go func() { _, _ = io.Copy(b, a); done <- struct{}{} }()
	<-done
	_ = a.Close()
	_ = b.Close()
	<-done
}

// dataPort is the port the pipe listens on, so an app does not have to be told separately.
func (h *Hub) dataPort() int {
	_, p, err := net.SplitHostPort(h.cfg.DataAddr)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(p)
	return n
}

// ----------------------------------------------------------------------- API

type api struct{ hub *Hub }

var statusFor = map[string]int{
	"bad_room_name": http.StatusBadRequest,
	"bad_pin":       http.StatusBadRequest,
	"no_such_room":  http.StatusNotFound,
	"wrong_pin":     http.StatusForbidden,
	"locked":        http.StatusTooManyRequests,
	"room_exists":   http.StatusConflict,
	"room_full":     http.StatusConflict,
	"busy":          http.StatusServiceUnavailable,
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func fail(w http.ResponseWriter, err error) {
	code, ok := statusFor[err.Error()]
	if !ok {
		code = http.StatusInternalServerError
	}
	writeJSON(w, code, map[string]any{"error": err.Error()})
}

func decode(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	if err := json.NewDecoder(r.Body).Decode(v); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "bad_json"})
		return false
	}
	return true
}

func (a *api) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if key := a.hub.cfg.Key; key != "" {
		got := r.Header.Get("X-Relay-Key")
		if subtle.ConstantTimeCompare([]byte(got), []byte(key)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "bad_key"})
			return
		}
	}
	switch {
	case r.URL.Path == "/v1/health" && r.Method == http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rooms": a.hub.RoomCount()})

	case r.URL.Path == "/v1/rooms" && r.Method == http.MethodPost:
		var req struct{ Name, Pin string }
		if !decode(w, r, &req) {
			return
		}
		room, tok, err := a.hub.CreateRoom(req.Name, req.Pin)
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{
			"room":       room.Name,
			"role":       "host",
			"data_port":  a.hub.dataPort(),
			"token":      tok,
			"expires_in": int(a.hub.cfg.RoomTTL.Seconds()),
		})

	case strings.HasPrefix(r.URL.Path, "/v1/rooms/") &&
		strings.HasSuffix(r.URL.Path, "/join") &&
		r.Method == http.MethodPost:
		name := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/v1/rooms/"), "/join")
		var req struct{ Pin string }
		if !decode(w, r, &req) {
			return
		}
		room, tok, err := a.hub.JoinRoom(name, req.Pin)
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"room":  room.Name,
			"role":  "guest",
			"data_port": a.hub.dataPort(),
			"token": tok,
		})

	case r.URL.Path == "/v1/here" && r.Method == http.MethodPost:
		var req struct{ ID string }
		if !decode(w, r, &req) {
			return
		}
		tok, err := a.hub.Here(req.ID)
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, http.StatusCreated, map[string]any{"role": "host", "token": tok, "data_port": a.hub.dataPort()})

	case r.URL.Path == "/v1/find" && r.Method == http.MethodPost:
		var req struct{ ID string }
		if !decode(w, r, &req) {
			return
		}
		tok, err := a.hub.Find(req.ID)
		if err != nil {
			fail(w, err)
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"role": "guest", "token": tok, "data_port": a.hub.dataPort()})

	default:
		http.NotFound(w, r)
	}
}

func main() {
	cfg := loadConfig()
	hub := newHub(cfg)

	dl, err := net.Listen("tcp", cfg.DataAddr)
	if err != nil {
		log.Fatalf("data port: %v", err)
	}
	go func() {
		if err := hub.ServeData(dl); err != nil {
			log.Printf("data port stopped: %v", err)
		}
	}()

	// Rooms nobody used for a month are dropped without a restart.
	go func() {
		for range time.Tick(time.Hour) {
			hub.Sweep()
		}
	}()

	srv := &http.Server{
		Addr:              cfg.HTTPAddr,
		Handler:           &api{hub: hub},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       20 * time.Second,
		WriteTimeout:      20 * time.Second,
	}
	log.Printf("airbridge-relay: rooms on %s, pipe on %s, room lifetime %s",
		cfg.HTTPAddr, cfg.DataAddr, cfg.RoomTTL)
	if err := srv.ListenAndServe(); err != nil {
		log.Fatalf("rooms api: %v", err)
	}
}
