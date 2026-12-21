package main

import (
	"testing"
	"time"
)

func testHub() *Hub {
	return newHub(Config{
		HTTPAddr:      ":0",
		DataAddr:      ":0",
		RoomTTL:       720 * time.Hour,
		MaxRooms:      100,
		MaxFailPerPin: 3,
		Lockout:       10 * time.Minute,
	})
}

func TestCreateAndJoin(t *testing.T) {
	h := testHub()
	_, hostTok, err := h.CreateRoom("Flat 12", "123456")
	if err != nil {
		t.Fatalf("create: %v", err)
	}
	if hostTok == "" {
		t.Fatal("no host token")
	}
	// the name is looked up without regard to case
	_, guestTok, err := h.JoinRoom("flat 12", "123456")
	if err != nil {
		t.Fatalf("join: %v", err)
	}
	if guestTok == hostTok {
		t.Fatal("both devices got the same token")
	}
	if _, _, err := h.JoinRoom("Flat 12", "123456"); err == nil || err.Error() != "room_full" {
		t.Fatalf("third device was not refused: %v", err)
	}
}

func TestWrongPINLocksTheRoom(t *testing.T) {
	h := testHub()
	if _, _, err := h.CreateRoom("room", "123456"); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 3; i++ {
		if _, _, err := h.JoinRoom("room", "000000"); err == nil || err.Error() != "wrong_pin" {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	if _, _, err := h.JoinRoom("room", "123456"); err == nil || err.Error() != "locked" {
		t.Fatalf("room was not locked: %v", err)
	}
}

func TestPinAndNameRules(t *testing.T) {
	for _, pin := range []string{"", "12345", "1234567", "12345a", "12 34 56"} {
		if validPIN(pin) {
			t.Errorf("PIN %q should be refused", pin)
		}
	}
	if !validPIN("000000") {
		t.Error("000000 should be accepted")
	}
	if validRoomName("") || validRoomName("123456789012345678901") {
		t.Error("room name limits are wrong")
	}
	if !validRoomName("Flat 12 — kitchen") {
		t.Error("a normal room name should be accepted")
	}
}
