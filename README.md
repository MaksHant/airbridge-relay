# airbridge-relay

A small server that lets two AirBridge devices reach each other when they are not on the same network.
It is the self-hosted version of the idea in [issue #34](https://github.com/ShazanZaidii/AirBridge/issues/34):
a room with a name and a 6-digit PIN, typed in on both devices.

Nothing here is needed for what AirBridge already does on a local network. Turn it off and the app is exactly
what it was.

## What it does

1. **Rooms** over HTTPS. One device creates a room (name + 6-digit PIN) and gets a token; the other joins with
the same name and PIN and gets the second token.
2. **A byte pipe** over TCP. Both devices connect to the data port, say who they are with their token, and the
server copies bytes between them until one of them hangs up.

That is all of it. The server never dials out on its own.

## Why the operator cannot read anything

The AirBridge protocol runs inside the pipe exactly as it does on a local network: in `hello` both devices
send a fresh P-256 key, and the transcript the `auth` / `pair_ok` HMACs cover includes both of those keys, so
a relay that swapped one would fail the check instead of reading anything. After `ready` every frame is
AES-256-GCM ciphertext. The server sees the size and the timing of frames, and nothing else. It keeps no logs
and no database: rooms live in memory and expire.

## Running it

Only Docker is needed.

```bash
git clone https://github.com/MaksHant/airbridge-relay
cd airbridge-relay
cp .env.example .env
# edit .env: RELAY_DOMAIN (a name that points at this server) and ACME_EMAIL
# open two TCP ports for incoming connections: HTTPS_PORT and DATA_PORT
docker compose up -d --build
curl -s https://$RELAY_DOMAIN:$HTTPS_PORT/v1/health
```

The two public ports default to **8443** (rooms, HTTPS) and **9443** (the pipe). They are kept off 443 on
purpose, so the server can live next to a panel that already uses it.

## Trying the rooms API by hand

```bash
# one device creates a room
curl -s -X POST https://$RELAY_DOMAIN:$HTTPS_PORT/v1/rooms \\
  -H 'Content-Type: application/json' \\
  -d '{"name":"Flat 12","pin":"482913"}'

# the other one joins and gets the second token
curl -s -X POST https://$RELAY_DOMAIN:$HTTPS_PORT/v1/rooms/Flat%2012/join \\
  -H 'Content-Type: application/json' \\
  -d '{"pin":"482913"}'
```

Then, with both tokens:

```bash
# terminal A
printf 'ABR1 %s\\n' "$TOKEN_HOST" | nc $RELAY_DOMAIN $DATA_PORT
# terminal B
printf 'ABR1 %s\\n' "$TOKEN_GUEST" | nc $RELAY_DOMAIN $DATA_PORT
```

What you type in one terminal comes out of the other one. That is the whole pipe.

## Settings

All of it comes from the environment, so the same image runs anywhere.

| Variable | Default | Meaning |
|---|---|---|
| `HTTP_ADDR` | `:8080` | where the rooms API listens inside the container |
| `DATA_ADDR` | `:9443` | where the pipe listens |
| `ROOM_TTL_HOURS` | `720` | a room nobody used for this long is forgotten (30 days) |
| `MAX_ROOMS` | `5000` | above this a create answers `busy` |
| `MAX_PIN_FAILS` | `5` | wrong PINs before the room is locked |
| `LOCKOUT_MINUTES` | `10` | how long it stays locked |

## API

| Method | Path | Body | Answer |
|---|---|---|---|
| `GET` | `/v1/health` | | `{"ok":true,"rooms":N}` |
| `POST` | `/v1/rooms` | `{"name":"Flat 12","pin":"482913"}` | `201` `{"room","role":"host","token","expires_in"}` |
| `POST` | `/v1/rooms/{name}/join` | `{"pin":"482913"}` | `200` `{"room","role":"guest","token"}` |

Errors come as `{"error":"..."}`: `bad_room_name`, `bad_pin` (400), `wrong_pin` (403), `no_such_room` (404),
`room_exists`, `room_full` (409), `locked` (423), `busy` (503).

## Code

- `main.go` — the whole server: rooms, tokens, and the pipe. Go standard library only, no dependencies to
  download, so it builds offline and can be read in one sitting.
- `main_test.go` — the room rules: case-insensitive names, a third device refused, PIN lockout.
- `Dockerfile`, `docker-compose.yml`, `Caddyfile` — build, run, and a certificate.

```bash
go test ./...
```

## Licence

[GNU AGPL v3](LICENSE), the same as AirBridge.
