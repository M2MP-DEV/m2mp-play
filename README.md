# M2MP – Play Together

Join a friend's world without port forwarding: an invitation service, a companion program and a secure channel, for Metin2-style servers and clients. This project is not affiliated with or endorsed by the owners of Metin2.

## Contents

| Folder | What it is |
|---|---|
| `service/` | Invitation and relay service (PHP 8, SQLite or MySQL): invite codes, friend lists, signed messages, rate limits, no open relay |
| `companion/` | Program next to the game client (Python 3): registers with the service, opens the tunnel, starts and stops hosting |
| `secure/` | Secure channel (Noise NX, X25519, ChaCha20-Poly1305) as a C++ library with a C API and a Python wrapper |
| `server/` | `m2play-admit`: creates and locks guest accounts through `stackctl`, any program or a Docker container |
| `client/` | Optional in-game windows behind a small host interface (`m2play_host.py`) |
| `docs/` | Guides, starting with `integrate-play-together.md` |
| `examples/` | Admit program example; the companion as a service on Linux, macOS and Windows (`examples/service`) |
| `tests/` | `run_all.sh` runs every test that needs no game source |

## Status

Version 0.1.0 (pre-release). Play Together works without changes to the game engine: the client connects to
127.0.0.1 and the companion carries the traffic. The in-game windows and the three optional engine hooks are described in
`docs/integrate-play-together.md`.

## Related project

M2MP – Native MultiOS (repository `m2mp-native-multios`, upcoming under [M2MP-DEV](https://github.com/M2MP-DEV)) provides
the server tooling that Play Together builds on. The first working component of that project is `stackctl`.

## Licence

MIT, see `LICENSE`. Third-party notices are in `NOTICE`.
