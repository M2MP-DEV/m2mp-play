# companion

The Play Together companion: Python 3, standard library only. libsodium is loaded through ctypes (set `M2PLAY_LIBSODIUM` to the library path if it is not found). It runs beside the game server (host) and beside the game client (guest) and needs no change in the game's source.

| File | Purpose |
|---|---|
| `m2play_companion.py` | The program: `setup`, `register`, `run`, plus `friend`, `lobbies`, `join`, `fingerprint` for tests and scripts. |
| `m2play_net.py` | Connection ways: tunnel host and guest, relay link, port mapping, LAN search. |
| `m2play_qr.py` | QR code of the invite link, no dependencies. |
| `online-service.cfg.example` | Default address and public key of the matchmaking service. Copy to `online-service.cfg`. |
| `tests/` | Tests; the parts that need the service are skipped when it is absent. `test_tunnel_secure.py` needs only the built secure library. |

## Roles, one command each

Both roles first point the companion at a matchmaking service that you or someone else operates (there is no default service):

```bash
python3 companion/m2play_companion.py setup --data-dir <dir> --service-url <service URL> --service-key <64 hex>
python3 companion/m2play_companion.py register --data-dir <dir> <handle>
```

Host, next to the game server:

```bash
python3 companion/m2play_companion.py run --data-dir <dir> --client-dir <client folder> \
    --admit cmd:<program> --address <host address> --auth-port 11000 --channel-port 13000 --fp <server key fingerprint>
```

Guest, next to the game client:

```bash
python3 companion/m2play_companion.py run --data-dir <dir> --client-dir <client folder>
```

Hosting starts and stops through the file interface (`online/request.cfg` from the client, `online/state.cfg` back); for tests the commands `join --code <code or link>` and `friend` do the same from a shell. `M2PLAY_DEBUG=1` logs the connection steps to stderr.

## The four connection paths

The guest's game client always connects to `127.0.0.1`; the guest's companion carries the connection to the host and tries, in this order:

1. home network (LAN search, UDP 11901);
2. IPv6 directly;
3. IPv4 with automatic port mapping at the host's router (PCP, NAT-PMP, UPnP-IGD);
4. relay through the matchmaking service over HTTPS.

The host opens one tunnel port (11900/TCP) in front of the game's auth and channel ports; the tunnel checks a per-guest secret before it forwards anything, and only auth and channel ports pass.

## Encrypted tunnel

Every tunnel connection between the guest's and the host's companion is encrypted end to end with Noise NX (`../secure`, loaded through ctypes), whatever game protocol runs inside. This holds for all four paths, so a game that sends plaintext needs no change.

`hooks.tunnel_security` sets how strict the companion is:

| Value | Behaviour |
|---|---|
| `require` (default) | Encrypted or no connection. A host without the secure library cannot host, a guest refuses a host that offers no key, and two `require` peers never fall back to plaintext. |
| `prefer` | Encrypts when both sides support it, otherwise uses the plain tunnel. For programs whose game traffic is already encrypted and which must keep working with older companions. The state file shows the mode in use (`tunnel_security`). |
| `off` | Plain tunnel only, for local tests (`--insecure-lan`). |

- **Host key.** The host companion has a static X25519 key, created on first hosting and stored owner-only in `<data-dir>/tunnel.key` (the secret as hex). Delete the file to rotate the key.
- **Pin.** The public key is part of the signed join answer (`tunnel.key`) that only the joining guest can read. That answer is authenticated by the host's service key, which an invite link already pins (`/join#<code>.<pin>`), so no new invite field is needed. The guest pins the tunnel key for every connection; a different key closes the connection (no fallback to another path).
- **Per connection.** For each local TCP connection the guest opens a tunnel connection, passes the secret check, then runs the handshake as initiator; the host answers as responder, decrypts and forwards to `127.0.0.1:<game port>`. On the relay path the same handshake runs inside the relay stream. Frames carry at most 16 KB; a frame that fails verification, a wrong key or a plaintext client closes the connection. Sending blocks while the other side is slow (the relay path queues at most 128 frames per link).
- **What the relay sees.** The service sees the connection numbers, the target port of each new connection, the sizes and timing of the frames, and ciphertext. It does not see game data, and it cannot read or change it undetected. A passive observer of the direct path sees the same, plus the tunnel's cleartext access check (random numbers, guest id, target port, HMAC).
- **Not covered.** The channel has no close frame: a connection cut off by a third party looks like a normal close.
- **Missing library.** If the secure library cannot be loaded, hosting and joining fail with a message (`M2PLAY_SECURE_LIB` names the file; build with cmake from `../secure`). There is no silent plaintext.
- **Old hosts.** A join answer without a tunnel key (an older host) is refused with a clear message. A host with the new version does not accept plaintext guests.
- **`--insecure-lan`.** For local tests only: host and guest use plain tunnel connections, without key and without the secure library. Both sides need it. Never use it on a network you do not control.

The engine's own encrypted channel (M2MP) stays as it is; with both active the game traffic is simply encrypted twice.

## Admit contract

The companion never reads or writes the game's database. A host has to give it a program that creates and locks guest accounts: `--admit cmd:<program>`, called as `<program> admit <login>` (password on stdin) and `<program> revoke <login>`. Details and an example: [`../docs/admit-contract.md`](../docs/admit-contract.md). `--admit test` hands out logins without creating accounts.

## Embedding

The module has one object, `hooks`, that an embedding program replaces to add behaviour without forking the code:

| Hook | Purpose |
|---|---|
| `known_servers_file`, `default_player_name` | Names used in the client folder and for a nameless lobby. |
| `text(code)` | Text for a status or error code. The default is English; a host program maps the codes to its own languages. |
| `make_admitter(spec, data_dir)` | Return an `Admitter` subclass for extra `--admit` kinds. |
| `service_url(spec)`, `host_settings(spec)` | Service address and host limits (invite minutes, uses, guests) from another place, for example an admin panel. |
| `extensions(companion)` | Objects with `start()`, `tick(now)`, `handles(action)` and `request(action, req)`; they receive the client's requests the companion does not know. |
| `add_run_arguments(parser)` | Extra options for `run`. |

Protocol identifiers on the wire (`M2MP-V1`, `X-M2MP-Sig`, game version `m2mp-1`) are fixed so that existing services keep working.

