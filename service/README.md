# Matchmaking service

A small PHP 8 service that lets players find each other and set up a connection without port forwarding. It runs on standard web
hosting (PDO with SQLite or MySQL/MariaDB, the `sodium` extension), needs no daemon and is independent of the game server source.
The companion in `../companion` talks to it; the game channel itself is end-to-end encrypted, the service only sees tunnel traffic.

Every operator runs their own instance. The project does not run or recommend a public service.

## What it stores

| Data | Purpose | Retention |
|---|---|---|
| Account: handle, public signing key, created and last-seen time | identify a player by key, no password, no e-mail | deleted after 365 days without use (`account_idle_days`) or on `DELETE /v1/me` |
| Friends and blocks (account ids) | friend lists | with the account |
| Lobby: name, visibility, player count, game version | list and join games | removed 90 s after the last heartbeat, at the latest after 1 h |
| Invite code (HMAC hash only), join requests and the sealed host answer | join a lobby | at most 15 min, answer deleted when collected |
| Relay channel and queued messages (encrypted tunnel bytes) | connect players who cannot reach each other | channel ends 10 min after its last message; messages deleted when collected |
| Travel packages (encrypted), travel code hashes, lock state | character travel between servers | package removed on accept or cancel; finished transfers 30 days (no package) |
| Rate-limit counters | abuse protection | one day |

IP addresses are never stored. For rate limiting only a hash of the address together with the date is used, so it changes daily.
Game content is never readable by the service. Request nonces are kept for four minutes (replay protection).

## No open relay

The relay forwards bytes only between the two partners of an admitted join:

- a channel is created only by the host of a lobby, for a pending join request of that lobby;
- only the host and that one guest can read or write it, each in its own direction (`h2c`, `c2h`); anyone else gets `no_relay`;
- messages are limited in size (49 KB per request) and count (2000 pending per direction), and channels expire after 10 minutes of silence;
- every request is signed by an account key and the account must be registered.

## Rate limits

Counted per fixed window; the next request over the limit is answered with HTTP 429 and error `rate_limited`.
Defined in `RATE_LIMITS` in `src/app.php`, tested in `tests/service_test.php`.

| Bucket | Limit | Counted per |
|---|---|---|
| all requests except the relay | 240 per minute | account key |
| relay requests | 3000 per minute | account key |
| registrations | 5 per hour | address (daily hash) |
| friend requests | 20 per day | account |
| lobbies created | 30 per hour | account |
| invite codes created | 60 per hour | account |
| join attempts | 10 per minute | account |
| join attempts | 30 per minute | address |
| travel codes created | 30 per hour | account |
| travel code redemptions | 10 per minute | account |
| travel code redemptions | 30 per minute | address |
| travel offers | 20 per hour | account |

Behind a reverse proxy make sure `REMOTE_ADDR` is the client address, otherwise all players share one address bucket.

## Protocol

Requests carry `X-M2MP-Key`, `X-M2MP-Time`, `X-M2MP-Nonce` and `X-M2MP-Sig` (Ed25519 over `M2MP-V1`, method, path, time, nonce and body hash);
responses are signed with the service key. The identifiers `M2MP-V1`, `X-M2MP-Sig` and the default `game_version` `m2mp-1` are the
names of this protocol and stay unchanged. Details are in the header of `src/app.php`.

## Run locally

```
tools/start-local.sh [port] [data-folder]
```

Starts the service on 127.0.0.1 with SQLite, creates the service key and prints `service_url=` and `service_key=` (the public key
that companions pin). It uses a local Docker image (default `dev-php:latest`; any PHP 8 image with `sodium` and `pdo_sqlite` via `M2PLAY_PHP_IMAGE`)
or a local `php` binary. Nothing is downloaded.

Tests: `php tests/service_test.php`. The clock of the service is injectable (`$GLOBALS['m2play_clock']`), so tests do not wait.
`../tests/run_all.sh` runs them together with the companion tests, which start a local service and two companions (host and guest).

## Deployment

1. Copy `src/`, `public/index.php`, `config.example.php` and `tools/keygen.php` to the server. Only `public/` may be web-accessible; point all requests to `index.php`
   (`FallbackResource` or a rewrite rule). Keep `src/`, the data folder and `config.php` outside the web root.
2. Copy `config.example.php` to `config.php`, set database, `public_url` and `require_https` (serve only over HTTPS).
3. Create the tables: SQLite with `'auto_schema' => true`, or for MySQL/MariaDB run `src/schema.mysql.sql.txt` once.
4. Run `php tools/keygen.php <data-folder>`; it creates the service key and pepper and prints the public key. Publish the public key
   (or its fingerprint) so that players can pin it in their companion.
5. Point `M2PLAY_SERVICE_CONFIG` at your config file, or place it as `private/config.php` / `config.php` next to `src/`.
6. Publish a privacy notice: start from `docs/privacy-notice-template.md`.

`handle_request()` accepts an optional hook `fn(string $method, string $path): bool` that is called first; use it to serve your own
pages (start page, status) next to the API. The service itself serves only the API and a static invite page at `/join`.

To move the service, set `moved_to` in the old instance; it then answers every call with a notice signed by the same service key.

## Responsibility

Whoever runs an instance is responsible for it: privacy notice, retention, access to the server and legal requirements in their
country. See `../SECURITY.md` for reporting problems.
