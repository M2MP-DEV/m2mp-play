<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 M2MP and contributors
//
// Matchmaking service: accounts that are only a key, friends, lobbies, invite
// codes, joining with an end-to-end encrypted host answer, a relay for
// players who cannot be reached directly, and character travel (travel codes,
// encrypted packages, lock state).
//
// Runs on plain PHP web space (PHP >= 8.0, PDO, sodium), no daemons. It never
// stores IP addresses or game content and is not an open relay (see README.md).
//
// Every request is signed with the Ed25519 key of the account:
//   X-M2MP-Key   base64 of the public key (32 bytes)
//   X-M2MP-Time  Unix time (seconds), at most 120 s of skew
//   X-M2MP-Nonce 32 hex characters, single use (replay protection)
//   X-M2MP-Sig   base64 of the signature over
//                "M2MP-V1\n<METHOD>\n<PATH>\n<TIME>\n<NONCE>\n<sha256-hex(body)>"
// Every response is signed with the service key (X-M2MP-Sig) over
//                "M2MP-R1\n<NONCE of the request>\n<sha256-hex(body)>"
declare(strict_types=1);

const M2MP_VERSION = '1';
const CLOCK_SKEW = 120;
const LOBBY_STALE = 90;          // a lobby without heartbeat disappears after 90 s
const JOIN_TTL = 120;            // a join request is valid for 2 minutes
const INVITE_TTL_MIN = 60;
const INVITE_TTL_MAX = 900;
const INVITE_TTL_DEFAULT = 600;
const MAX_BODY = 49152;          // the relay bundles up to ~40 KB, everything else stays small
const MAX_BODY_SMALL = 8192;
const RELAY_TTL = 600;           // a relay channel lives 10 minutes after its last message
const RELAY_MAX_PENDING = 2000;  // messages per direction that are not collected yet
const CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const VISIBILITIES = ['private', 'public', 'friends', 'invite'];

// Rate limits: bucket -> [requests, window in seconds]. Documented in README.md, tested in tests/service_test.php.
// Buckets keyed by account use the account key, "ip" buckets a daily-changing hash of the address.
const RATE_LIMITS = [
    'key'        => [240, 60],      // all requests of one account key except the relay
    'relay'      => [3000, 60],     // relay requests of one account key
    'register'   => [5, 3600],      // new accounts per address
    'friendreq'  => [20, 86400],    // friend requests per account
    'lobby'      => [30, 3600],     // lobbies created per account
    'invite'     => [60, 3600],     // invite codes created per account
    'join'       => [10, 60],       // join attempts per account
    'joinip'     => [30, 60],       // join attempts per address
    'tcode'      => [30, 3600],     // travel codes created per account
    'tredeem'    => [10, 60],       // travel code redemptions per account
    'tredeemip'  => [30, 60],       // travel code redemptions per address
    'toffer'     => [20, 3600],     // travel offers per account
];

// Clock of the service. Tests replace it: $GLOBALS['m2play_clock'] = fn(): int => ...
function now(): int {
    $c = $GLOBALS['m2play_clock'] ?? null;
    return $c === null ? time() : (int)$c();
}

final class ApiError extends Exception {
    public function __construct(public string $codeName, public int $status = 400) { parent::__construct($codeName); }
}

function cfg(): array {
    static $c = null;
    if ($c === null) {
        // Explicit file (M2PLAY_SERVICE_CONFIG), else private/config.php next to src/
        // (web space package, blocked from the web), else config.php next to src/.
        $file = getenv('M2PLAY_SERVICE_CONFIG') ?: '';
        if ($file === '') {
            foreach ([dirname(__DIR__) . '/private/config.php', dirname(__DIR__) . '/config.php'] as $f) {
                if (is_file($f)) { $file = $f; break; }
            }
        }
        if ($file === '' || !is_file($file)) throw new ApiError('not_configured', 503);
        if (function_exists('opcache_invalidate')) @opcache_invalidate($file, true);   // pick up edits at once
        $c = require $file;
    }
    return $c;
}

function db(): PDO {
    static $pdo = null;
    if ($pdo === null) {
        $c = cfg();
        $pdo = new PDO($c['db_dsn'], $c['db_user'] ?? null, $c['db_pass'] ?? null, [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
            PDO::ATTR_EMULATE_PREPARES => false,
        ]);
        if ($pdo->getAttribute(PDO::ATTR_DRIVER_NAME) === 'sqlite') {
            // busy_timeout first: switching to WAL takes a lock that parallel workers contend for at start-up
            $pdo->exec('PRAGMA busy_timeout=3000');
            $pdo->exec('PRAGMA journal_mode=WAL');
            if (!empty($c['auto_schema'])) {
                $pdo->exec(file_get_contents(__DIR__ . '/schema.sqlite.sql.txt'));
            }
        }
    }
    return $pdo;
}

function q(string $sql, array $args = []): PDOStatement {
    $st = db()->prepare($sql);
    $st->execute($args);
    return $st;
}

function one(string $sql, array $args = []): ?array {
    $r = q($sql, $args)->fetch();
    return $r === false ? null : $r;
}

function service_secret(): string {
    static $sk = null;
    if ($sk === null) {
        $hex = trim((string)@file_get_contents(cfg()['service_key_file']));
        if (strlen($hex) !== SODIUM_CRYPTO_SIGN_SECRETKEYBYTES * 2) throw new ApiError('not_configured', 503);
        $sk = sodium_hex2bin($hex);
    }
    return $sk;
}

function pepper(): string {
    static $p = null;
    if ($p === null) {
        $p = trim((string)@file_get_contents(cfg()['pepper_file']));
        if (strlen($p) < 32) throw new ApiError('not_configured', 503);
    }
    return $p;
}

// Move: the old service names the new address, signed with the same service
// key (the key moves along, the fingerprint stays). The companion accepts the
// address only with a valid signature.
function move_notice(): ?array {
    $url = rtrim(trim((string)(cfg()['moved_to'] ?? '')), '/');
    if ($url === '') return null;
    $issued = now();
    $sig = sodium_crypto_sign_detached("M2MP-MOVE1\n$url\n$issued", service_secret());
    return ['url' => $url, 'issued' => $issued, 'sig' => base64_encode($sig)];
}

function is_https(): bool {
    if (!empty($_SERVER['HTTPS']) && strtolower((string)$_SERVER['HTTPS']) !== 'off') return true;
    if ((int)($_SERVER['SERVER_PORT'] ?? 0) === 443) return true;
    return strtolower((string)($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')) === 'https';
}

function delete_account_data(string $id): void {
    q('DELETE FROM friend WHERE a = ? OR b = ?', [$id, $id]);
    q('DELETE FROM block WHERE owner = ? OR target = ?', [$id, $id]);
    q('DELETE FROM invite WHERE lobby_id IN (SELECT id FROM lobby WHERE owner = ?)', [$id]);
    q('DELETE FROM join_req WHERE guest = ? OR lobby_id IN (SELECT id FROM lobby WHERE owner = ?)', [$id, $id]);
    q('DELETE FROM relay_msg WHERE channel IN (SELECT id FROM relay_channel WHERE host = ? OR guest = ?)', [$id, $id]);
    q('DELETE FROM relay_channel WHERE host = ? OR guest = ?', [$id, $id]);
    q('DELETE FROM lobby WHERE owner = ?', [$id]);
    try { q('DELETE FROM transfer_code WHERE target = ? OR reserved_by = ?', [$id, $id]); } catch (PDOException $e) { /* no travel tables yet */ }
    q('DELETE FROM account WHERE id = ?', [$id]);
}

function rand_id(): string { return bin2hex(random_bytes(16)); }

// IP addresses are never stored, only a hash that changes daily, for rate limiting.
function ip_hash(): string {
    $ip = $_SERVER['REMOTE_ADDR'] ?? '';
    return hash_hmac('sha256', gmdate('Y-m-d', now()) . '|' . $ip, pepper());
}

// Counts one request in the named bucket of RATE_LIMITS; throws rate_limited (429) when the limit is used up.
function rate_limit(string $name, string $who): void {
    [$limit, $window] = RATE_LIMITS[$name];
    rate($name . '|' . $who, $limit, $window);
}

function rate(string $bucket, int $limit, int $window): void {
    $k = hash('sha256', $bucket);
    $now = now();
    $start = $now - ($now % $window);
    $row = one('SELECT window_start, n FROM rate WHERE k = ?', [$k]);
    if ($row === null) {
        try { q('INSERT INTO rate (k, window_start, n) VALUES (?, ?, 1)', [$k, $start]); return; }
        catch (PDOException $e) { $row = one('SELECT window_start, n FROM rate WHERE k = ?', [$k]); }
    }
    if ((int)$row['window_start'] !== $start) { q('UPDATE rate SET window_start = ?, n = 1 WHERE k = ?', [$start, $k]); return; }
    if ((int)$row['n'] >= $limit) throw new ApiError('rate_limited', 429);
    q('UPDATE rate SET n = n + 1 WHERE k = ?', [$k]);
}

function housekeeping(): void {
    if (random_int(0, 19) !== 0) return;   // every twentieth request cleans up
    $now = now();
    q('DELETE FROM nonce WHERE expires_at < ?', [$now]);
    q('DELETE FROM invite WHERE expires_at < ? OR uses_left <= 0', [$now]);
    q('DELETE FROM join_req WHERE expires_at < ?', [$now]);
    q('DELETE FROM lobby WHERE heartbeat_at < ?', [$now - 3600]);
    q('DELETE FROM rate WHERE window_start < ?', [$now - 86400]);
    q('DELETE FROM relay_msg WHERE channel IN (SELECT id FROM relay_channel WHERE expires_at < ?)', [$now]);
    q('DELETE FROM relay_channel WHERE expires_at < ?', [$now]);
    // Data minimisation: unused accounts expire (default 365 days)
    $idle = (int)(cfg()['account_idle_days'] ?? 365);
    if ($idle > 0) {
        foreach (q('SELECT id FROM account WHERE last_seen < ? LIMIT 20', [$now - $idle * 86400])->fetchAll() as $row) {
            delete_account_data((string)$row['id']);
        }
    }
}

// Request body; tests inject it with $GLOBALS['m2play_body'].
function request_body(int $limit): string {
    if (isset($GLOBALS['m2play_body'])) return substr((string)$GLOBALS['m2play_body'], 0, $limit + 1);
    return (string)file_get_contents('php://input', false, null, 0, $limit + 1);
}

// ---- Request check ---------------------------------------------------------

function header_value(string $name): string {
    $key = 'HTTP_' . strtoupper(str_replace('-', '_', $name));
    return (string)($_SERVER[$key] ?? '');
}

/** @return array{pub:string,nonce:string,account:?array} */
function verify_request(string $method, string $path, string $body): array {
    $pubB64 = header_value('X-M2MP-Key');
    $time = header_value('X-M2MP-Time');
    $nonce = header_value('X-M2MP-Nonce');
    $sigB64 = header_value('X-M2MP-Sig');
    if (!preg_match('/^[0-9a-f]{32}$/', $nonce) || !ctype_digit($time)) throw new ApiError('bad_signature', 401);
    $pub = base64_decode($pubB64, true);
    $sig = base64_decode($sigB64, true);
    if ($pub === false || strlen($pub) !== 32 || $sig === false || strlen($sig) !== 64) throw new ApiError('bad_signature', 401);
    if (abs(now() - (int)$time) > CLOCK_SKEW) throw new ApiError('clock_skew', 401);
    $msg = "M2MP-V1\n$method\n$path\n$time\n$nonce\n" . hash('sha256', $body);
    if (!sodium_crypto_sign_verify_detached($sig, $msg, $pub)) throw new ApiError('bad_signature', 401);
    $pubHex = bin2hex($pub);
    try { q('INSERT INTO nonce (k, expires_at) VALUES (?, ?)', [hash('sha256', $pubHex . $nonce), now() + 2 * CLOCK_SKEW]); }
    catch (PDOException $e) { throw new ApiError('replay', 401); }
    $acc = one('SELECT * FROM account WHERE pub_sign = ?', [$pubHex]);
    return ['pub' => $pubHex, 'nonce' => $nonce, 'account' => $acc];
}

function respond(int $status, array $payload, string $nonce): void {
    $body = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    $sig = '';
    try { $sig = base64_encode(sodium_crypto_sign_detached("M2MP-R1\n$nonce\n" . hash('sha256', $body), service_secret())); }
    catch (Throwable $e) { /* without a key there is no signature; the client refuses */ }
    header_remove('X-Powered-By');
    http_response_code($status);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store');
    header('X-Content-Type-Options: nosniff');
    if ($sig !== '') header('X-M2MP-Sig: ' . $sig);
    echo $body;
}

// ---- Helpers ----------------------------------------------------------------

function need_account(array $ctx): array {
    if ($ctx['account'] === null) throw new ApiError('not_registered', 403);
    return $ctx['account'];
}

function str_field(array $in, string $k, int $max, string $pattern = ''): string {
    $v = $in[$k] ?? '';
    if (!is_string($v) || $v === '' || strlen($v) > $max) throw new ApiError("bad_$k");
    if ($pattern !== '' && !preg_match($pattern, $v)) throw new ApiError("bad_$k");
    return $v;
}

function account_by_handle(string $handle): ?array {
    return one('SELECT * FROM account WHERE handle_lc = ?', [strtolower($handle)]);
}

function pair(string $x, string $y): array { return strcmp($x, $y) < 0 ? [$x, $y] : [$y, $x]; }

function is_friend(string $x, string $y): bool {
    [$a, $b] = pair($x, $y);
    return one("SELECT 1 AS f FROM friend WHERE a = ? AND b = ? AND state = 'accepted'", [$a, $b]) !== null;
}

function blocked(string $owner, string $target): bool {
    return one('SELECT 1 AS b FROM block WHERE owner = ? AND target = ?', [$owner, $target]) !== null;
}

function normalize_code(string $code): string {
    // Hyphens, spaces and case do not matter.
    return strtoupper((string)preg_replace('/[^A-Za-z0-9]/', '', $code));
}

function code_hash(string $norm): string { return hash_hmac('sha256', 'invite|' . $norm, pepper()); }

function new_code(): string {
    $s = '';
    for ($i = 0; $i < 10; $i++) $s .= CODE_ALPHABET[random_int(0, 31)];
    return substr($s, 0, 5) . '-' . substr($s, 5);
}

function live_lobby(string $id): ?array {
    return one('SELECT * FROM lobby WHERE id = ? AND heartbeat_at >= ?', [$id, now() - LOBBY_STALE]);
}

// ---- Endpoints -------------------------------------------------------------

function ep_info(array $ctx, array $in): array {
    return ['version' => M2MP_VERSION, 'service_key' => bin2hex(sodium_crypto_sign_publickey_from_secretkey(service_secret())),
            'public_url' => (string)(cfg()['public_url'] ?? ''), 'registered' => $ctx['account'] !== null];
}

function ep_register(array $ctx, array $in): array {
    rate_limit('register', ip_hash());
    if ($ctx['account'] !== null) return ['handle' => $ctx['account']['handle']];
    $handle = str_field($in, 'handle', 24, '/^[A-Za-z0-9_]{3,24}$/');
    if (account_by_handle($handle) !== null) throw new ApiError('handle_taken', 409);
    $now = now();
    q('INSERT INTO account (id, handle, handle_lc, pub_sign, created_at, last_seen) VALUES (?, ?, ?, ?, ?, ?)',
      [rand_id(), $handle, strtolower($handle), $ctx['pub'], $now, $now]);
    return ['handle' => $handle];
}

function ep_me(array $ctx, array $in): array {
    $a = need_account($ctx);
    return ['handle' => $a['handle'], 'created_at' => (int)$a['created_at']];
}

function ep_delete_me(array $ctx, array $in): array {
    $a = need_account($ctx);
    $id = $a['id'];
    db()->beginTransaction();
    delete_account_data($id);
    db()->commit();
    return ['deleted' => true];
}

function ep_friends(array $ctx, array $in): array {
    $me = need_account($ctx)['id'];
    $rows = q('SELECT f.state, f.requested_by, a.id, a.handle, a.pub_sign FROM friend f JOIN account a ON a.id = (CASE WHEN f.a = ? THEN f.b ELSE f.a END) WHERE f.a = ? OR f.b = ? ORDER BY a.handle_lc',
              [$me, $me, $me])->fetchAll();
    $out = [];
    foreach ($rows as $r) {
        $state = $r['state'] === 'accepted' ? 'friend' : ($r['requested_by'] === $me ? 'outgoing' : 'incoming');
        $item = ['handle' => $r['handle'], 'state' => $state];
        if ($state === 'friend') {
            $item['key'] = $r['pub_sign'];
            $l = one("SELECT id, name, visibility, players, max_players FROM lobby WHERE owner = ? AND visibility IN ('friends','public') AND heartbeat_at >= ?", [$r['id'], now() - LOBBY_STALE]);
            if ($l !== null && !blocked($r['id'], $me)) $item['lobby'] = $l;
        }
        $out[] = $item;
    }
    $blocks = q('SELECT a.handle FROM block b JOIN account a ON a.id = b.target WHERE b.owner = ?', [$me])->fetchAll(PDO::FETCH_COLUMN);
    return ['friends' => $out, 'blocked' => $blocks];
}

function ep_friend_request(array $ctx, array $in): array {
    $me = need_account($ctx)['id'];
    rate_limit('friendreq', $me);
    $other = account_by_handle(str_field($in, 'handle', 24));
    if ($other === null || $other['id'] === $me) throw new ApiError('unknown_handle', 404);
    // Whoever blocked me gets no request; I do not notice.
    if (blocked($other['id'], $me)) return ['state' => 'outgoing'];
    if (blocked($me, $other['id'])) throw new ApiError('you_blocked', 409);
    [$a, $b] = pair($me, $other['id']);
    $row = one('SELECT state, requested_by FROM friend WHERE a = ? AND b = ?', [$a, $b]);
    if ($row === null) {
        q("INSERT INTO friend (a, b, state, requested_by, created_at) VALUES (?, ?, 'pending', ?, ?)", [$a, $b, $me, now()]);
        return ['state' => 'outgoing'];
    }
    if ($row['state'] === 'pending' && $row['requested_by'] !== $me) {
        q("UPDATE friend SET state = 'accepted' WHERE a = ? AND b = ?", [$a, $b]);
        return ['state' => 'friend'];
    }
    return ['state' => $row['state'] === 'accepted' ? 'friend' : 'outgoing'];
}

function ep_friend_accept(array $ctx, array $in): array {
    $me = need_account($ctx)['id'];
    $other = account_by_handle(str_field($in, 'handle', 24));
    if ($other === null) throw new ApiError('unknown_handle', 404);
    [$a, $b] = pair($me, $other['id']);
    $st = q("UPDATE friend SET state = 'accepted' WHERE a = ? AND b = ? AND state = 'pending' AND requested_by <> ?", [$a, $b, $me]);
    if ($st->rowCount() !== 1) throw new ApiError('no_request', 404);
    return ['state' => 'friend'];
}

function ep_friend_remove(array $ctx, array $in): array {
    $me = need_account($ctx)['id'];
    $other = account_by_handle(str_field($in, 'handle', 24));
    if ($other !== null) { [$a, $b] = pair($me, $other['id']); q('DELETE FROM friend WHERE a = ? AND b = ?', [$a, $b]); }
    return ['state' => 'none'];
}

function ep_friend_block(array $ctx, array $in): array {
    $me = need_account($ctx)['id'];
    $other = account_by_handle(str_field($in, 'handle', 24));
    if ($other === null || $other['id'] === $me) throw new ApiError('unknown_handle', 404);
    [$a, $b] = pair($me, $other['id']);
    q('DELETE FROM friend WHERE a = ? AND b = ?', [$a, $b]);
    if (!blocked($me, $other['id'])) q('INSERT INTO block (owner, target, created_at) VALUES (?, ?, ?)', [$me, $other['id'], now()]);
    return ['state' => 'blocked'];
}

function ep_friend_unblock(array $ctx, array $in): array {
    $me = need_account($ctx)['id'];
    $other = account_by_handle(str_field($in, 'handle', 24));
    if ($other !== null) q('DELETE FROM block WHERE owner = ? AND target = ?', [$me, $other['id']]);
    return ['state' => 'none'];
}

function ep_lobby_create(array $ctx, array $in): array {
    $me = need_account($ctx)['id'];
    rate_limit('lobby', $me);
    $name = str_field($in, 'name', 32, '/^[\p{L}\p{N} _.\'-]{1,32}$/u');
    $vis = str_field($in, 'visibility', 8);
    if (!in_array($vis, VISIBILITIES, true)) throw new ApiError('bad_visibility');
    $max = (int)($in['max_players'] ?? 8);
    if ($max < 2 || $max > 50) throw new ApiError('bad_max_players');
    $ver = str_field($in, 'game_version', 32, '/^[A-Za-z0-9._-]+$/');
    $now = now();
    db()->beginTransaction();
    // An account hosts at most one lobby; a new one replaces the old one with its codes.
    foreach (q('SELECT id FROM lobby WHERE owner = ?', [$me])->fetchAll(PDO::FETCH_COLUMN) as $old) {
        q('DELETE FROM invite WHERE lobby_id = ?', [$old]);
        q('DELETE FROM join_req WHERE lobby_id = ?', [$old]);
    }
    q('DELETE FROM lobby WHERE owner = ?', [$me]);
    $id = rand_id();
    q('INSERT INTO lobby (id, owner, name, visibility, max_players, players, game_version, created_at, heartbeat_at) VALUES (?, ?, ?, ?, ?, 1, ?, ?, ?)',
      [$id, $me, $name, $vis, $max, $ver, $now, $now]);
    db()->commit();
    return ['lobby_id' => $id, 'heartbeat_every' => 30];
}

function own_lobby(string $me, string $id): array {
    $l = one('SELECT * FROM lobby WHERE id = ? AND owner = ?', [$id, $me]);
    if ($l === null) throw new ApiError('no_lobby', 404);
    return $l;
}

function ep_lobby_heartbeat(array $ctx, array $in, string $id): array {
    $me = need_account($ctx)['id'];
    own_lobby($me, $id);
    $players = max(1, min(50, (int)($in['players'] ?? 1)));
    q('UPDATE lobby SET heartbeat_at = ?, players = ? WHERE id = ?', [now(), $players, $id]);
    q('UPDATE account SET last_seen = ? WHERE id = ?', [now(), $me]);
    return ['ok' => true];
}

function ep_lobby_delete(array $ctx, array $in, string $id): array {
    $me = need_account($ctx)['id'];
    own_lobby($me, $id);
    q('DELETE FROM invite WHERE lobby_id = ?', [$id]);
    q('DELETE FROM join_req WHERE lobby_id = ?', [$id]);
    q('DELETE FROM relay_msg WHERE channel IN (SELECT id FROM relay_channel WHERE lobby_id = ?)', [$id]);
    q('DELETE FROM relay_channel WHERE lobby_id = ?', [$id]);
    q('DELETE FROM lobby WHERE id = ?', [$id]);
    return ['deleted' => true];
}

function ep_lobby_list(array $ctx, array $in): array {
    $me = need_account($ctx)['id'];
    $rows = q("SELECT l.id, l.owner, l.name, l.visibility, l.players, l.max_players, l.game_version, a.handle AS host FROM lobby l JOIN account a ON a.id = l.owner WHERE l.heartbeat_at >= ? AND l.visibility IN ('public','friends') ORDER BY l.created_at DESC LIMIT 200",
              [now() - LOBBY_STALE])->fetchAll();
    $out = [];
    foreach ($rows as $r) {
        if ($r['owner'] === $me || blocked($r['owner'], $me)) continue;
        if ($r['visibility'] === 'friends' && !is_friend($me, $r['owner'])) continue;
        unset($r['owner']);
        $r['players'] = (int)$r['players']; $r['max_players'] = (int)$r['max_players'];
        $out[] = $r;
        if (count($out) >= 50) break;
    }
    return ['lobbies' => $out];
}

function ep_invite_create(array $ctx, array $in): array {
    $me = need_account($ctx)['id'];
    rate_limit('invite', $me);
    $l = own_lobby($me, str_field($in, 'lobby_id', 32, '/^[0-9a-f]{32}$/'));
    $for = null;
    if (isset($in['for_handle']) && $in['for_handle'] !== '') {
        $acc = account_by_handle(str_field($in, 'for_handle', 24));
        if ($acc === null) throw new ApiError('unknown_handle', 404);
        $for = $acc['id'];
    }
    if ($l['visibility'] === 'private' && $for === null) throw new ApiError('private_needs_handle');
    $ttl = (int)($in['ttl'] ?? INVITE_TTL_DEFAULT);
    $ttl = max(INVITE_TTL_MIN, min(INVITE_TTL_MAX, $ttl));
    $uses = max(1, min(10, (int)($in['uses'] ?? 1)));
    $code = new_code();
    $exp = now() + $ttl;
    q('INSERT INTO invite (code_hash, lobby_id, for_account, uses_left, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?)',
      [code_hash(normalize_code($code)), $l['id'], $for, $uses, $exp, now()]);
    return ['code' => $code, 'expires_at' => $exp, 'uses' => $uses];
}

// Host withdraws a code before it expires: one code (the host still knows it)
// or every open code of the lobby. Only the lobby's owner can do it.
function ep_invite_revoke(array $ctx, array $in): array {
    $me = need_account($ctx)['id'];
    $l = own_lobby($me, str_field($in, 'lobby_id', 32, '/^[0-9a-f]{32}$/'));
    if (isset($in['code']) && $in['code'] !== '') {
        $norm = normalize_code(str_field($in, 'code', 16));
        $st = q('DELETE FROM invite WHERE code_hash = ? AND lobby_id = ?', [code_hash($norm), $l['id']]);
    } else {
        $st = q('DELETE FROM invite WHERE lobby_id = ?', [$l['id']]);
    }
    return ['revoked' => $st->rowCount()];
}

function ep_join(array $ctx, array $in): array {
    $me = need_account($ctx)['id'];
    rate_limit('join', $me);
    rate_limit('joinip', ip_hash());
    $box = str_field($in, 'box_pub', 64, '/^[0-9a-f]{64}$/');
    $via = '';
    $lobby = null;
    db()->beginTransaction();
    try {
        if (isset($in['code']) && $in['code'] !== '') {
            $norm = normalize_code(str_field($in, 'code', 16));
            if (strlen($norm) !== 10) throw new ApiError('bad_code', 404);
            $inv = one('SELECT * FROM invite WHERE code_hash = ? AND expires_at >= ? AND uses_left > 0', [code_hash($norm), now()]);
            if ($inv === null) throw new ApiError('bad_code', 404);   // wrong, expired and used up look the same
            if ($inv['for_account'] !== null && $inv['for_account'] !== $me) throw new ApiError('bad_code', 404);
            $lobby = live_lobby($inv['lobby_id']);
            if ($lobby === null) throw new ApiError('lobby_gone', 404);
            q('UPDATE invite SET uses_left = uses_left - 1 WHERE code_hash = ?', [$inv['code_hash']]);
            $via = 'code';
        } else {
            $lobby = live_lobby(str_field($in, 'lobby_id', 32, '/^[0-9a-f]{32}$/'));
            if ($lobby === null) throw new ApiError('lobby_gone', 404);
            if ($lobby['visibility'] === 'public') $via = 'public';
            elseif ($lobby['visibility'] === 'friends' && is_friend($me, $lobby['owner'])) $via = 'friend';
            else throw new ApiError('not_allowed', 403);
        }
        if ($lobby['owner'] === $me) throw new ApiError('own_lobby', 409);
        if (blocked($lobby['owner'], $me)) throw new ApiError('not_allowed', 403);
        if ((int)$lobby['players'] >= (int)$lobby['max_players']) throw new ApiError('lobby_full', 409);
        q("DELETE FROM join_req WHERE lobby_id = ? AND guest = ? AND state = 'pending'", [$lobby['id'], $me]);
        $rid = rand_id();
        q("INSERT INTO join_req (id, lobby_id, guest, guest_box, via, state, answer, created_at, expires_at) VALUES (?, ?, ?, ?, ?, 'pending', NULL, ?, ?)",
          [$rid, $lobby['id'], $me, $box, $via, now(), now() + JOIN_TTL]);
        db()->commit();
    } catch (Throwable $e) {
        if (db()->inTransaction()) db()->commit();   // used codes stay used (failed attempts count)
        throw $e;
    }
    $host = one('SELECT handle, pub_sign FROM account WHERE id = ?', [$lobby['owner']]);
    return ['request_id' => $rid, 'lobby_id' => $lobby['id'], 'lobby_name' => $lobby['name'], 'host' => $host['handle'], 'host_key' => $host['pub_sign'], 'expires_at' => now() + JOIN_TTL];
}

function ep_lobby_requests(array $ctx, array $in, string $id): array {
    $me = need_account($ctx)['id'];
    own_lobby($me, $id);
    $rows = q("SELECT r.id, r.guest_box, r.via, a.handle, a.pub_sign FROM join_req r JOIN account a ON a.id = r.guest WHERE r.lobby_id = ? AND r.state = 'pending' AND r.expires_at >= ? ORDER BY r.created_at",
              [$id, now()])->fetchAll();
    $out = [];
    foreach ($rows as $r) {
        $out[] = ['request_id' => $r['id'], 'guest' => $r['handle'], 'guest_key' => $r['pub_sign'], 'box_pub' => $r['guest_box'], 'via' => $r['via']];
    }
    return ['requests' => $out];
}

function ep_request_answer(array $ctx, array $in, string $rid): array {
    $me = need_account($ctx)['id'];
    $r = one("SELECT r.*, l.owner FROM join_req r JOIN lobby l ON l.id = r.lobby_id WHERE r.id = ? AND r.state = 'pending'", [$rid]);
    if ($r === null || $r['owner'] !== $me) throw new ApiError('no_request', 404);
    $accept = ($in['accept'] ?? false) === true;
    $sealed = null;
    if ($accept) {
        $sealed = str_field($in, 'sealed', 4096, '/^[A-Za-z0-9+\/=]+$/');
    }
    q('UPDATE join_req SET state = ?, answer = ?, expires_at = ? WHERE id = ?', [$accept ? 'accepted' : 'denied', $sealed, now() + JOIN_TTL, $rid]);
    return ['state' => $accept ? 'accepted' : 'denied'];
}

function ep_request_status(array $ctx, array $in, string $rid): array {
    $me = need_account($ctx)['id'];
    $r = one('SELECT * FROM join_req WHERE id = ? AND guest = ?', [$rid, $me]);
    if ($r === null || (int)$r['expires_at'] < now()) return ['state' => 'expired'];
    $out = ['state' => $r['state']];
    if ($r['state'] === 'accepted') {
        $out['sealed'] = $r['answer'];
        // Once collected, the answer is deleted.
        q("UPDATE join_req SET state = 'done', answer = NULL WHERE id = ?", [$rid]);
    }
    return $out;
}

function ep_lock_get(array $ctx, array $in, string $uid): array {
    need_account($ctx);
    $l = one('SELECT char_uid, home_key, version, state, away_fp, updated_at FROM transfer_lock WHERE char_uid = ?', [$uid]);
    if ($l === null) return ['char_uid' => $uid, 'state' => 'none', 'version' => 0];
    $l['version'] = (int)$l['version']; $l['updated_at'] = (int)$l['updated_at'];
    return $l;
}

// Lock state for character travel: only the home server (the key that set
// the lock first) may change it, and the version only increases.
function ep_lock_set(array $ctx, array $in): array {
    need_account($ctx);
    $uid = str_field($in, 'char_uid', 64, '/^[A-Za-z0-9:._-]{8,64}$/');
    $ver = $in['version'] ?? null;
    if (!is_int($ver) || $ver < 1) throw new ApiError('bad_version');
    $state = str_field($in, 'state', 8);
    if (!in_array($state, ['home', 'away', 'moved'], true)) throw new ApiError('bad_state');
    $away = null;
    if ($state !== 'home') $away = str_field($in, 'away_fp', 64, '/^[0-9a-f]{32,64}$/');
    transfer_schema();
    db()->beginTransaction();
    // Travel sets the lock itself (commit); by hand only without a transfer.
    if (one('SELECT 1 AS t FROM transfer WHERE char_uid = ?', [$uid]) !== null) { db()->rollBack(); throw new ApiError('managed_by_transfer', 409); }
    $cur = one('SELECT * FROM transfer_lock WHERE char_uid = ?', [$uid]);
    if ($cur === null) {
        q('INSERT INTO transfer_lock (char_uid, home_key, version, state, away_fp, updated_at) VALUES (?, ?, ?, ?, ?, ?)', [$uid, $ctx['pub'], $ver, $state, $away, now()]);
    } else {
        if ($cur['home_key'] !== $ctx['pub']) { db()->rollBack(); throw new ApiError('not_home', 403); }
        if ($ver <= (int)$cur['version']) { db()->rollBack(); throw new ApiError('stale_version', 409); }
        q('UPDATE transfer_lock SET version = ?, state = ?, away_fp = ?, updated_at = ? WHERE char_uid = ? AND version = ?', [$ver, $state, $away, now(), $uid, (int)$cur['version']]);
    }
    db()->commit();
    return ['char_uid' => $uid, 'version' => $ver, 'state' => $state];
}

// ---- Character travel --------------------------------------------------------
// The service stores only encrypted packages (until accepted), the lock state
// and code hashes. States of a transfer:
//   offered -> accepted (recipient) -> committed (sender, sets the lock)
//   offered|accepted -> cancelled (sender), offered -> rejected (recipient)
// Only the sender can commit, the recipient unlocks only after "committed":
// so there are never two playable copies.

const TRANSFER_CODE_TTL_MIN = 300;
const TRANSFER_CODE_TTL_MAX = 3600;
const TRANSFER_CODE_TTL_DEFAULT = 900;
const TRANSFER_RESERVE = 600;           // redeemed code: 10 minutes for the package
const TRANSFER_PACKAGE_MAX = 600000;    // base64 of the encrypted envelope
const TRANSFER_KEEP_DAYS = 30;          // finished transfers (without package) kept for queries

// The service creates these tables itself (web space without a new setup).
function transfer_schema(): void {
    static $done = false;
    if ($done) return;
    try { q('SELECT 1 FROM transfer_recall LIMIT 1'); $done = true; return; }
    catch (PDOException $e) { /* missing yet */ }
    $mysql = db()->getAttribute(PDO::ATTR_DRIVER_NAME) === 'mysql';
    $tail = $mysql ? ' ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_bin' : '';
    $int = $mysql ? 'BIGINT' : 'INTEGER';
    $blob = $mysql ? 'MEDIUMTEXT' : 'TEXT';
    db()->exec("CREATE TABLE IF NOT EXISTS transfer_code (id VARCHAR(32) PRIMARY KEY, code_hash VARCHAR(64) NOT NULL UNIQUE, target VARCHAR(32) NOT NULL, mode VARCHAR(8) NOT NULL, char_lc VARCHAR(32) NOT NULL, expires_at $int NOT NULL, reserved_by VARCHAR(32) NULL, reserved_until $int NOT NULL DEFAULT 0, used $int NOT NULL DEFAULT 0, created_at $int NOT NULL)$tail");
    db()->exec("CREATE TABLE IF NOT EXISTS transfer (id VARCHAR(32) PRIMARY KEY, char_uid VARCHAR(64) NOT NULL, kind VARCHAR(8) NOT NULL, mode VARCHAR(8) NOT NULL, sender VARCHAR(32) NOT NULL, recipient VARCHAR(32) NOT NULL, sender_key VARCHAR(64) NOT NULL, recipient_key VARCHAR(64) NOT NULL, version $int NOT NULL, state VARCHAR(12) NOT NULL, package $blob NULL, pkg_hash VARCHAR(64) NOT NULL, code_id VARCHAR(32) NULL, reason VARCHAR(32) NULL, created_at $int NOT NULL, updated_at $int NOT NULL)$tail");
    db()->exec("CREATE TABLE IF NOT EXISTS transfer_recall (char_uid VARCHAR(64) PRIMARY KEY, requested_at $int NOT NULL)$tail");
    try { db()->exec('CREATE INDEX transfer_char ON transfer (char_uid)'); } catch (PDOException $e) { /* exists already */ }
    try { db()->exec('CREATE INDEX transfer_recipient ON transfer (recipient, state)'); } catch (PDOException $e) { }
    $done = true;
}

function transfer_housekeeping(): void {
    if (random_int(0, 19) !== 0) return;
    $now = now();
    q('DELETE FROM transfer_code WHERE expires_at < ? AND (reserved_until < ? OR used = 1)', [$now - 86400, $now]);
    q("DELETE FROM transfer WHERE state IN ('committed', 'cancelled', 'rejected') AND updated_at < ?", [$now - TRANSFER_KEEP_DAYS * 86400]);
}

function char_lc(string $name): string { return strtolower($name); }

function transfer_row(string $id, string $me): array {
    $t = one('SELECT * FROM transfer WHERE id = ?', [$id]);
    if ($t === null || ($t['sender'] !== $me && $t['recipient'] !== $me)) throw new ApiError('no_transfer', 404);
    return $t;
}

function transfer_view(array $t): array {
    $h = fn(string $id) => (string)(one('SELECT handle FROM account WHERE id = ?', [$id])['handle'] ?? '');
    return ['id' => $t['id'], 'state' => $t['state'], 'kind' => $t['kind'], 'mode' => $t['mode'], 'char_uid' => $t['char_uid'],
            'version' => (int)$t['version'], 'reason' => (string)($t['reason'] ?? ''), 'sender' => $h($t['sender']),
            'recipient' => $h($t['recipient']), 'sender_key' => $t['sender_key'], 'recipient_key' => $t['recipient_key'],
            'code_id' => (string)($t['code_id'] ?? ''), 'pkg_hash' => $t['pkg_hash'], 'updated_at' => (int)$t['updated_at']];
}

// Target server: travel code for a character (name) and a kind.
function ep_tcode_create(array $ctx, array $in): array {
    transfer_schema();
    $me = need_account($ctx)['id'];
    rate_limit('tcode', $me);
    $mode = str_field($in, 'mode', 8);
    if (!in_array($mode, ['visit', 'move'], true)) throw new ApiError('bad_mode');
    $name = str_field($in, 'char_name', 24, '/^[A-Za-z0-9_]{2,24}$/');
    $ttl = max(TRANSFER_CODE_TTL_MIN, min(TRANSFER_CODE_TTL_MAX, (int)($in['ttl'] ?? TRANSFER_CODE_TTL_DEFAULT)));
    $code = new_code();
    $id = rand_id();
    $exp = now() + $ttl;
    q('INSERT INTO transfer_code (id, code_hash, target, mode, char_lc, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)',
      [$id, hash_hmac('sha256', 'travel|' . normalize_code($code), pepper()), $me, $mode, char_lc($name), $exp, now()]);
    return ['code' => $code, 'code_id' => $id, 'expires_at' => $exp, 'mode' => $mode];
}

function ep_tcode_revoke(array $ctx, array $in): array {
    transfer_schema();
    $me = need_account($ctx)['id'];
    $id = str_field($in, 'code_id', 32, '/^[0-9a-f]{32}$/');
    $n = q('DELETE FROM transfer_code WHERE id = ? AND target = ? AND used = 0', [$id, $me])->rowCount();
    return ['revoked' => $n];
}

// Home server: redeem a code -> key of the target (for encrypting).
function ep_tcode_redeem(array $ctx, array $in): array {
    transfer_schema();
    $me = need_account($ctx)['id'];
    rate_limit('tredeem', $me);
    rate_limit('tredeemip', ip_hash());
    $norm = normalize_code(str_field($in, 'code', 16));
    $name = str_field($in, 'char_name', 24, '/^[A-Za-z0-9_]{2,24}$/');
    if (strlen($norm) !== 10) throw new ApiError('bad_code', 404);
    $now = now();
    db()->beginTransaction();
    $c = one('SELECT * FROM transfer_code WHERE code_hash = ?', [hash_hmac('sha256', 'travel|' . $norm, pepper())]);
    // wrong, expired, used up, foreign character: all look the same
    if ($c === null || (int)$c['used'] === 1 || (int)$c['expires_at'] < $now || $c['char_lc'] !== char_lc($name) || $c['target'] === $me
        || ($c['reserved_by'] !== null && $c['reserved_by'] !== $me && (int)$c['reserved_until'] >= $now)) {
        db()->rollBack();
        throw new ApiError('bad_code', 404);
    }
    $t = one('SELECT handle, pub_sign FROM account WHERE id = ?', [$c['target']]);
    if ($t === null) { db()->rollBack(); throw new ApiError('bad_code', 404); }
    q('UPDATE transfer_code SET reserved_by = ?, reserved_until = ? WHERE id = ?', [$me, $now + TRANSFER_RESERVE, $c['id']]);
    db()->commit();
    return ['code_id' => $c['id'], 'mode' => $c['mode'], 'target' => $t['handle'], 'target_key' => $t['pub_sign'], 'reserved_until' => $now + TRANSFER_RESERVE];
}

function ep_transfer_offer(array $ctx, array $in): array {
    transfer_schema();
    $acc = need_account($ctx);
    $me = $acc['id'];
    rate_limit('toffer', $me);
    $kind = str_field($in, 'kind', 8);
    if (!in_array($kind, ['out', 'back'], true)) throw new ApiError('bad_kind');
    $uid = str_field($in, 'char_uid', 64, '/^[A-Za-z0-9:._-]{8,64}$/');
    $ver = $in['version'] ?? null;
    if (!is_int($ver) || $ver < 1) throw new ApiError('bad_version');
    $pkg = $in['package'] ?? '';
    if (!is_string($pkg) || $pkg === '' || strlen($pkg) > TRANSFER_PACKAGE_MAX || base64_decode($pkg, true) === false) throw new ApiError('bad_package');
    $hash = str_field($in, 'pkg_hash', 64, '/^[0-9a-f]{64}$/');
    if (!hash_equals(hash('sha256', $pkg), $hash)) throw new ApiError('bad_package');
    // The sender picks the id and remembers it first: if the answer is lost,
    // he finds the transfer again (and can cancel it).
    $id = str_field($in, 'transfer_id', 32, '/^[0-9a-f]{32}$/');
    $now = now();
    db()->beginTransaction();
    $same = one('SELECT * FROM transfer WHERE id = ?', [$id]);
    if ($same !== null) {
        db()->rollBack();
        if ($same['sender'] !== $me || !hash_equals($same['pkg_hash'], $hash)) throw new ApiError('bad_transfer_id', 409);
        return ['transfer_id' => $id, 'recipient' => transfer_view($same)['recipient'], 'mode' => $same['mode'], 'state' => $same['state']];
    }
    $lock = one('SELECT * FROM transfer_lock WHERE char_uid = ?', [$uid]);
    if (one("SELECT 1 AS o FROM transfer WHERE char_uid = ? AND state IN ('offered', 'accepted')", [$uid]) !== null) {
        db()->rollBack(); throw new ApiError('transfer_open', 409);
    }
    $codeId = null;
    if ($kind === 'out') {
        $codeId = str_field($in, 'code_id', 32, '/^[0-9a-f]{32}$/');
        $c = one('SELECT * FROM transfer_code WHERE id = ?', [$codeId]);
        if ($c === null || (int)$c['used'] === 1 || $c['reserved_by'] !== $me || (int)$c['reserved_until'] < $now) { db()->rollBack(); throw new ApiError('bad_code', 404); }
        if ($lock !== null) {
            if ($lock['home_key'] !== $ctx['pub']) { db()->rollBack(); throw new ApiError('not_home', 403); }
            if ($lock['state'] !== 'home') { db()->rollBack(); throw new ApiError('char_away', 409); }
            if ($ver <= (int)$lock['version']) { db()->rollBack(); throw new ApiError('stale_version', 409); }
        }
        $recipient = $c['target'];
        $mode = $c['mode'];
        q('UPDATE transfer_code SET used = 1 WHERE id = ?', [$codeId]);
    } else {
        if ($lock === null || $lock['state'] !== 'away' || $lock['away_fp'] !== $ctx['pub']) { db()->rollBack(); throw new ApiError('not_holder', 403); }
        if ($ver <= (int)$lock['version']) { db()->rollBack(); throw new ApiError('stale_version', 409); }
        $home = one('SELECT id FROM account WHERE pub_sign = ?', [$lock['home_key']]);
        if ($home === null) { db()->rollBack(); throw new ApiError('no_home', 404); }
        $recipient = $home['id'];
        $mode = 'visit';
    }
    $rk = one('SELECT pub_sign, handle FROM account WHERE id = ?', [$recipient]);
    if ($rk === null) { db()->rollBack(); throw new ApiError('no_recipient', 404); }
    q('INSERT INTO transfer (id, char_uid, kind, mode, sender, recipient, sender_key, recipient_key, version, state, package, pkg_hash, code_id, created_at, updated_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)',
      [$id, $uid, $kind, $mode, $me, $recipient, $ctx['pub'], $rk['pub_sign'], $ver, 'offered', $pkg, $hash, $codeId, $now, $now]);
    db()->commit();
    return ['transfer_id' => $id, 'recipient' => $rk['handle'], 'mode' => $mode, 'state' => 'offered'];
}

// What this server should do: accept packages, send visits back.
function ep_transfer_inbox(array $ctx, array $in): array {
    transfer_schema();
    $me = need_account($ctx)['id'];
    transfer_housekeeping();
    $inc = [];
    foreach (q("SELECT * FROM transfer WHERE recipient = ? AND state = 'offered' ORDER BY created_at LIMIT 20", [$me])->fetchAll() as $t) {
        $inc[] = transfer_view($t);
    }
    $rec = [];
    foreach (q("SELECT l.char_uid, l.version FROM transfer_recall r JOIN transfer_lock l ON l.char_uid = r.char_uid WHERE l.state = 'away' AND l.away_fp = ?", [$ctx['pub']])->fetchAll() as $r) {
        $rec[] = ['char_uid' => $r['char_uid'], 'version' => (int)$r['version']];
    }
    return ['incoming' => $inc, 'recalls' => $rec];
}

function ep_transfer_get(array $ctx, array $in, string $id): array {
    transfer_schema();
    return transfer_view(transfer_row($id, need_account($ctx)['id']));
}

function ep_transfer_package(array $ctx, array $in, string $id): array {
    transfer_schema();
    $me = need_account($ctx)['id'];
    $t = transfer_row($id, $me);
    if ($t['recipient'] !== $me || $t['state'] !== 'offered' || $t['package'] === null) throw new ApiError('no_package', 404);
    return ['package' => $t['package'], 'pkg_hash' => $t['pkg_hash']];
}

function ep_transfer_accept(array $ctx, array $in, string $id): array {
    transfer_schema();
    $me = need_account($ctx)['id'];
    $hash = str_field($in, 'pkg_hash', 64, '/^[0-9a-f]{64}$/');
    db()->beginTransaction();
    $t = transfer_row($id, $me);
    if ($t['recipient'] !== $me) { db()->rollBack(); throw new ApiError('no_transfer', 404); }
    if (!hash_equals($t['pkg_hash'], $hash)) { db()->rollBack(); throw new ApiError('bad_package'); }
    if ($t['state'] === 'offered') {
        q("UPDATE transfer SET state = 'accepted', package = NULL, updated_at = ? WHERE id = ? AND state = 'offered'", [now(), $id]);
    } elseif ($t['state'] !== 'accepted' && $t['state'] !== 'committed') {
        db()->rollBack(); throw new ApiError('transfer_' . $t['state'], 409);
    }
    db()->commit();
    return transfer_view(transfer_row($id, $me));
}

function ep_transfer_reject(array $ctx, array $in, string $id): array {
    transfer_schema();
    $me = need_account($ctx)['id'];
    $reason = str_field($in, 'reason', 32, '/^[a-z0-9_]{2,32}$/');
    db()->beginTransaction();
    $t = transfer_row($id, $me);
    if ($t['recipient'] !== $me) { db()->rollBack(); throw new ApiError('no_transfer', 404); }
    if ($t['state'] === 'offered') {
        q("UPDATE transfer SET state = 'rejected', reason = ?, package = NULL, updated_at = ? WHERE id = ? AND state = 'offered'", [$reason, now(), $id]);
    } elseif ($t['state'] !== 'rejected') {
        db()->rollBack(); throw new ApiError('transfer_' . $t['state'], 409);
    }
    db()->commit();
    return transfer_view(transfer_row($id, $me));
}

function ep_transfer_cancel(array $ctx, array $in, string $id): array {
    transfer_schema();
    $me = need_account($ctx)['id'];
    db()->beginTransaction();
    $t = transfer_row($id, $me);
    if ($t['sender'] !== $me) { db()->rollBack(); throw new ApiError('no_transfer', 404); }
    if ($t['state'] === 'offered' || $t['state'] === 'accepted') {
        q("UPDATE transfer SET state = 'cancelled', package = NULL, updated_at = ? WHERE id = ? AND state IN ('offered', 'accepted')", [now(), $id]);
    } elseif ($t['state'] === 'committed') {
        db()->rollBack(); throw new ApiError('transfer_committed', 409);
    }
    db()->commit();
    return transfer_view(transfer_row($id, $me));
}

// The sender confirms after acceptance; the lock changes in the same step.
function ep_transfer_commit(array $ctx, array $in, string $id): array {
    transfer_schema();
    $me = need_account($ctx)['id'];
    $now = now();
    db()->beginTransaction();
    $t = transfer_row($id, $me);
    if ($t['sender'] !== $me) { db()->rollBack(); throw new ApiError('no_transfer', 404); }
    if ($t['state'] === 'committed') { db()->commit(); return transfer_view($t); }
    if ($t['state'] !== 'accepted') { db()->rollBack(); throw new ApiError('transfer_' . $t['state'], 409); }
    $uid = $t['char_uid'];
    $ver = (int)$t['version'];
    $lock = one('SELECT * FROM transfer_lock WHERE char_uid = ?', [$uid]);
    if ($lock !== null && $ver <= (int)$lock['version']) { db()->rollBack(); throw new ApiError('stale_version', 409); }
    if ($t['kind'] === 'out') {
        // Outbound: only the home server, while the character is at home
        if ($lock !== null && ($lock['home_key'] !== $t['sender_key'] || $lock['state'] !== 'home')) { db()->rollBack(); throw new ApiError('not_home', 403); }
        if ($t['mode'] === 'move') [$home, $state, $away] = [$t['recipient_key'], 'home', null];      // the target becomes the new home server
        else [$home, $state, $away] = [$t['sender_key'], 'away', $t['recipient_key']];
    } else {
        // Return: only the holder of the visit
        if ($lock === null || $lock['state'] !== 'away' || $lock['away_fp'] !== $t['sender_key']) { db()->rollBack(); throw new ApiError('not_holder', 403); }
        [$home, $state, $away] = [$lock['home_key'], 'home', null];
    }
    if ($lock === null) {
        q('INSERT INTO transfer_lock (char_uid, home_key, version, state, away_fp, updated_at) VALUES (?, ?, ?, ?, ?, ?)', [$uid, $home, $ver, $state, $away, $now]);
    } else {
        $n = q('UPDATE transfer_lock SET home_key = ?, version = ?, state = ?, away_fp = ?, updated_at = ? WHERE char_uid = ? AND version = ?',
               [$home, $ver, $state, $away, $now, $uid, (int)$lock['version']])->rowCount();
        if ($n !== 1) { db()->rollBack(); throw new ApiError('stale_version', 409); }
    }
    q('DELETE FROM transfer_recall WHERE char_uid = ?', [$uid]);
    q("UPDATE transfer SET state = 'committed', package = NULL, updated_at = ? WHERE id = ? AND state = 'accepted'", [$now, $id]);
    db()->commit();
    return transfer_view(transfer_row($id, $me));
}

// The home server asks the holder to send a visit back.
function ep_transfer_recall(array $ctx, array $in): array {
    transfer_schema();
    need_account($ctx);
    $uid = str_field($in, 'char_uid', 64, '/^[A-Za-z0-9:._-]{8,64}$/');
    $lock = one('SELECT * FROM transfer_lock WHERE char_uid = ?', [$uid]);
    if ($lock === null || $lock['home_key'] !== $ctx['pub']) throw new ApiError('not_home', 403);
    if ($lock['state'] !== 'away') throw new ApiError('not_away', 409);
    if (one('SELECT 1 AS r FROM transfer_recall WHERE char_uid = ?', [$uid]) === null) {
        q('INSERT INTO transfer_recall (char_uid, requested_at) VALUES (?, ?)', [$uid, now()]);
    }
    return ['char_uid' => $uid, 'recall' => true];
}

// ---- Relay -------------------------------------------------------------------
// One channel per admitted guest. Only the host and that guest may use it;
// the content is tunnel traffic (the game channel inside is end-to-end
// encrypted). Messages are deleted after they are collected.

function ep_relay_open(array $ctx, array $in, string $rid): array {
    $me = need_account($ctx)['id'];
    $r = one("SELECT r.*, l.owner FROM join_req r JOIN lobby l ON l.id = r.lobby_id WHERE r.id = ? AND r.state = 'pending'", [$rid]);
    if ($r === null || $r['owner'] !== $me) throw new ApiError('no_request', 404);
    $id = rand_id();
    q('INSERT INTO relay_channel (id, lobby_id, host, guest, created_at, expires_at) VALUES (?, ?, ?, ?, ?, ?)',
      [$id, $r['lobby_id'], $me, $r['guest'], now(), now() + RELAY_TTL]);
    return ['relay_id' => $id];
}

function relay_channel(string $me, string $ch, string $dir, bool $sending): array {
    if (!in_array($dir, ['h2c', 'c2h'], true)) throw new ApiError('bad_dir');
    $c = one('SELECT * FROM relay_channel WHERE id = ? AND expires_at >= ?', [$ch, now()]);
    if ($c === null) throw new ApiError('no_relay', 404);
    // The host writes h2c and reads c2h, the guest the other way round.
    $isHost = $c['host'] === $me;
    $isGuest = $c['guest'] === $me;
    $ok = $sending ? (($dir === 'h2c' && $isHost) || ($dir === 'c2h' && $isGuest))
                   : (($dir === 'c2h' && $isHost) || ($dir === 'h2c' && $isGuest));
    if (!$ok) throw new ApiError('no_relay', 404);
    return $c;
}

function ep_relay_send(array $ctx, array $in, string $ch): array {
    $me = need_account($ctx)['id'];
    $dir = str_field($in, 'dir', 3);
    $body = $in['body'] ?? '';
    if (!is_string($body) || $body === '' || strlen($body) > MAX_BODY - 512) throw new ApiError('bad_body');
    relay_channel($me, $ch, $dir, true);
    db()->beginTransaction();
    $row = one('SELECT COUNT(*) AS n FROM relay_msg WHERE channel = ? AND dir = ?', [$ch, $dir]);
    if ((int)$row['n'] >= RELAY_MAX_PENDING) { db()->rollBack(); throw new ApiError('relay_full', 429); }
    $last = one('SELECT last_' . $dir . ' AS l FROM relay_channel WHERE id = ?', [$ch]);
    $seq = (int)$last['l'] + 1;
    q('INSERT INTO relay_msg (channel, dir, seq, body, created_at) VALUES (?, ?, ?, ?, ?)', [$ch, $dir, $seq, $body, now()]);
    q('UPDATE relay_channel SET last_' . $dir . ' = ?, expires_at = ? WHERE id = ?', [$seq, now() + RELAY_TTL, $ch]);
    db()->commit();
    return ['seq' => $seq];
}

function ep_relay_recv(array $ctx, array $in, string $ch): array {
    $me = need_account($ctx)['id'];
    $dir = (string)($_GET['dir'] ?? '');
    $after = max(0, (int)($_GET['after'] ?? 0));
    $wait = max(0, min(20, (int)($_GET['wait'] ?? 0)));
    relay_channel($me, $ch, $dir, false);
    q('DELETE FROM relay_msg WHERE channel = ? AND dir = ? AND seq <= ?', [$ch, $dir, $after]);
    $end = microtime(true) + $wait;
    do {
        $rows = [];
        $size = 0;
        // at most ~1 MB per answer, at least one message
        foreach (q('SELECT seq, body FROM relay_msg WHERE channel = ? AND dir = ? AND seq > ? ORDER BY seq LIMIT 50', [$ch, $dir, $after])->fetchAll() as $row) {
            if ($rows && $size + strlen($row['body']) > 1000000) break;
            $rows[] = $row;
            $size += strlen($row['body']);
        }
        if ($rows) break;
        usleep(100000);
    } while (microtime(true) < $end);
    foreach ($rows as &$r) $r['seq'] = (int)$r['seq'];
    return ['messages' => $rows];
}

function ep_relay_close(array $ctx, array $in, string $ch): array {
    $me = need_account($ctx)['id'];
    $c = one('SELECT * FROM relay_channel WHERE id = ?', [$ch]);
    if ($c === null || ($c['host'] !== $me && $c['guest'] !== $me)) throw new ApiError('no_relay', 404);
    q('DELETE FROM relay_msg WHERE channel = ?', [$ch]);
    q('DELETE FROM relay_channel WHERE id = ?', [$ch]);
    return ['closed' => true];
}

// ---- Invite link page (GET /join) ------------------------------------------
// The game's invite link is <service>/join#<CODE>.<PIN>. Browsers never send
// the part after "#", so this page sees neither code nor key: it is static
// and only explains what to do (the small script shows the code from the
// address bar). No database, no account, works even when moved.

function join_page(): void {
    header_remove('X-Powered-By');
    http_response_code(200);
    header('Content-Type: text/html; charset=utf-8');
    header('Cache-Control: public, max-age=3600');
    header('X-Content-Type-Options: nosniff');
    header('Referrer-Policy: no-referrer');
    header("Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'");
    echo <<<'HTML'
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex"><title>Invitation</title>
<style>
body{margin:0;padding:24px 16px;background:#1b1712;color:#eadfc8;font:16px/1.5 Georgia,serif}
main{max-width:560px;margin:0 auto;border:1px solid #6b5a3a;background:#26201a;padding:20px}
h1{font-size:22px;margin:0 0 12px;color:#f0c674}
code{display:block;word-break:break-all;background:#120f0b;border:1px solid #6b5a3a;padding:8px;margin:6px 0;font:15px/1.4 monospace}
.big{font-size:24px;letter-spacing:2px;text-align:center}.warn{color:#e6a07a}
</style></head><body><main>
<h1>Invitation to a game</h1>
<p>A friend invited you to their game. To join, start the game, open &ldquo;Play online&rdquo;, paste the <b>whole link</b> into &ldquo;Join with a code&rdquo; (Ctrl+V) and press &ldquo;Join&rdquo;.</p>
<p>With the whole link the game checks the host&rsquo;s key by itself. Typing only the short code works too, without that check.</p>
<div id="c"></div>
<p class="warn" id="n" hidden>This link is incomplete. Ask your friend for a new one.</p>
</main>
<script>
(function(){var h=decodeURIComponent(location.hash.slice(1));var m=/^([A-Za-z0-9]{5}-?[A-Za-z0-9]{5})\.([0-9a-fA-F]{32})$/.exec(h);
var c=document.getElementById('c');if(!m){if(h)document.getElementById('n').hidden=false;return;}
function line(t,cls){var e=document.createElement('code');if(cls)e.className=cls;e.textContent=t;c.appendChild(e);}
var p=document.createElement('p');p.textContent='Code:';c.appendChild(p);line(m[1].toUpperCase(),'big');
var q=document.createElement('p');q.textContent='Link:';c.appendChild(q);line(location.href);
var k=m[2].toLowerCase();var r=document.createElement('p');r.textContent='Host key: '+k.slice(0,4)+' '+k.slice(4,8)+' '+k.slice(8,12)+' '+k.slice(12,16);c.appendChild(r);})();
</script></body></html>
HTML;
}

// ---- Router ----------------------------------------------------------------

function route(string $method, string $path): array {
    $id = '([0-9a-f]{32})';
    $routes = [
        ['GET', '#^/v1/info$#', 'ep_info'],
        ['POST', '#^/v1/register$#', 'ep_register'],
        ['GET', '#^/v1/me$#', 'ep_me'],
        ['DELETE', '#^/v1/me$#', 'ep_delete_me'],
        ['GET', '#^/v1/friends$#', 'ep_friends'],
        ['POST', '#^/v1/friends/request$#', 'ep_friend_request'],
        ['POST', '#^/v1/friends/accept$#', 'ep_friend_accept'],
        ['POST', '#^/v1/friends/remove$#', 'ep_friend_remove'],
        ['POST', '#^/v1/friends/block$#', 'ep_friend_block'],
        ['POST', '#^/v1/friends/unblock$#', 'ep_friend_unblock'],
        ['GET', '#^/v1/lobbies$#', 'ep_lobby_list'],
        ['POST', '#^/v1/lobbies$#', 'ep_lobby_create'],
        ['POST', "#^/v1/lobbies/$id/heartbeat$#", 'ep_lobby_heartbeat'],
        ['DELETE', "#^/v1/lobbies/$id$#", 'ep_lobby_delete'],
        ['GET', "#^/v1/lobbies/$id/requests$#", 'ep_lobby_requests'],
        ['POST', '#^/v1/invites$#', 'ep_invite_create'],
        ['POST', '#^/v1/invites/revoke$#', 'ep_invite_revoke'],
        ['POST', '#^/v1/join$#', 'ep_join'],
        ['GET', "#^/v1/requests/$id$#", 'ep_request_status'],
        ['POST', "#^/v1/requests/$id/answer$#", 'ep_request_answer'],
        ['POST', "#^/v1/requests/$id/relay$#", 'ep_relay_open'],
        ['POST', "#^/v1/relay/$id/send$#", 'ep_relay_send'],
        ['GET', "#^/v1/relay/$id/recv$#", 'ep_relay_recv'],
        ['DELETE', "#^/v1/relay/$id$#", 'ep_relay_close'],
        ['GET', '#^/v1/transfer/lock/([A-Za-z0-9:._-]{8,64})$#', 'ep_lock_get'],
        ['POST', '#^/v1/transfer/lock$#', 'ep_lock_set'],
        ['POST', '#^/v1/transfer/codes$#', 'ep_tcode_create'],
        ['POST', '#^/v1/transfer/codes/revoke$#', 'ep_tcode_revoke'],
        ['POST', '#^/v1/transfer/redeem$#', 'ep_tcode_redeem'],
        ['POST', '#^/v1/transfer/offer$#', 'ep_transfer_offer'],
        ['POST', '#^/v1/transfer/recall$#', 'ep_transfer_recall'],
        ['GET', '#^/v1/transfer/inbox$#', 'ep_transfer_inbox'],
        ['GET', "#^/v1/transfer/$id$#", 'ep_transfer_get'],
        ['GET', "#^/v1/transfer/$id/package$#", 'ep_transfer_package'],
        ['POST', "#^/v1/transfer/$id/accept$#", 'ep_transfer_accept'],
        ['POST', "#^/v1/transfer/$id/reject$#", 'ep_transfer_reject'],
        ['POST', "#^/v1/transfer/$id/cancel$#", 'ep_transfer_cancel'],
        ['POST', "#^/v1/transfer/$id/commit$#", 'ep_transfer_commit'],
    ];
    foreach ($routes as [$m, $re, $fn]) {
        if ($m === $method && preg_match($re, $path, $mm)) return [$fn, array_slice($mm, 1)];
    }
    throw new ApiError('not_found', 404);
}

// $site: optional hook of the operator, called first with (method, path); returns true when it
// answered the request itself (own start page, status page, translated invite page).
function handle_request(?callable $site = null): void {
    $nonce = '';
    try {
        $method = $_SERVER['REQUEST_METHOD'] ?? 'GET';
        $path = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
        $prefix = rtrim((string)(cfg()['base_path'] ?? ''), '/');
        if ($prefix !== '' && str_starts_with($path, $prefix)) $path = substr($path, strlen($prefix));
        $nonce = preg_match('/^[0-9a-f]{32}$/', header_value('X-M2MP-Nonce')) ? header_value('X-M2MP-Nonce') : '';
        if ($site !== null && $site($method, $path) === true) return;
        // invite link page: static, before https/move checks and without a database
        if ($method === 'GET' && ($path === '/join' || $path === '/join/')) { join_page(); return; }
        if (!empty(cfg()['require_https']) && !is_https()) throw new ApiError('https_required', 403);
        // Moved: every request gets the signed move notice.
        $move = move_notice();
        if ($move !== null) { respond(410, ['ok' => false, 'error' => 'moved', 'moved' => $move], $nonce); return; }
        [$fn, $args] = route($method, $path);
        // Travel packages are larger than anything else (up to ~600 KB base64).
        $limit = $fn === 'ep_transfer_offer' ? TRANSFER_PACKAGE_MAX + 4096 : MAX_BODY;
        $len = (int)($_SERVER['CONTENT_LENGTH'] ?? 0);
        if ($len > $limit) throw new ApiError('too_large', 413);
        $body = request_body($limit);
        if (strlen($body) > $limit) throw new ApiError('too_large', 413);
        if (strlen($body) > MAX_BODY_SMALL && $fn !== 'ep_relay_send' && $fn !== 'ep_transfer_offer') throw new ApiError('too_large', 413);
        // The path is signed together with the query (e.g. after/wait of the relay).
        $query = (string)(parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_QUERY) ?? '');
        $ctx = verify_request($method, $query === '' ? $path : "$path?$query", $body);
        if (str_starts_with($fn, 'ep_relay_')) rate_limit('relay', $ctx['pub']);
        else rate_limit('key', $ctx['pub']);
        $in = [];
        if ($body !== '') {
            $in = json_decode($body, true);
            if (!is_array($in)) throw new ApiError('bad_json');
        }
        housekeeping();
        $data = $fn($ctx, $in, ...$args);
        respond(200, ['ok' => true, 'data' => $data], $nonce);
    } catch (ApiError $e) {
        if (db_ready() && db()->inTransaction()) db()->rollBack();
        respond($e->status, ['ok' => false, 'error' => $e->codeName], $nonce);
    } catch (Throwable $e) {
        if (db_ready() && db()->inTransaction()) db()->rollBack();
        error_log('m2play-service: ' . get_class($e) . ': ' . $e->getMessage());
        respond(500, ['ok' => false, 'error' => 'internal'], $nonce);
    }
}

function db_ready(): bool {
    try { db(); return true; } catch (Throwable $e) { return false; }
}
