<?php
// SPDX-License-Identifier: MIT
// Copyright (c) 2026 M2MP and contributors
// Tests of the matchmaking service: signatures, accounts, joining, relay access, rate limits, move notice.
// The clock of the service is injected, so nothing waits.
//   php tests/service_test.php        (PHP >= 8.0 with sodium and pdo_sqlite)
declare(strict_types=1);

$fails = 0;
function check(bool $ok, string $what): void {
    global $fails;
    fwrite(STDOUT, ($ok ? 'ok   ' : 'FAIL ') . $what . "\n");   // not echo: output would block header() in the service
    if (!$ok) $fails++;
}

$base = 1_800_000_000;
$clock = $base;
$GLOBALS['m2play_clock'] = function () use (&$clock): int { return $clock; };

$mode = $argv[1] ?? '';
$tmp = $argv[2] ?? sys_get_temp_dir() . '/m2play-service-test-' . bin2hex(random_bytes(4));
if (!is_dir($tmp)) mkdir($tmp, 0700, true);
if ($mode === '') {
    // fresh data folder: service key, pepper and an SQLite database that is created on first use
    $kp = sodium_crypto_sign_keypair();
    file_put_contents("$tmp/service.key", bin2hex(sodium_crypto_sign_secretkey($kp)));
    file_put_contents("$tmp/pepper", bin2hex(random_bytes(32)));
    file_put_contents("$tmp/config.php", "<?php return ['db_dsn' => 'sqlite:$tmp/t.sqlite', 'auto_schema' => true, "
        . "'service_key_file' => '$tmp/service.key', 'pepper_file' => '$tmp/pepper', 'base_path' => ''];\n");
}
putenv("M2PLAY_SERVICE_CONFIG=$tmp/config.php");
require dirname(__DIR__) . '/src/app.php';

/** One signed API call through handle_request(); returns [http status, decoded body, signature header present]. */
function call(string $method, string $path, ?array $body, string $sk, ?array $over = null): array {
    global $clock;
    static $n = 0;
    $raw = $body === null ? '' : json_encode($body);
    $over = $over ?? [];
    $time = (string)($over['time'] ?? $clock);
    $nonce = $over['nonce'] ?? bin2hex(random_bytes(16));
    $msg = "M2MP-V1\n$method\n$path\n$time\n$nonce\n" . hash('sha256', $raw);
    $sig = sodium_crypto_sign_detached($msg, $sk);
    $pk = sodium_crypto_sign_publickey_from_secretkey($sk);
    $_SERVER = ['REQUEST_METHOD' => $method, 'REQUEST_URI' => $path, 'REMOTE_ADDR' => $over['ip'] ?? '198.51.100.7',
        'CONTENT_LENGTH' => (string)strlen($raw), 'HTTP_X_M2MP_KEY' => base64_encode($pk), 'HTTP_X_M2MP_TIME' => $time,
        'HTTP_X_M2MP_NONCE' => $nonce, 'HTTP_X_M2MP_SIG' => base64_encode($over['sig'] ?? $sig)];
    $GLOBALS['m2play_body'] = $raw;
    $_GET = [];
    parse_str((string)parse_url($path, PHP_URL_QUERY), $_GET);
    ob_start();
    handle_request();
    $out = (string)ob_get_clean();
    $n++;
    $j = json_decode($out, true);
    return [http_response_code(), is_array($j) ? $j : [], $out];
}
function ok_call(string $m, string $p, ?array $b, string $sk): array {
    [$st, $j] = call($m, $p, $b, $sk);
    return $st === 200 ? ($j['data'] ?? []) : ['_error' => $j['error'] ?? "http $st"];
}
function new_key(): string { return sodium_crypto_sign_secretkey(sodium_crypto_sign_keypair()); }

$q = ['_error' => ''];
if ($mode === 'moved') {
    // second process: a service that has moved; every call returns the signed notice
    $service_pk = sodium_crypto_sign_publickey_from_secretkey(sodium_hex2bin(trim(file_get_contents("$tmp/service.key"))));
    [$st, $j] = call('GET', '/v1/info', null, new_key());
    $m = $j['moved'] ?? [];
    $okSig = isset($m['url'], $m['issued'], $m['sig'])
        && sodium_crypto_sign_verify_detached(base64_decode($m['sig']), "M2MP-MOVE1\n{$m['url']}\n{$m['issued']}", $service_pk);
    check($st === 410 && ($j['error'] ?? '') === 'moved', 'moved service answers 410 with error moved');
    check($okSig && $m['url'] === 'https://new.example.com' && $m['issued'] === $base, 'move notice is signed by the service key and carries the injected clock');
    exit($fails ? 1 : 0);
}

// ---- signatures, accounts -----------------------------------------------------------------------------
$host = new_key(); $guest = new_key(); $stranger = new_key();
[$st, $j] = call('GET', '/v1/info', null, $host);
check($st === 200 && $j['data']['registered'] === false && strlen($j['data']['service_key']) === 64, 'info works without an account');
check(call('GET', '/v1/me', null, $host)[0] === 403, 'unregistered key gets not_registered');
[$st, $j] = call('GET', '/v1/info', null, $host, ['sig' => str_repeat("\0", 64)]);
check($st === 401 && $j['error'] === 'bad_signature', 'wrong signature refused');
$nonce = bin2hex(random_bytes(16));
check(call('GET', '/v1/info', null, $host, ['nonce' => $nonce])[0] === 200, 'first use of a nonce is accepted');
[$st, $j] = call('GET', '/v1/info', null, $host, ['nonce' => $nonce]);
check($st === 401 && $j['error'] === 'replay', 'repeated nonce refused');
[$st, $j] = call('GET', '/v1/info', null, $host, ['time' => $clock - CLOCK_SKEW - 1]);
check($st === 401 && $j['error'] === 'clock_skew', 'request older than the allowed skew refused');
[$st, $j] = call('GET', '/v1/info', null, $host, ['time' => $clock + CLOCK_SKEW + 1]);
check($st === 401 && $j['error'] === 'clock_skew', 'request from the future refused');
check(call('GET', '/v1/info', null, $host, ['time' => $clock - CLOCK_SKEW])[0] === 200, 'skew of exactly the limit accepted');
[$st, $j] = call('GET', '/nowhere', null, $host);
check($st === 404, 'unknown path is 404 (no page, API only)');
check(call('GET', '/', null, $host)[0] === 404 && call('GET', '/status', null, $host)[0] === 404, 'no landing, start or status page in the service');
ob_start(); $_SERVER = ['REQUEST_METHOD' => 'GET', 'REQUEST_URI' => '/join']; handle_request(); $page = (string)ob_get_clean();
check(str_contains($page, 'Invitation') && !str_contains($page, '<script src'), 'invite page is static');

check(ok_call('POST', '/v1/register', ['handle' => 'Host_Hanna'], $host)['handle'] === 'Host_Hanna', 'register host');
check(ok_call('POST', '/v1/register', ['handle' => 'GuestGreta'], $guest)['handle'] === 'GuestGreta', 'register guest');
check(ok_call('POST', '/v1/register', ['handle' => 'Stranger1'], $stranger)['handle'] === 'Stranger1', 'register stranger');
check(ok_call('POST', '/v1/register', ['handle' => 'Host_Hanna'], new_key())['_error'] === 'handle_taken', 'duplicate handle refused');
check(ok_call('GET', '/v1/me', null, $host)['handle'] === 'Host_Hanna', 'me');

// ---- join through an invite code, relay only for the two partners -------------------------------------
$lob = ok_call('POST', '/v1/lobbies', ['name' => 'Test', 'visibility' => 'invite', 'max_players' => 4, 'game_version' => 'm2mp-1'], $host);
check(strlen($lob['lobby_id'] ?? '') === 32, 'host creates a lobby');
$inv = ok_call('POST', '/v1/invites', ['lobby_id' => $lob['lobby_id']], $host);
$code = (string)($inv['code'] ?? '');
check($code !== '', 'host creates an invite code');
$jn = ok_call('POST', '/v1/join', ['code' => $code, 'box_pub' => str_repeat('ab', 32)], $guest);
check(strlen($jn['request_id'] ?? '') === 32 && $jn['host'] === 'Host_Hanna', 'guest joins with the code');
check(ok_call('POST', '/v1/join', ['code' => $code, 'box_pub' => str_repeat('ab', 32)], $stranger)['_error'] === 'bad_code', 'a used code does not work twice');
check(ok_call('POST', "/v1/requests/{$jn['request_id']}/relay", null, $stranger)['_error'] === 'no_request', 'stranger cannot open a relay for someone else\'s request');
check(ok_call('POST', "/v1/requests/{$jn['request_id']}/relay", null, $guest)['_error'] === 'no_request', 'guest cannot open the relay, only the host');
$rl = ok_call('POST', "/v1/requests/{$jn['request_id']}/relay", null, $host);
$ch = (string)($rl['relay_id'] ?? '');
check(strlen($ch) === 32, 'host opens the relay channel for the admitted guest');
check(ok_call('POST', "/v1/relay/$ch/send", ['dir' => 'c2h', 'body' => 'aGk='], $stranger)['_error'] === 'no_relay', 'stranger cannot send into the channel');
check(ok_call('GET', "/v1/relay/$ch/recv?dir=c2h", null, $stranger)['_error'] === 'no_relay', 'stranger cannot read the channel');
check(ok_call('POST', "/v1/relay/$ch/send", ['dir' => 'h2c', 'body' => 'aGk='], $guest)['_error'] === 'no_relay', 'guest cannot write in the host direction');
check(ok_call('POST', "/v1/relay/$ch/send", ['dir' => 'c2h', 'body' => 'aGk='], $guest)['seq'] === 1, 'guest sends to the host');
check(count(ok_call('GET', "/v1/relay/$ch/recv?dir=c2h", null, $host)['messages'] ?? []) === 1, 'host receives it');
$clock += RELAY_TTL + 1;
check(ok_call('POST', "/v1/relay/$ch/send", ['dir' => 'c2h', 'body' => 'aGk='], $guest)['_error'] === 'no_relay', 'channel expires 10 minutes after the last message');

// ---- rate limits (RATE_LIMITS, documented in README.md) ------------------------------------------------
foreach (RATE_LIMITS as $name => [$limit, $window]) {
    $clock = intdiv($base, $window) * $window + $window * 10 + 1;   // start of a window plus one second
    $who = 'probe-' . $name;
    $passed = 0;
    for ($i = 0; $i < $limit; $i++) { rate_limit($name, $who); $passed++; }
    $blocked = '';
    try { rate_limit($name, $who); } catch (ApiError $e) { $blocked = $e->codeName . ' ' . $e->status; }
    check($passed === $limit && $blocked === 'rate_limited 429', "limit $name: $limit per $window s, the next one is refused with 429");
    check((function () use ($name) { try { rate_limit($name, 'other-' . $name); return true; } catch (ApiError $e) { return false; } })(), "limit $name is counted per key");
    $clock += $window;
    $again = true;
    try { rate_limit($name, $who); } catch (ApiError $e) { $again = false; }
    check($again, "limit $name: the window resets after $window s");
}

// through the API: the general limit per key, the register limit per address, the join limit
$clock = $base + 100 * 86400;
$k = new_key();
$codes = [];
for ($i = 0; $i < RATE_LIMITS['key'][0]; $i++) $codes[] = call('GET', '/v1/info', null, $k)[0];
check(count(array_unique($codes)) === 1 && $codes[0] === 200, 'API: ' . RATE_LIMITS['key'][0] . ' calls per minute and key pass');
[$st, $j] = call('GET', '/v1/info', null, $k);
check($st === 429 && $j['error'] === 'rate_limited', 'API: the next call of the same key is rate limited');
check(call('GET', '/v1/info', null, new_key())[0] === 200, 'API: another key is not affected');
$clock += 60;
check(call('GET', '/v1/info', null, $k)[0] === 200, 'API: allowed again in the next minute');

$res = [];
for ($i = 0; $i < RATE_LIMITS['register'][0] + 1; $i++) {
    [$st, $j] = call('POST', '/v1/register', ['handle' => 'Mass' . $i . 'xyz'], new_key(), ['ip' => '203.0.113.9']);
    $res[] = $st;
}
check(array_slice($res, 0, 5) === [200, 200, 200, 200, 200] && $res[5] === 429, 'API: 5 registrations per address and hour, the sixth is refused');
check(call('POST', '/v1/register', ['handle' => 'OtherIp1xyz'], new_key(), ['ip' => '203.0.113.10'])[0] === 200, 'API: another address can register');
$clock += 3600;
check(call('POST', '/v1/register', ['handle' => 'NextHour1xyz'], new_key(), ['ip' => '203.0.113.9'])[0] === 200, 'API: registration allowed again after an hour');

$clock += 7200;
$jk = new_key();
ok_call('POST', '/v1/register', ['handle' => 'Joiner1xyz'], $jk);
$last = '';
for ($i = 0; $i < RATE_LIMITS['join'][0] + 1; $i++) {
    $last = ok_call('POST', '/v1/join', ['code' => 'ABCDE-FGHJK', 'box_pub' => str_repeat('cd', 32)], $jk)['_error'] ?? '';
}
check($last === 'rate_limited', 'API: the eleventh join attempt in a minute is refused (guessing codes is slowed down)');

// ---- no IP addresses in the database -----------------------------------------------------------------
$db = new PDO("sqlite:$tmp/t.sqlite");
$dump = '';
foreach (['account', 'rate', 'nonce', 'lobby', 'join_req'] as $t) foreach ($db->query("SELECT * FROM $t") as $row) $dump .= json_encode($row);
check(!str_contains($dump, '198.51.100') && !str_contains($dump, '203.0.113'), 'no IP address is stored');
$db = null;

// ---- move notice in a second process (config with moved_to) --------------------------------------------
$tmp2 = "$tmp/moved";
mkdir($tmp2, 0700, true);
copy("$tmp/service.key", "$tmp2/service.key");
copy("$tmp/pepper", "$tmp2/pepper");
file_put_contents("$tmp2/config.php", "<?php return ['db_dsn' => 'sqlite:$tmp2/t.sqlite', 'auto_schema' => true, "
    . "'service_key_file' => '$tmp2/service.key', 'pepper_file' => '$tmp2/pepper', 'moved_to' => 'https://new.example.com/'];\n");
$p = proc_open([PHP_BINARY, __FILE__, 'moved', $tmp2], [1 => ['pipe', 'w'], 2 => ['pipe', 'w']], $pipes);
$out = stream_get_contents($pipes[1]);
fclose($pipes[1]); fclose($pipes[2]);
$rc = proc_close($p);
fwrite(STDOUT, $out);
check($rc === 0, 'move notice test passed');
if ($rc !== 0) $fails++;

// cleanup
$it = new RecursiveIteratorIterator(new RecursiveDirectoryIterator($tmp, FilesystemIterator::SKIP_DOTS), RecursiveIteratorIterator::CHILD_FIRST);
foreach ($it as $f) { $f->isDir() ? @rmdir($f->getPathname()) : @unlink($f->getPathname()); }
@rmdir($tmp);
fwrite(STDOUT, $fails ? "\n$fails failure(s)\n" : "\nall ok\n");
exit($fails ? 1 : 0);
