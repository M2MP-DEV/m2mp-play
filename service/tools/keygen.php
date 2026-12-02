<?php
// SPDX-License-Identifier: MIT
// Creates the service key (Ed25519) and the pepper for hashes when they are
// missing, and prints only the public key. Companions pin it.
//   php tools/keygen.php <data-folder>
$dir = $argv[1] ?? (dirname(__DIR__) . '/data');
if (!is_dir($dir) && !mkdir($dir, 0700, true)) { fwrite(STDERR, "cannot create $dir\n"); exit(1); }
$keyFile = "$dir/service.key";
if (!is_file($keyFile)) {
    $kp = sodium_crypto_sign_keypair();
    file_put_contents($keyFile, bin2hex(sodium_crypto_sign_secretkey($kp)));
    chmod($keyFile, 0600);
}
$pepperFile = "$dir/pepper";
if (!is_file($pepperFile)) { file_put_contents($pepperFile, bin2hex(random_bytes(32))); chmod($pepperFile, 0600); }
$sk = sodium_hex2bin(trim(file_get_contents($keyFile)));
echo bin2hex(sodium_crypto_sign_publickey_from_secretkey($sk)), "\n";
