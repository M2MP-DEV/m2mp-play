<?php
// SPDX-License-Identifier: MIT
// Copy to config.php (or point M2PLAY_SERVICE_CONFIG at your copy). Keep secrets
// outside the web root: only public/ may be reachable from the web.
return [
    // Local: SQLite. Web space: 'mysql:host=localhost;dbname=...;charset=utf8mb4'
    'db_dsn' => 'sqlite:' . __DIR__ . '/data/service.sqlite',
    'db_user' => null,
    'db_pass' => null,
    'auto_schema' => true,          // SQLite only: create the tables on start
    'service_key_file' => __DIR__ . '/data/service.key',   // created by tools/keygen.php
    'pepper_file' => __DIR__ . '/data/pepper',             // created by tools/keygen.php
    'base_path' => '',              // e.g. '/play' when served below a sub path
    'public_url' => '',             // address shown to clients by /v1/info (your own, https)
    'require_https' => false,       // true: refuse API calls that arrive over plain HTTP
    'account_idle_days' => 365,     // accounts unused for this long are deleted (0 = never)
    'moved_to' => '',               // set to the new address when the service moves
];
