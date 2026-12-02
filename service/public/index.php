<?php
// SPDX-License-Identifier: MIT
// Only public entry point of the matchmaking service (API only).
require dirname(__DIR__) . '/src/app.php';
handle_request();
