#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 M2MP and contributors
# Starts the matchmaking service on 127.0.0.1 only, for tests and development.
# Runtime: a local PHP 8 image (default dev-php:latest, needs sodium and pdo_sqlite) through
# Docker; without that image, a local php binary. Nothing is downloaded.
#   tools/start-local.sh [port] [data-folder]
# Prints service_url= and service_key= (the public key companions pin).
# Stop: docker rm -f m2play-service   (php runtime: pkill -P $(cat <data-folder>/php.pid); kill $(cat <data-folder>/php.pid))
# M2PLAY_SERVICE_NAME sets another container name (second service in a test),
# M2PLAY_PHP_IMAGE another image, M2PLAY_SERVICE_RUNTIME=php forces the local php binary.
set -euo pipefail
here=$(cd "$(dirname "$0")/.." && pwd)
port=${1:-18480}
data=${2:-$here/data}
image=${M2PLAY_PHP_IMAGE:-dev-php:latest}
name=${M2PLAY_SERVICE_NAME:-m2play-service}
runtime=${M2PLAY_SERVICE_RUNTIME:-}
if [ -z "$runtime" ]; then
  if command -v docker >/dev/null 2>&1 && docker image inspect "$image" >/dev/null 2>&1; then runtime=docker; else runtime=php; fi
fi
mkdir -p "$data"; chmod 700 "$data"
cfg="$data/config.php"
if [ ! -f "$cfg" ]; then
  if [ "$runtime" = docker ]; then root=/data; else root=$(cd "$data" && pwd); fi
  cat > "$cfg" <<PHP
<?php
return [
    'db_dsn' => 'sqlite:$root/service.sqlite',
    'auto_schema' => true,
    'service_key_file' => '$root/service.key',
    'pepper_file' => '$root/pepper',
    'base_path' => '',
];
PHP
fi
if [ "$runtime" = docker ]; then
  docker rm -f "$name" >/dev/null 2>&1 || true
  pub=$(docker run --rm --network none -v "$here":/app:ro -v "$data":/data "$image" php /app/tools/keygen.php /data)
  docker run -d --name "$name" -p 127.0.0.1:$port:8080 \
    -e M2PLAY_SERVICE_CONFIG=/data/config.php -e PHP_CLI_SERVER_WORKERS=8 \
    -v "$here":/app:ro -v "$data":/data "$image" \
    php -S 0.0.0.0:8080 -t /app/public /app/public/index.php >/dev/null
else
  command -v php >/dev/null 2>&1 || { echo "neither a Docker image ($image) nor a php binary found" >&2; exit 1; }
  if [ -f "$data/php.pid" ]; then pkill -P "$(cat "$data/php.pid")" 2>/dev/null || true; kill "$(cat "$data/php.pid")" 2>/dev/null || true; fi
  pub=$(php "$here/tools/keygen.php" "$data")
  M2PLAY_SERVICE_CONFIG="$cfg" PHP_CLI_SERVER_WORKERS=8 nohup php -S 127.0.0.1:$port -t "$here/public" "$here/public/index.php" >"$data/php.log" 2>&1 &
  echo $! > "$data/php.pid"
fi
echo "service_url=http://127.0.0.1:$port"
echo "service_key=$pub"
