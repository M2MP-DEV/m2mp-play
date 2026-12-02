#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 M2MP and contributors
# Runs all tests: companion (with a local service on 127.0.0.1 through service/tools/start-local.sh,
# needs Docker image dev-php or a local php), server admit tests, client windows, service unit tests (php).
# The secure channel library (secure/, CMake, libsodium) is built first when cmake and libsodium are found
# and M2PLAY_SECURE_LIB is not set; without it the secure tunnel tests are skipped.
set -euo pipefail
cd "$(dirname "$0")/.."
if [ -z "${M2PLAY_SECURE_LIB:-}" ] && command -v cmake >/dev/null 2>&1 \
   && { [ -n "${M2PLAY_SODIUM_DIR:-}" ] || pkg-config --exists libsodium 2>/dev/null; }; then
  build="$(mktemp -d)"
  trap 'rm -rf "$build"' EXIT
  cmake -S secure -B "$build" ${M2PLAY_SODIUM_DIR:+-DM2PLAY_SODIUM_DIR="$M2PLAY_SODIUM_DIR"} >/dev/null
  cmake --build "$build" >/dev/null
  for lib in libm2play_secure_c.so libm2play_secure_c.dylib m2play_secure_c.dll; do
    [ -f "$build/$lib" ] && export M2PLAY_SECURE_LIB="$build/$lib"
  done
else
  echo "note: secure channel library not built (needs cmake and libsodium, or M2PLAY_SECURE_LIB); secure tunnel tests are skipped"
fi
python3 -I -m unittest discover -v -s companion/tests -p 'test_*.py'
python3 -I -m unittest discover -v -s server/tests -p 'test_*.py'
python3 -I client/tests/test_windows.py
if command -v php >/dev/null 2>&1; then
  php service/tests/service_test.php
else
  echo "skip: php not found, service tests not run"
fi
