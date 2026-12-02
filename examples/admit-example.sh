#!/usr/bin/env bash
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 M2MP and contributors
# Example admit program for the host companion (docs/admit-contract.md).
# It only keeps a list of guest logins in a text file; a real program creates
# and locks accounts in the game's own account store.
#   admit-example.sh admit <login>    password on stdin
#   admit-example.sh revoke <login>
set -euo pipefail
LIST="${M2PLAY_GUESTS:-${TMPDIR:-/tmp}/m2play-guests.txt}"
case "${1:-}" in
  admit)  read -r _password; touch "$LIST"; grep -qx "$2" "$LIST" || echo "$2" >> "$LIST" ;;
  revoke) [ -f "$LIST" ] && { grep -vx "$2" "$LIST" > "$LIST.new" || true; mv "$LIST.new" "$LIST"; } ;;
  *) echo "usage: $0 admit|revoke <login>" >&2; exit 2 ;;
esac
