# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.0] - 2026-12-02

### Added
- Initial repository layout and project files.
- Tunnel connections between the guest and the host companion are end-to-end encrypted (Noise NX, pinned host key) on all four connection paths; plaintext only with `--insecure-lan`.
- CI (`.github/workflows/ci.yml`): `tests/run_all.sh` and the C++ tests of `secure/` on Linux and macOS, companion and client windows on Windows, service tests on PHP 8.2 and 8.3, syntax checks.

### Fixed
- `test_tunnel_secure.py`: the echo server takes a port that is also free on 127.0.0.1, where the guest tunnel listens (the test failed when another program held that port).
