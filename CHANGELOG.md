# Changelog

All notable changes to this project are documented in this file.
The format follows [Keep a Changelog](https://keepachangelog.com/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.1.1] - 2026-12-03

### Changed
- `secure/` takes libsodium only from a target `m2mp::sodium`, from `M2PLAY_SODIUM_DIR` or from the system (pkg-config), and stops with a clear message when there is none; it no longer looks into a folder outside this repository.
- Documentation: the build and test commands of `secure/` run from the root of this repository; no page points to files outside it any more; `NOTICE` names libsodium as a separately installed component; small wording fixes.
- README: links M2MP – Native MultiOS directly, now that it is published.

### Fixed
- `test_companion.py`: the stand-in game ports are taken from free ports on 127.0.0.1 instead of the fixed 21000 and 23000; with a game server running on the same machine the guest tunnel could not listen there and the test failed.
- `secure/`: no gcc warning about the unused result of `sodium_init()` any more.

## [0.1.0] - 2026-12-02

### Added
- Initial repository layout and project files.
- Tunnel connections between the guest and the host companion are end-to-end encrypted (Noise NX, pinned host key) on all four connection paths; plaintext only with `--insecure-lan`.
- CI (`.github/workflows/ci.yml`): `tests/run_all.sh` and the C++ tests of `secure/` on Linux and macOS, companion and client windows on Windows, service tests on PHP 8.2 and 8.3, syntax checks.

### Fixed
- `test_tunnel_secure.py`: the echo server takes a port that is also free on 127.0.0.1, where the guest tunnel listens (the test failed when another program held that port).
