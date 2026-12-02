# secure: encrypted channel for Play Together

Noise NX handshake (`Noise_NX_25519_ChaChaPoly_BLAKE2b`) and ChaCha20-Poly1305 frames, built on libsodium.
The code is a pure byte transformer: no sockets, no threads. The same source runs in a game client, a game
server and the companion tool, and it is tested without a network.

- Initiator (client) sends `-> e`, responder (server) answers `<- e, ee, s, es`. The initiator learns the
  server's static key and checks it against a pinned key (invitation code, lobby entry, or a key remembered
  on first contact).
- After the handshake every message is a frame: 16-bit little-endian ciphertext length, ciphertext, 16-byte
  tag. The nonce is a per-direction counter, so replayed or reordered frames fail.
- Tampering, replay and a wrong pinned key end the session; the caller drops the connection.

## Layout

| Path | Content |
|---|---|
| `include/m2mp_secure_channel.h`, `src/m2mp_secure_channel.cpp` | C++ API (`m2mp::secure::Channel`, key helpers) |
| `include/m2play_secure_c.h`, `src/m2play_secure_c.cpp` | plain C API, built as the shared library `m2play_secure_c` |
| `python/m2play_secure.py` | ctypes wrapper (`Channel.initiator(pinned_server_key=...)`, `Channel.responder(...)`) |
| `tests/` | C++ unit tests, interop peer for the Python tests |
| `python/test_m2play_secure.py` | Python tests: handshake, frames, pin, forgery, interop with the C++ peer |

## Requirements

- CMake 3.20 or newer, a C++20 compiler (Apple clang, GCC, MSVC), Python 3.9 or newer for the wrapper.
- **libsodium** (ISC license). CMake looks in this order: an existing target `m2mp::sodium` (the M2MP build
  provides it), a folder given as `-DM2PLAY_SODIUM_DIR=<dir>` whose `CMakeLists.txt` defines that target, and
  finally the libsodium that `pkg-config` finds (`brew install libsodium`, `apt install libsodium-dev`).

## Build and test

```
cmake -S extern/m2play/secure -B build/secure
cmake --build build/secure
ctest --test-dir build/secure --output-on-failure
```

`ctest` runs the C++ tests and the Python tests. To run the Python tests by hand:

```
M2PLAY_SECURE_LIB=build/secure/libm2play_secure_c.dylib \
M2PLAY_SECURE_PEER=build/secure/m2play_secure_interop_peer \
python3 extern/m2play/secure/python/test_m2play_secure.py
```

(`.so` on Linux, `m2play_secure_c.dll` on Windows.)

## Use from Python

```python
import m2play_secure as ms

pub, sec = ms.generate_keypair()                 # server key pair
srv = ms.Channel.responder(sec, pub)
cli = ms.Channel.initiator(pinned_server_key=pub)

srv.feed(cli.take_output())                      # hello
cli.feed(srv.take_output())                      # reply; raises PinMismatch for another key
cli.seal(b"hello"); srv.feed(cli.take_output())
srv.take_plain()                                 # b"hello"
```

The wrapper finds the library through the environment variable `M2PLAY_SECURE_LIB`, then next to the script,
then in `build/secure`. `feed()` raises `SecureError` on a forged or replayed frame: close the connection.

## Use from C++ in another project

```cmake
add_subdirectory(extern/m2play/secure)
target_link_libraries(my_target PRIVATE m2mp::secure)
```

The M2MP client and server build against this folder. The old path `shared/m2mp_secure` only holds forwarding
files for project files that still name it.

## Status

Tested on macOS arm64 (Apple clang). Linux and Windows builds are expected to work but have not been run for
this folder yet.

## License

MIT, see `../LICENSE`.
