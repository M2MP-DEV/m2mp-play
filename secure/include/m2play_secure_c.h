// SPDX-License-Identifier: MIT
// Copyright (c) 2026 M2MP and contributors
//
// C API of the secure channel (Noise NX, X25519, ChaCha20-Poly1305) for other languages, for example Python ctypes.
// Plain types only. The channel is a byte transformer without sockets: feed what the socket delivered, send what
// m2ps_take_output returns, read decrypted data with m2ps_take_plain.
//
//   initiator: m2ps_new_initiator -> send take_output (hello) -> feed reply -> established
//   responder: m2ps_new_responder -> feed hello -> send take_output (reply) -> established
//   then: m2ps_seal(data) -> take_output -> send;   feed(socket bytes) -> take_plain
//
// The initiator learns the server's static key in the handshake; compare it with the pinned key
// (m2ps_remote_static, or m2ps_check_pin) before trusting the connection.
#ifndef M2PLAY_SECURE_C_H
#define M2PLAY_SECURE_C_H

#include <stddef.h>
#include <stdint.h>

#if defined(_WIN32) && defined(M2PS_BUILDING)
#define M2PS_API __declspec(dllexport)
#elif defined(_WIN32)
#define M2PS_API __declspec(dllimport)
#elif defined(__GNUC__)
#define M2PS_API __attribute__((visibility("default")))
#else
#define M2PS_API
#endif

#ifdef __cplusplus
extern "C" {
#endif

#define M2PS_KEY_BYTES 32
#define M2PS_HASH_BYTES 64
#define M2PS_MAX_FRAME_PLAIN 16384

// return codes
#define M2PS_OK 0
#define M2PS_ERR_ARG -1        // bad argument or wrong state
#define M2PS_ERR_PROTOCOL -2   // handshake error, forged or replayed frame: drop the connection
#define M2PS_ERR_PIN -4        // m2ps_check_pin: the server key is not the pinned one

// states of m2ps_state
#define M2PS_STATE_IDLE 0
#define M2PS_STATE_HANDSHAKE 1
#define M2PS_STATE_ESTABLISHED 2
#define M2PS_STATE_FAILED 3

typedef struct m2ps_channel m2ps_channel;

// Initialises libsodium; safe to call more than once. M2PS_OK or M2PS_ERR_ARG (no usable random source).
M2PS_API int m2ps_init(void);
// Version of this C API (1).
M2PS_API int m2ps_api_version(void);

// New static key pair (32 bytes each).
M2PS_API int m2ps_keygen(uint8_t pub[M2PS_KEY_BYTES], uint8_t sec[M2PS_KEY_BYTES]);
// Public key of a secret key.
M2PS_API int m2ps_public_from_secret(const uint8_t sec[M2PS_KEY_BYTES], uint8_t pub[M2PS_KEY_BYTES]);

// Client side. The hello is queued in the output. NULL on error.
M2PS_API m2ps_channel* m2ps_new_initiator(void);
// Server side with its static key pair. NULL on error.
M2PS_API m2ps_channel* m2ps_new_responder(const uint8_t sec[M2PS_KEY_BYTES], const uint8_t pub[M2PS_KEY_BYTES]);
M2PS_API void m2ps_free(m2ps_channel* ch);

// Bytes from the socket (any split). M2PS_OK, or M2PS_ERR_PROTOCOL (then m2ps_error says why).
M2PS_API int m2ps_feed(m2ps_channel* ch, const uint8_t* data, size_t len);
// Encrypts application data into frames in the output. Only when established.
M2PS_API int m2ps_seal(m2ps_channel* ch, const uint8_t* data, size_t len);

// Bytes waiting to be sent / decrypted bytes waiting to be read.
M2PS_API size_t m2ps_output_size(const m2ps_channel* ch);
M2PS_API size_t m2ps_plain_size(const m2ps_channel* ch);
// Moves up to cap bytes out of the queue into buf; the number moved is in *written. The rest stays queued.
// buf may be NULL with cap 0 to only ask.
M2PS_API int m2ps_take_output(m2ps_channel* ch, uint8_t* buf, size_t cap, size_t* written);
M2PS_API int m2ps_take_plain(m2ps_channel* ch, uint8_t* buf, size_t cap, size_t* written);

M2PS_API int m2ps_state(const m2ps_channel* ch);          // M2PS_STATE_*
M2PS_API int m2ps_is_established(const m2ps_channel* ch); // 1 or 0
// Text of the last error, valid until the next call on this channel. Empty if none.
M2PS_API const char* m2ps_error(const m2ps_channel* ch);

// Initiator, after established: the server static key proven in the handshake.
M2PS_API int m2ps_remote_static(const m2ps_channel* ch, uint8_t out[M2PS_KEY_BYTES]);
// M2PS_OK if the proven server key equals pinned (constant time), else M2PS_ERR_PIN.
M2PS_API int m2ps_check_pin(const m2ps_channel* ch, const uint8_t pinned[M2PS_KEY_BYTES]);
// Handshake hash (64 bytes), unique per session, for channel binding.
M2PS_API int m2ps_handshake_hash(const m2ps_channel* ch, uint8_t out[M2PS_HASH_BYTES]);

#ifdef __cplusplus
}
#endif
#endif
