// SPDX-License-Identifier: MIT
// Copyright (c) 2026 M2MP and contributors
// M2MP secure channel: replaces the legacy TEA packet
// encryption with fixed keys.
//
// Handshake: Noise_NX_25519_ChaChaPoly_BLAKE2b (noiseprotocol.org, rev. 34).
//   -> e
//   <- e, ee, s, es
// The client learns and authenticates the server's static key in message 2;
// the caller then checks it against a pin (invitation code, lobby, or a
// key remembered on first contact). Afterwards both directions are AEAD
// frames: u16 little-endian length of the ciphertext, then ChaCha20-Poly1305
// ciphertext and tag, nonce = per-direction counter (replay and reordering
// fail).
//
// The class is a pure byte transformer without sockets or threads, so the
// client (CNetworkStream) and the server (DESC) use the same code, and the
// tests run it without a network. Platform neutral, needs libsodium.
#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

namespace m2mp::secure
{
	constexpr size_t KEY_BYTES = 32;
	constexpr size_t HASH_BYTES = 64;
	constexpr size_t TAG_BYTES = 16;
	constexpr size_t MAX_FRAME_PLAIN = 16384;	// plaintext bytes per frame
	constexpr size_t HELLO_BYTES = 4 + 1 + KEY_BYTES;	// "M2SC", version, e
	constexpr size_t REPLY_BYTES = KEY_BYTES + (KEY_BYTES + TAG_BYTES) + TAG_BYTES;
	constexpr uint8_t CHANNEL_VERSION = 1;

	// libsodium init; safe to call more than once. false = no usable RNG.
	bool Init();

	struct KeyPair
	{
		uint8_t pub[KEY_BYTES] = {};
		uint8_t sec[KEY_BYTES] = {};
		void Wipe();
	};

	void GenerateKeyPair(KeyPair& out);
	// Reads the secret key (64 hex digits) from path, or creates the file with
	// a new key (owner read/write only) when it does not exist.
	bool LoadOrCreateKeyPair(const std::string& path, KeyPair& out, std::string* err = nullptr);
	bool LoadOrCreateKeyPair(const std::string& path, KeyPair& out, std::string* err, int attempt);

	// Cryptographic random bytes (session tickets and the like).
	void RandomBytes(void* out, size_t n);

	std::string ToHex(const uint8_t* p, size_t n);
	bool FromHex(const std::string& hex, uint8_t* out, size_t n);
	// Short printable fingerprint of a public key (for logs, invitation codes).
	std::string Fingerprint(const uint8_t pub[KEY_BYTES]);

	// Hex BLAKE2b-256 of a device id in lower case: the device hash of the
	// login tokens (server game/src/m2mp_login_token.h). Its first ten digits
	// name a remembered device in the lists.
	std::string DeviceHash(const std::string& deviceId);

	// Keyed BLAKE2b-256 with a context label: tickets, per-server ids.
	void Mac256(const uint8_t* key, size_t keyLen, const char* label,
		const uint8_t* msg, size_t msgLen, uint8_t out[32]);

	class Channel
	{
	public:
		enum class State { Idle, Handshake, Established, Failed };

		Channel() = default;
		~Channel();
		Channel(const Channel&) = delete;
		Channel& operator=(const Channel&) = delete;

		// Client side: queues the hello in Output().
		void StartInitiator();
		// Server side: waits for the hello. The key pair is copied.
		void StartResponder(const KeyPair& serverStatic);
		void Reset();

		// Feeds bytes from the socket. Handshake replies go to Output(),
		// decrypted data to Plain(). false = protocol error or forgery: drop
		// the connection (State() is Failed, Error() says why).
		bool Feed(const uint8_t* data, size_t len);

		// Encrypts application data into frames appended to Output().
		// Only once Established.
		bool Seal(const uint8_t* data, size_t len);

		std::vector<uint8_t>& Output() { return m_out; }
		std::vector<uint8_t>& Plain() { return m_plain; }

		State GetState() const { return m_state; }
		bool IsEstablished() const { return m_state == State::Established; }
		bool IsInitiator() const { return m_initiator; }
		const std::string& Error() const { return m_error; }

		// Server static key as proven in the handshake (client side).
		const uint8_t* RemoteStatic() const { return m_rs; }
		// Noise handshake hash: unique per session, for channel binding.
		const uint8_t* HandshakeHash() const { return m_h; }

	private:
		struct Cipher
		{
			uint8_t k[KEY_BYTES] = {};
			uint64_t n = 0;
			bool has = false;
		};

		void MixHash(const uint8_t* data, size_t len);
		void MixKey(const uint8_t* ikm, size_t len);
		bool EncryptAndHash(const uint8_t* p, size_t len, std::vector<uint8_t>& out);
		bool DecryptAndHash(const uint8_t* c, size_t len, uint8_t* out);
		bool Dh(const uint8_t sec[KEY_BYTES], const uint8_t pub[KEY_BYTES], uint8_t out[KEY_BYTES]);
		void InitSymmetric();
		void Split();
		bool Fail(const char* why);
		bool ReadHello();
		bool ReadReply();
		bool ReadFrames();
		void WipeHandshake();

		State m_state = State::Idle;
		bool m_initiator = false;
		std::string m_error;

		KeyPair m_s;			// own static (server only)
		KeyPair m_e;			// own ephemeral
		uint8_t m_re[KEY_BYTES] = {};	// remote ephemeral
		uint8_t m_rs[KEY_BYTES] = {};	// remote static (client side)
		uint8_t m_ck[HASH_BYTES] = {};
		uint8_t m_h[HASH_BYTES] = {};
		Cipher m_hs;			// handshake cipher state
		Cipher m_send, m_recv;	// transport

		std::vector<uint8_t> m_in;	// unprocessed socket bytes
		std::vector<uint8_t> m_out;	// bytes to send
		std::vector<uint8_t> m_plain;	// decrypted application data
	};
}
