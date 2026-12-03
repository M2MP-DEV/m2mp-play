// SPDX-License-Identifier: MIT
// Copyright (c) 2026 M2MP and contributors
#include "../include/m2mp_secure_channel.h"

#include <sodium.h>

#include <cstdio>
#include <cstring>

#ifdef _WIN32
#include <io.h>
#include <fcntl.h>
#include <sys/stat.h>
#else
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace m2mp::secure
{
	namespace
	{
		const char NOISE_NAME[] = "Noise_NX_25519_ChaChaPoly_BLAKE2b";
		const char PROLOGUE[] = "m2mp secure channel v1";
		const uint8_t MAGIC[4] = { 'M', '2', 'S', 'C' };
		constexpr size_t BLAKE2B_BLOCK = 128;

		void Hash(const uint8_t* a, size_t alen, const uint8_t* b, size_t blen, uint8_t out[HASH_BYTES])
		{
			crypto_generichash_state st;
			crypto_generichash_init(&st, nullptr, 0, HASH_BYTES);
			crypto_generichash_update(&st, a, alen);
			if (blen)
				crypto_generichash_update(&st, b, blen);
			crypto_generichash_final(&st, out, HASH_BYTES);
			sodium_memzero(&st, sizeof(st));	// holds HMAC key / ck material
		}

		// HMAC-BLAKE2b-512 as Noise defines it (RFC 2104 over HASH).
		void Hmac(const uint8_t* key, size_t keyLen, const uint8_t* data, size_t dataLen, uint8_t out[HASH_BYTES])
		{
			uint8_t k[BLAKE2B_BLOCK] = {};
			if (keyLen > BLAKE2B_BLOCK)
				Hash(key, keyLen, nullptr, 0, k);
			else
				memcpy(k, key, keyLen);

			uint8_t pad[BLAKE2B_BLOCK], inner[HASH_BYTES];
			for (size_t i = 0; i < BLAKE2B_BLOCK; ++i) pad[i] = k[i] ^ 0x36;
			Hash(pad, sizeof(pad), data, dataLen, inner);
			for (size_t i = 0; i < BLAKE2B_BLOCK; ++i) pad[i] = k[i] ^ 0x5c;
			Hash(pad, sizeof(pad), inner, sizeof(inner), out);
			sodium_memzero(k, sizeof(k));
			sodium_memzero(pad, sizeof(pad));
			sodium_memzero(inner, sizeof(inner));
		}

		void Hkdf2(const uint8_t ck[HASH_BYTES], const uint8_t* ikm, size_t ikmLen,
			uint8_t out1[HASH_BYTES], uint8_t out2[HASH_BYTES])
		{
			uint8_t temp[HASH_BYTES], buf[HASH_BYTES + 1];
			Hmac(ck, HASH_BYTES, ikm, ikmLen, temp);
			const uint8_t one = 0x01;
			Hmac(temp, HASH_BYTES, &one, 1, out1);
			memcpy(buf, out1, HASH_BYTES);
			buf[HASH_BYTES] = 0x02;
			Hmac(temp, HASH_BYTES, buf, sizeof(buf), out2);
			sodium_memzero(temp, sizeof(temp));
			sodium_memzero(buf, sizeof(buf));
		}

		void Nonce(uint64_t n, uint8_t out[crypto_aead_chacha20poly1305_IETF_NPUBBYTES])
		{
			memset(out, 0, crypto_aead_chacha20poly1305_IETF_NPUBBYTES);
			for (int i = 0; i < 8; ++i)
				out[4 + i] = static_cast<uint8_t>(n >> (8 * i));
		}

		bool Aead(bool seal, const uint8_t k[KEY_BYTES], uint64_t n, const uint8_t* ad, size_t adLen,
			const uint8_t* in, size_t inLen, uint8_t* out)
		{
			uint8_t nonce[crypto_aead_chacha20poly1305_IETF_NPUBBYTES];
			Nonce(n, nonce);
			unsigned long long outLen = 0;
			if (seal)
				return crypto_aead_chacha20poly1305_ietf_encrypt(out, &outLen, in, inLen, ad, adLen,
					nullptr, nonce, k) == 0;
			return crypto_aead_chacha20poly1305_ietf_decrypt(out, &outLen, nullptr, in, inLen, ad, adLen,
				nonce, k) == 0;
		}
	}

	bool Init()
	{
		return sodium_init() >= 0;
	}

	void KeyPair::Wipe()
	{
		sodium_memzero(sec, sizeof(sec));
		sodium_memzero(pub, sizeof(pub));
	}

	void GenerateKeyPair(KeyPair& out)
	{
		randombytes_buf(out.sec, sizeof(out.sec));
		crypto_scalarmult_base(out.pub, out.sec);
	}

	void RandomBytes(void* out, size_t n)
	{
		// idempotent; picks the best random source. A failed init leaves randombytes on its built-in source, so the
		// result is not needed here (gcc ignores a (void) cast on warn_unused_result).
		if (sodium_init() < 0) {}
		randombytes_buf(out, n);
	}

	std::string ToHex(const uint8_t* p, size_t n)
	{
		std::string s(n * 2 + 1, '\0');
		sodium_bin2hex(&s[0], s.size(), p, n);
		s.resize(n * 2);
		return s;
	}

	std::string DeviceHash(const std::string& deviceId)
	{
		std::string id(deviceId);
		for (auto& c : id)
			if (c >= 'A' && c <= 'F')
				c = static_cast<char>(c - 'A' + 'a');
		uint8_t h[32];
		crypto_generichash(h, sizeof(h), reinterpret_cast<const uint8_t*>(id.data()), id.size(), nullptr, 0);
		return ToHex(h, sizeof(h));
	}

	bool FromHex(const std::string& hex, uint8_t* out, size_t n)
	{
		size_t len = 0;
		return sodium_hex2bin(out, n, hex.c_str(), hex.size(), " \r\n\t", &len, nullptr) == 0 && len == n;
	}

	std::string Fingerprint(const uint8_t pub[KEY_BYTES])
	{
		uint8_t h[16];
		crypto_generichash(h, sizeof(h), pub, KEY_BYTES, nullptr, 0);
		return ToHex(h, sizeof(h));
	}

	void Mac256(const uint8_t* key, size_t keyLen, const char* label, const uint8_t* msg, size_t msgLen, uint8_t out[32])
	{
		// BLAKE2b keys are at most 64 bytes; longer keys are hashed first.
		uint8_t k[crypto_generichash_KEYBYTES_MAX];
		size_t kLen = keyLen;
		if (keyLen > sizeof(k) || keyLen < crypto_generichash_KEYBYTES_MIN)
		{
			crypto_generichash(k, sizeof(k), key, keyLen, nullptr, 0);
			kLen = sizeof(k);
		}
		else
			memcpy(k, key, keyLen);

		crypto_generichash_state st;
		crypto_generichash_init(&st, k, kLen, 32);
		const size_t labelLen = strlen(label);
		const uint8_t sep = 0;
		crypto_generichash_update(&st, reinterpret_cast<const uint8_t*>(label), labelLen);
		crypto_generichash_update(&st, &sep, 1);
		crypto_generichash_update(&st, msg, msgLen);
		crypto_generichash_final(&st, out, 32);
		sodium_memzero(&st, sizeof(st));
		sodium_memzero(k, sizeof(k));
	}

	bool LoadOrCreateKeyPair(const std::string& path, KeyPair& out, std::string* err)
	{
		return LoadOrCreateKeyPair(path, out, err, 0);
	}

	bool LoadOrCreateKeyPair(const std::string& path, KeyPair& out, std::string* err, int attempt)
	{
		auto setErr = [&](const std::string& e) { if (err) *err = e; return false; };

		if (FILE* f = fopen(path.c_str(), "rb"))
		{
			char buf[256] = {};
			const size_t n = fread(buf, 1, sizeof(buf) - 1, f);
			fclose(f);
			std::string hex(buf, n);
			const bool ok = FromHex(hex, out.sec, KEY_BYTES);
			sodium_memzero(buf, sizeof(buf));
			sodium_memzero(&hex[0], hex.size());
			if (!ok)
				return setErr("key file is damaged: " + path);
			crypto_scalarmult_base(out.pub, out.sec);
			return true;
		}

		// Written to a private temp file first, then put in place without
		// overwriting: a core starting at the same time never reads a half
		// written key, and the first one to finish wins (the others read it).
		GenerateKeyPair(out);
		std::string hex = ToHex(out.sec, KEY_BYTES) + "\n";
		uint8_t rnd[8];
		randombytes_buf(rnd, sizeof(rnd));
		const std::string tmp = path + ".tmp." + ToHex(rnd, sizeof(rnd));
#ifdef _WIN32
		int fd = _open(tmp.c_str(), _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY, _S_IREAD | _S_IWRITE);
		const bool written = fd >= 0 && _write(fd, hex.data(), static_cast<unsigned>(hex.size())) == static_cast<int>(hex.size());
		if (fd >= 0) _close(fd);
		const bool placed = written && rename(tmp.c_str(), path.c_str()) == 0;	// fails if it exists
#else
		int fd = open(tmp.c_str(), O_WRONLY | O_CREAT | O_EXCL, 0600);
		const bool written = fd >= 0 && write(fd, hex.data(), hex.size()) == static_cast<ssize_t>(hex.size())
			&& fsync(fd) == 0;
		if (fd >= 0) close(fd);
		const bool placed = written && link(tmp.c_str(), path.c_str()) == 0;	// fails if it exists
#endif
		remove(tmp.c_str());
		sodium_memzero(&hex[0], hex.size());
		if (!placed)
		{
			out.Wipe();
			// another core placed its key first: use that one
			if (written && attempt == 0)
				return LoadOrCreateKeyPair(path, out, err, 1);
			return setErr("cannot create key file: " + path);
		}
		return true;
	}

	// ------------------------------------------------------------------ Channel

	Channel::~Channel()
	{
		Reset();
	}

	void Channel::Reset()
	{
		WipeHandshake();
		sodium_memzero(&m_send, sizeof(m_send));
		sodium_memzero(&m_recv, sizeof(m_recv));
		m_s.Wipe();
		memset(m_rs, 0, sizeof(m_rs));
		memset(m_h, 0, sizeof(m_h));
		m_in.clear();
		m_out.clear();
		m_plain.clear();
		m_error.clear();
		m_state = State::Idle;
	}

	void Channel::WipeHandshake()
	{
		m_e.Wipe();
		sodium_memzero(m_re, sizeof(m_re));
		sodium_memzero(m_ck, sizeof(m_ck));
		sodium_memzero(&m_hs, sizeof(m_hs));
	}

	bool Channel::Fail(const char* why)
	{
		m_state = State::Failed;
		m_error = why;
		WipeHandshake();
		sodium_memzero(&m_send, sizeof(m_send));
		sodium_memzero(&m_recv, sizeof(m_recv));
		m_in.clear();
		m_plain.clear();
		return false;
	}

	void Channel::InitSymmetric()
	{
		memset(m_h, 0, sizeof(m_h));
		memcpy(m_h, NOISE_NAME, sizeof(NOISE_NAME) - 1);	// shorter than HASHLEN: zero padded
		memcpy(m_ck, m_h, sizeof(m_h));
		m_hs = Cipher();
		uint8_t prologue[sizeof(PROLOGUE) - 1 + sizeof(MAGIC) + 1];
		memcpy(prologue, PROLOGUE, sizeof(PROLOGUE) - 1);
		memcpy(prologue + sizeof(PROLOGUE) - 1, MAGIC, sizeof(MAGIC));
		prologue[sizeof(prologue) - 1] = CHANNEL_VERSION;
		MixHash(prologue, sizeof(prologue));
	}

	void Channel::MixHash(const uint8_t* data, size_t len)
	{
		uint8_t h[HASH_BYTES];
		Hash(m_h, HASH_BYTES, data, len, h);
		memcpy(m_h, h, HASH_BYTES);
	}

	void Channel::MixKey(const uint8_t* ikm, size_t len)
	{
		uint8_t ck[HASH_BYTES], k[HASH_BYTES];
		Hkdf2(m_ck, ikm, len, ck, k);
		memcpy(m_ck, ck, HASH_BYTES);
		memcpy(m_hs.k, k, KEY_BYTES);
		m_hs.n = 0;
		m_hs.has = true;
		sodium_memzero(ck, sizeof(ck));
		sodium_memzero(k, sizeof(k));
	}

	bool Channel::EncryptAndHash(const uint8_t* p, size_t len, std::vector<uint8_t>& out)
	{
		const size_t at = out.size();
		if (!m_hs.has)
		{
			out.insert(out.end(), p, p + len);
			MixHash(p, len);
			return true;
		}
		out.resize(at + len + TAG_BYTES);
		if (!Aead(true, m_hs.k, m_hs.n++, m_h, HASH_BYTES, p, len, &out[at]))
			return false;
		MixHash(&out[at], len + TAG_BYTES);
		return true;
	}

	bool Channel::DecryptAndHash(const uint8_t* c, size_t len, uint8_t* out)
	{
		if (!m_hs.has)
		{
			memcpy(out, c, len);
			MixHash(c, len);
			return true;
		}
		if (len < TAG_BYTES || !Aead(false, m_hs.k, m_hs.n++, m_h, HASH_BYTES, c, len, out))
			return false;
		MixHash(c, len);
		return true;
	}

	bool Channel::Dh(const uint8_t sec[KEY_BYTES], const uint8_t pub[KEY_BYTES], uint8_t out[KEY_BYTES])
	{
		// fails for low-order points (all-zero shared secret)
		return crypto_scalarmult(out, sec, pub) == 0;
	}

	void Channel::Split()
	{
		uint8_t k1[HASH_BYTES], k2[HASH_BYTES];
		Hkdf2(m_ck, nullptr, 0, k1, k2);
		Cipher& c1 = m_initiator ? m_send : m_recv;	// initiator -> responder
		Cipher& c2 = m_initiator ? m_recv : m_send;
		memcpy(c1.k, k1, KEY_BYTES); c1.n = 0; c1.has = true;
		memcpy(c2.k, k2, KEY_BYTES); c2.n = 0; c2.has = true;
		sodium_memzero(k1, sizeof(k1));
		sodium_memzero(k2, sizeof(k2));
		WipeHandshake();
		m_s.Wipe();	// the server's static secret is not needed after the handshake
		m_state = State::Established;
	}

	void Channel::StartInitiator()
	{
		Reset();
		m_initiator = true;
		m_state = State::Handshake;
		InitSymmetric();

		GenerateKeyPair(m_e);
		m_out.insert(m_out.end(), MAGIC, MAGIC + sizeof(MAGIC));
		m_out.push_back(CHANNEL_VERSION);
		m_out.insert(m_out.end(), m_e.pub, m_e.pub + KEY_BYTES);
		MixHash(m_e.pub, KEY_BYTES);
		EncryptAndHash(nullptr, 0, m_out);	// empty payload
	}

	void Channel::StartResponder(const KeyPair& serverStatic)
	{
		Reset();
		m_initiator = false;
		m_state = State::Handshake;
		m_s = serverStatic;
		InitSymmetric();
	}

	bool Channel::ReadHello()
	{
		if (m_in.size() < HELLO_BYTES)
			return true;
		if (memcmp(&m_in[0], MAGIC, sizeof(MAGIC)) != 0)
			return Fail("not a secure channel client");
		if (m_in[4] != CHANNEL_VERSION)
			return Fail("unsupported secure channel version");

		memcpy(m_re, &m_in[5], KEY_BYTES);
		m_in.erase(m_in.begin(), m_in.begin() + HELLO_BYTES);
		MixHash(m_re, KEY_BYTES);
		DecryptAndHash(nullptr, 0, nullptr);	// empty payload

		// <- e, ee, s, es
		uint8_t dh[KEY_BYTES];
		GenerateKeyPair(m_e);
		m_out.insert(m_out.end(), m_e.pub, m_e.pub + KEY_BYTES);
		MixHash(m_e.pub, KEY_BYTES);
		if (!Dh(m_e.sec, m_re, dh))
			return Fail("bad client key");
		MixKey(dh, KEY_BYTES);
		if (!EncryptAndHash(m_s.pub, KEY_BYTES, m_out))
			return Fail("encrypt failed");
		if (!Dh(m_s.sec, m_re, dh))
			return Fail("bad client key");
		MixKey(dh, KEY_BYTES);
		sodium_memzero(dh, sizeof(dh));
		if (!EncryptAndHash(nullptr, 0, m_out))
			return Fail("encrypt failed");
		Split();
		return true;
	}

	bool Channel::ReadReply()
	{
		if (m_in.size() < REPLY_BYTES)
			return true;

		const uint8_t* p = &m_in[0];
		uint8_t dh[KEY_BYTES];
		memcpy(m_re, p, KEY_BYTES);
		MixHash(m_re, KEY_BYTES);
		if (!Dh(m_e.sec, m_re, dh))
			return Fail("bad server key");
		MixKey(dh, KEY_BYTES);
		if (!DecryptAndHash(p + KEY_BYTES, KEY_BYTES + TAG_BYTES, m_rs))
			return Fail("server handshake does not verify");
		if (!Dh(m_e.sec, m_rs, dh))
			return Fail("bad server key");
		MixKey(dh, KEY_BYTES);
		sodium_memzero(dh, sizeof(dh));
		uint8_t none[TAG_BYTES];	// empty payload; sized for the analyzers
		if (!DecryptAndHash(p + KEY_BYTES + KEY_BYTES + TAG_BYTES, TAG_BYTES, none))
			return Fail("server handshake does not verify");
		m_in.erase(m_in.begin(), m_in.begin() + REPLY_BYTES);
		Split();
		return true;
	}

	bool Channel::ReadFrames()
	{
		size_t pos = 0;
		while (m_in.size() - pos >= 2)
		{
			const size_t len = m_in[pos] | (static_cast<size_t>(m_in[pos + 1]) << 8);
			if (len < TAG_BYTES || len > MAX_FRAME_PLAIN + TAG_BYTES)
				return Fail("bad frame length");
			if (m_in.size() - pos - 2 < len)
				break;

			if (m_recv.n == UINT64_MAX)
				return Fail("nonce exhausted");
			const size_t at = m_plain.size();
			m_plain.resize(at + len - TAG_BYTES);
			// the length prefix is authenticated as associated data
			if (!Aead(false, m_recv.k, m_recv.n++, &m_in[pos], 2, &m_in[pos + 2], len, m_plain.data() + at))
				return Fail("frame does not verify");
			pos += 2 + len;
		}
		m_in.erase(m_in.begin(), m_in.begin() + pos);
		return true;
	}

	bool Channel::Feed(const uint8_t* data, size_t len)
	{
		if (m_state == State::Failed || m_state == State::Idle)
			return false;
		m_in.insert(m_in.end(), data, data + len);

		if (m_state == State::Handshake)
		{
			if (!(m_initiator ? ReadReply() : ReadHello()))
				return false;
			if (m_state == State::Handshake)
			{
				// a handshake message never exceeds this; more is garbage
				if (m_in.size() > REPLY_BYTES + HELLO_BYTES)
					return Fail("handshake too long");
				return true;
			}
		}
		return ReadFrames();
	}

	bool Channel::Seal(const uint8_t* data, size_t len)
	{
		if (m_state != State::Established)
			return false;
		while (len > 0)
		{
			const size_t chunk = len < MAX_FRAME_PLAIN ? len : MAX_FRAME_PLAIN;
			if (m_send.n == UINT64_MAX)
				return Fail("nonce exhausted");
			const size_t clen = chunk + TAG_BYTES;
			const size_t at = m_out.size();
			m_out.resize(at + 2 + clen);
			m_out[at] = static_cast<uint8_t>(clen & 0xff);
			m_out[at + 1] = static_cast<uint8_t>(clen >> 8);
			if (!Aead(true, m_send.k, m_send.n++, &m_out[at], 2, data, chunk, &m_out[at + 2]))
				return Fail("encrypt failed");
			data += chunk;
			len -= chunk;
		}
		return true;
	}
}
