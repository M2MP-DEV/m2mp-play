// SPDX-License-Identifier: MIT
// Copyright (c) 2026 M2MP and contributors
#include "m2play_secure_c.h"
#include "m2mp_secure_channel.h"

#include <sodium.h>

#include <algorithm>
#include <cstring>
#include <new>

struct m2ps_channel
{
	m2mp::secure::Channel ch;
};

namespace
{
	using m2mp::secure::Channel;

	int Take(std::vector<uint8_t>& q, uint8_t* buf, size_t cap, size_t* written)
	{
		const size_t n = std::min(cap, q.size());
		if (n && !buf)
			return M2PS_ERR_ARG;
		if (n)
		{
			std::memcpy(buf, q.data(), n);
			q.erase(q.begin(), q.begin() + static_cast<std::ptrdiff_t>(n));
		}
		if (written)
			*written = n;
		return M2PS_OK;
	}
}

extern "C"
{
int m2ps_init(void) { return m2mp::secure::Init() ? M2PS_OK : M2PS_ERR_ARG; }
int m2ps_api_version(void) { return 1; }

int m2ps_keygen(uint8_t pub[M2PS_KEY_BYTES], uint8_t sec[M2PS_KEY_BYTES])
{
	if (!pub || !sec || !m2mp::secure::Init())
		return M2PS_ERR_ARG;
	m2mp::secure::KeyPair kp;
	m2mp::secure::GenerateKeyPair(kp);
	std::memcpy(pub, kp.pub, M2PS_KEY_BYTES);
	std::memcpy(sec, kp.sec, M2PS_KEY_BYTES);
	kp.Wipe();
	return M2PS_OK;
}

int m2ps_public_from_secret(const uint8_t sec[M2PS_KEY_BYTES], uint8_t pub[M2PS_KEY_BYTES])
{
	if (!sec || !pub || !m2mp::secure::Init())
		return M2PS_ERR_ARG;
	return crypto_scalarmult_base(pub, sec) == 0 ? M2PS_OK : M2PS_ERR_ARG;
}

m2ps_channel* m2ps_new_initiator(void)
{
	if (!m2mp::secure::Init())
		return nullptr;
	m2ps_channel* c = new (std::nothrow) m2ps_channel;
	if (c)
		c->ch.StartInitiator();
	return c;
}

m2ps_channel* m2ps_new_responder(const uint8_t sec[M2PS_KEY_BYTES], const uint8_t pub[M2PS_KEY_BYTES])
{
	if (!sec || !pub || !m2mp::secure::Init())
		return nullptr;
	m2ps_channel* c = new (std::nothrow) m2ps_channel;
	if (!c)
		return nullptr;
	m2mp::secure::KeyPair kp;
	std::memcpy(kp.pub, pub, M2PS_KEY_BYTES);
	std::memcpy(kp.sec, sec, M2PS_KEY_BYTES);
	c->ch.StartResponder(kp);
	kp.Wipe();
	return c;
}

void m2ps_free(m2ps_channel* ch) { delete ch; }

int m2ps_feed(m2ps_channel* ch, const uint8_t* data, size_t len)
{
	if (!ch || (len && !data))
		return M2PS_ERR_ARG;
	return ch->ch.Feed(data, len) ? M2PS_OK : M2PS_ERR_PROTOCOL;
}

int m2ps_seal(m2ps_channel* ch, const uint8_t* data, size_t len)
{
	if (!ch || (len && !data))
		return M2PS_ERR_ARG;
	return ch->ch.Seal(data, len) ? M2PS_OK : M2PS_ERR_ARG;
}

size_t m2ps_output_size(const m2ps_channel* ch)
{
	return ch ? const_cast<Channel&>(ch->ch).Output().size() : 0;
}

size_t m2ps_plain_size(const m2ps_channel* ch)
{
	return ch ? const_cast<Channel&>(ch->ch).Plain().size() : 0;
}

int m2ps_take_output(m2ps_channel* ch, uint8_t* buf, size_t cap, size_t* written)
{
	return ch ? Take(ch->ch.Output(), buf, cap, written) : M2PS_ERR_ARG;
}

int m2ps_take_plain(m2ps_channel* ch, uint8_t* buf, size_t cap, size_t* written)
{
	return ch ? Take(ch->ch.Plain(), buf, cap, written) : M2PS_ERR_ARG;
}

int m2ps_state(const m2ps_channel* ch)
{
	if (!ch)
		return M2PS_STATE_FAILED;
	switch (ch->ch.GetState())
	{
	case Channel::State::Idle: return M2PS_STATE_IDLE;
	case Channel::State::Handshake: return M2PS_STATE_HANDSHAKE;
	case Channel::State::Established: return M2PS_STATE_ESTABLISHED;
	default: return M2PS_STATE_FAILED;
	}
}

int m2ps_is_established(const m2ps_channel* ch) { return ch && ch->ch.IsEstablished() ? 1 : 0; }

const char* m2ps_error(const m2ps_channel* ch) { return ch ? ch->ch.Error().c_str() : "null channel"; }

int m2ps_remote_static(const m2ps_channel* ch, uint8_t out[M2PS_KEY_BYTES])
{
	if (!ch || !out || !ch->ch.IsEstablished() || !ch->ch.IsInitiator())
		return M2PS_ERR_ARG;
	std::memcpy(out, ch->ch.RemoteStatic(), M2PS_KEY_BYTES);
	return M2PS_OK;
}

int m2ps_check_pin(const m2ps_channel* ch, const uint8_t pinned[M2PS_KEY_BYTES])
{
	if (!ch || !pinned || !ch->ch.IsEstablished() || !ch->ch.IsInitiator())
		return M2PS_ERR_ARG;
	return sodium_memcmp(ch->ch.RemoteStatic(), pinned, M2PS_KEY_BYTES) == 0 ? M2PS_OK : M2PS_ERR_PIN;
}

int m2ps_handshake_hash(const m2ps_channel* ch, uint8_t out[M2PS_HASH_BYTES])
{
	if (!ch || !out || !ch->ch.IsEstablished())
		return M2PS_ERR_ARG;
	std::memcpy(out, ch->ch.HandshakeHash(), M2PS_HASH_BYTES);
	return M2PS_OK;
}
}
