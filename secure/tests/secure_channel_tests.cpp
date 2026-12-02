// SPDX-License-Identifier: MIT
// Copyright (c) 2026 M2MP and contributors
// Tests of the secure channel. No network: two Channel objects talk
// through byte vectors. Exit code 0 = all passed.
#include "m2mp_secure_channel.h"

#include <sodium.h>

#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <vector>

using namespace m2mp::secure;

static int g_failed = 0;
#define CHECK(c) do { if (!(c)) { std::printf("FAIL %s:%d  %s\n", __FILE__, __LINE__, #c); ++g_failed; } } while (0)

static std::vector<uint8_t> Take(Channel& c)
{
	std::vector<uint8_t> v;
	v.swap(c.Output());
	return v;
}

// Feeds in pieces of `step` bytes, as a TCP stream may split them.
static bool FeedSplit(Channel& c, const std::vector<uint8_t>& v, size_t step)
{
	for (size_t i = 0; i < v.size(); i += step)
		if (!c.Feed(v.data() + i, std::min(step, v.size() - i)))
			return false;
	return true;
}

static bool Connect(Channel& cli, Channel& srv, const KeyPair& key, size_t step = 1000)
{
	srv.StartResponder(key);
	cli.StartInitiator();
	if (!FeedSplit(srv, Take(cli), step)) return false;
	if (!FeedSplit(cli, Take(srv), step)) return false;
	return cli.IsEstablished() && srv.IsEstablished();
}

static void TestHandshakeAndData()
{
	KeyPair key; GenerateKeyPair(key);
	for (size_t step : { size_t(1), size_t(7), size_t(1000) })
	{
		Channel cli, srv;
		CHECK(Connect(cli, srv, key, step));
		CHECK(memcmp(cli.RemoteStatic(), key.pub, KEY_BYTES) == 0);
		CHECK(memcmp(cli.HandshakeHash(), srv.HandshakeHash(), HASH_BYTES) == 0);

		const char msg[] = "login packet";
		CHECK(cli.Seal(reinterpret_cast<const uint8_t*>(msg), sizeof(msg)));
		CHECK(FeedSplit(srv, Take(cli), step));
		CHECK(srv.Plain().size() == sizeof(msg) && memcmp(srv.Plain().data(), msg, sizeof(msg)) == 0);
		srv.Plain().clear();

		// several frames in one read, the other direction
		for (int i = 0; i < 3; ++i)
			CHECK(srv.Seal(reinterpret_cast<const uint8_t*>(msg), sizeof(msg)));
		CHECK(FeedSplit(cli, Take(srv), step));
		CHECK(cli.Plain().size() == 3 * sizeof(msg));
	}
}

static void TestLargePayload()
{
	KeyPair key; GenerateKeyPair(key);
	Channel cli, srv;
	CHECK(Connect(cli, srv, key));
	std::vector<uint8_t> big(100000);
	randombytes_buf(big.data(), big.size());
	CHECK(cli.Seal(big.data(), big.size()));
	CHECK(srv.Feed(cli.Output().data(), cli.Output().size()));
	CHECK(srv.Plain() == big);
}

static void TestTamperAndReplay()
{
	KeyPair key; GenerateKeyPair(key);
	{
		Channel cli, srv;
		CHECK(Connect(cli, srv, key));
		const uint8_t m[] = { 1, 2, 3, 4 };
		cli.Seal(m, sizeof(m));
		std::vector<uint8_t> f = Take(cli);
		f[5] ^= 0x01;
		CHECK(!srv.Feed(f.data(), f.size()));
		CHECK(srv.GetState() == Channel::State::Failed);
		CHECK(srv.Plain().empty());
	}
	{
		Channel cli, srv;
		CHECK(Connect(cli, srv, key));
		const uint8_t m[] = { 1, 2, 3, 4 };
		cli.Seal(m, sizeof(m));
		std::vector<uint8_t> f = Take(cli);
		CHECK(srv.Feed(f.data(), f.size()));
		CHECK(!srv.Feed(f.data(), f.size()));	// replay
	}
	{
		Channel cli, srv;
		CHECK(Connect(cli, srv, key));
		const uint8_t m[] = { 1, 2, 3, 4 };
		cli.Seal(m, sizeof(m));
		std::vector<uint8_t> f = Take(cli);
		f[0] ^= 0x01;	// length prefix is authenticated
		f.push_back(0);
		CHECK(!srv.Feed(f.data(), f.size()));
	}
	{
		// a frame sealed for the other direction must not verify
		Channel cli, srv;
		CHECK(Connect(cli, srv, key));
		const uint8_t m[] = { 9 };
		srv.Seal(m, sizeof(m));
		std::vector<uint8_t> f = Take(srv);
		CHECK(!srv.Feed(f.data(), f.size()));
	}
}

static void TestHandshakeAttacks()
{
	KeyPair key; GenerateKeyPair(key);
	{
		Channel srv;
		srv.StartResponder(key);
		const uint8_t legacy[64] = { 0x01, 0x02 };	// a legacy client's first bytes
		CHECK(!srv.Feed(legacy, sizeof(legacy)));
	}
	{
		// changed reply byte -> client refuses
		for (size_t i : { size_t(0), size_t(40), size_t(90) })
		{
			Channel cli, srv;
			srv.StartResponder(key);
			cli.StartInitiator();
			srv.Feed(cli.Output().data(), cli.Output().size());
			std::vector<uint8_t> r = Take(srv);
			r[i] ^= 0x80;
			CHECK(!cli.Feed(r.data(), r.size()));
			CHECK(!cli.IsEstablished());
		}
	}
	{
		// man in the middle with his own key: the handshake works, but the
		// client sees a different server key and the pin check refuses it
		KeyPair evil; GenerateKeyPair(evil);
		Channel cli, mitm;
		CHECK(Connect(cli, mitm, evil));
		CHECK(memcmp(cli.RemoteStatic(), key.pub, KEY_BYTES) != 0);
		CHECK(Fingerprint(cli.RemoteStatic()) != Fingerprint(key.pub));
	}
	{
		// low-order client key is refused
		Channel srv;
		srv.StartResponder(key);
		uint8_t hello[HELLO_BYTES] = { 'M', '2', 'S', 'C', CHANNEL_VERSION };	// e = all zero
		CHECK(!srv.Feed(hello, sizeof(hello)));
	}
	{
		// no data before the handshake ends
		Channel cli;
		cli.StartInitiator();
		const uint8_t m[] = { 1 };
		CHECK(!cli.Seal(m, 1));
	}
}

static void TestKnownAnswer()
{
	// RFC 7748 6.1, X25519 (checks the C fallback on every platform)
	uint8_t a[32], apubExpect[32], bpub[32], expect[32], out[32];
	FromHex("77076d0a7318a57d3c16c17251b26645df4c2f87ebc0992ab177fba51db92c2a", a, 32);
	FromHex("8520f0098930a754748b7ddcb43ef75a0dbf3a0d26381af4eba4a98eaa9b4e6a", apubExpect, 32);
	FromHex("de9edb7d7b7dc1b4d35b61c2ece435373f8343c85b78674dadfc7e146f882b4f", bpub, 32);
	FromHex("4a5d9d5ba4ce2de1728e3bf480350f25e07e21c947d19e3376f09b3c1e161742", expect, 32);
	CHECK(crypto_scalarmult_base(out, a) == 0);
	CHECK(memcmp(out, apubExpect, 32) == 0);
	CHECK(crypto_scalarmult(out, a, bpub) == 0);
	CHECK(memcmp(out, expect, 32) == 0);
}

static void TestMacAndHex()
{
	uint8_t k[32] = { 1 }, a[32], b[32], c[32];
	const uint8_t m[] = { 'x' };
	Mac256(k, 32, "ticket", m, 1, a);
	Mac256(k, 32, "ticket", m, 1, b);
	Mac256(k, 32, "hwid", m, 1, c);
	CHECK(memcmp(a, b, 32) == 0);
	CHECK(memcmp(a, c, 32) != 0);
	uint8_t back[32];
	CHECK(FromHex(ToHex(a, 32), back, 32) && memcmp(a, back, 32) == 0);
	CHECK(!FromHex("abc", back, 32));
}

static void TestKeyFile(const std::string& dir)
{
	const std::string path = dir + "/test_server.key";
	std::remove(path.c_str());
	KeyPair a, b;
	CHECK(LoadOrCreateKeyPair(path, a));
	CHECK(LoadOrCreateKeyPair(path, b));
	CHECK(memcmp(a.pub, b.pub, KEY_BYTES) == 0 && memcmp(a.sec, b.sec, KEY_BYTES) == 0);
	if (FILE* f = std::fopen(path.c_str(), "wb")) { std::fputs("broken", f); std::fclose(f); }
	std::string err;
	CHECK(!LoadOrCreateKeyPair(path, b, &err) && !err.empty());
	std::remove(path.c_str());
}

int main(int argc, char** argv)
{
	if (!Init()) { std::printf("FAIL sodium_init\n"); return 1; }
	TestKnownAnswer();
	TestMacAndHex();
	TestHandshakeAndData();
	TestLargePayload();
	TestTamperAndReplay();
	TestHandshakeAttacks();
	TestKeyFile(argc > 1 ? argv[1] : ".");
	std::printf("%s (%d failed, %zu-bit)\n", g_failed ? "FAILED" : "OK", g_failed, sizeof(void*) * 8);
	return g_failed ? 1 : 0;
}
