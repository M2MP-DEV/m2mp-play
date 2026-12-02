// SPDX-License-Identifier: MIT
// Copyright (c) 2026 M2MP and contributors
//
// Peer for the Python interop test: speaks the secure channel over stdin/stdout.
//   interop_peer responder <secret hex> <public hex>   echoes every received message back, reversed
//   interop_peer initiator <pinned public hex>         sends "from-cpp", expects "ppc-morf" back, exit 0 = ok
#include "m2mp_secure_channel.h"

#include <cstdio>
#include <cstring>
#include <string>
#include <vector>

#ifdef _WIN32
#include <fcntl.h>
#include <io.h>
#else
#include <unistd.h>
#endif

using namespace m2mp::secure;

static void Flush(Channel& c)
{
	std::vector<uint8_t>& o = c.Output();
	if (!o.empty())
	{
		std::fwrite(o.data(), 1, o.size(), stdout);
		std::fflush(stdout);
		o.clear();
	}
}

static size_t ReadSome(uint8_t* buf, size_t cap)
{
#ifdef _WIN32
	const int n = _read(0, buf, static_cast<unsigned>(cap));
#else
	const ssize_t n = read(0, buf, cap);
#endif
	return n > 0 ? static_cast<size_t>(n) : 0;
}

int main(int argc, char** argv)
{
#ifdef _WIN32
	_setmode(0, _O_BINARY);
	_setmode(1, _O_BINARY);
#endif
	if (argc < 3 || !Init())
		return 2;
	const std::string mode = argv[1];
	Channel ch;
	KeyPair key;
	uint8_t pinned[KEY_BYTES];
	if (mode == "responder" && argc >= 4)
	{
		if (!FromHex(argv[2], key.sec, KEY_BYTES) || !FromHex(argv[3], key.pub, KEY_BYTES))
			return 2;
		ch.StartResponder(key);
	}
	else if (mode == "initiator")
	{
		if (!FromHex(argv[2], pinned, KEY_BYTES))
			return 2;
		ch.StartInitiator();
		Flush(ch);
	}
	else
		return 2;

	bool sent = false;
	uint8_t buf[4096];
	for (;;)
	{
		const size_t n = ReadSome(buf, sizeof(buf));
		if (!n)
			return mode == "initiator" ? 1 : 0;
		if (!ch.Feed(buf, n))
		{
			std::fprintf(stderr, "feed failed: %s\n", ch.Error().c_str());
			return 1;
		}
		if (mode == "responder")
		{
			if (ch.IsEstablished() && !ch.Plain().empty())
			{
				std::vector<uint8_t> rev(ch.Plain().rbegin(), ch.Plain().rend());
				ch.Plain().clear();
				ch.Seal(rev.data(), rev.size());
			}
			Flush(ch);
		}
		else
		{
			if (ch.IsEstablished() && !sent)
			{
				if (std::memcmp(ch.RemoteStatic(), pinned, KEY_BYTES) != 0)
					return 3;
				const char msg[] = "from-cpp";
				ch.Seal(reinterpret_cast<const uint8_t*>(msg), sizeof(msg) - 1);
				Flush(ch);
				sent = true;
			}
			if (sent && ch.Plain().size() >= 8)
				return std::string(ch.Plain().begin(), ch.Plain().end()) == "ppc-morf" ? 0 : 4;
		}
	}
}
