#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 M2MP and contributors
"""Tests of the Python wrapper: handshake, frames, pin, forgery, and interop with the C++ peer
(tests/interop_peer, found next to the library or via env M2PLAY_SECURE_PEER)."""
import os
import subprocess
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import m2play_secure as ms  # noqa: E402


def find_peer():
    env = os.environ.get("M2PLAY_SECURE_PEER")
    cands = [Path(env)] if env else []
    lib = os.environ.get("M2PLAY_SECURE_LIB")
    if lib:
        cands.append(Path(lib).parent / "m2play_secure_interop_peer")
        cands.append(Path(lib).parent / "m2play_secure_interop_peer.exe")
    return next((c for c in cands if c.is_file()), None)


def read_exact(f, n):
    out = b""
    while len(out) < n:
        b = f.read(n - len(out))
        if not b:
            raise EOFError
        out += b
    return out


class WrapperTests(unittest.TestCase):
    def setUp(self):
        self.pub, self.sec = ms.generate_keypair()

    def test_keys(self):
        self.assertEqual(ms.public_from_secret(self.sec), self.pub)
        self.assertNotEqual(ms.generate_keypair()[0], self.pub)

    def test_handshake_and_frames(self):
        for step in (1, 7, 1000):
            cli = ms.Channel.initiator(self.pub)
            srv = ms.Channel.responder(self.sec, self.pub)
            hello = cli.take_output()
            for i in range(0, len(hello), step):
                srv.feed(hello[i:i + step])
            reply = srv.take_output()
            for i in range(0, len(reply), step):
                cli.feed(reply[i:i + step])
            self.assertTrue(cli.established and srv.established)
            self.assertEqual(cli.remote_static, self.pub)
            self.assertEqual(cli.handshake_hash, srv.handshake_hash)
            cli.seal(b"login packet")
            srv.feed(cli.take_output())
            self.assertEqual(srv.take_plain(), b"login packet")
            srv.seal(b"a" * 40000)  # several frames
            cli.feed(srv.take_output())
            self.assertEqual(cli.take_plain(), b"a" * 40000)

    def test_pin_mismatch(self):
        other_pub, _ = ms.generate_keypair()
        cli = ms.Channel.initiator(other_pub)
        srv = ms.Channel.responder(self.sec, self.pub)
        srv.feed(cli.take_output())
        with self.assertRaises(ms.PinMismatch):
            cli.feed(srv.take_output())

    def test_tamper_and_replay(self):
        cli, srv = ms.handshake_pair(self.sec, self.pub)
        cli.seal(b"one")
        frame = cli.take_output()
        bad = bytearray(frame)
        bad[-1] ^= 1
        with self.assertRaises(ms.SecureError):
            srv.feed(bytes(bad))
        self.assertEqual(srv.state, ms.STATE_FAILED)
        cli, srv = ms.handshake_pair(self.sec, self.pub)
        cli.seal(b"one")
        frame = cli.take_output()
        srv.feed(frame)
        with self.assertRaises(ms.SecureError):
            srv.feed(frame)  # replay

    def test_bad_hello(self):
        srv = ms.Channel.responder(self.sec, self.pub)
        with self.assertRaises(ms.SecureError):
            srv.feed(b"GET / HTTP/1.1\r\n" + b"x" * 40)

    def test_seal_before_established(self):
        with self.assertRaises(ms.SecureError):
            ms.Channel.initiator().seal(b"x")

    def test_interop_cpp_responder(self):
        peer = find_peer()
        if not peer:
            self.skipTest("interop peer not built")
        p = subprocess.Popen([str(peer), "responder", self.sec.hex(), self.pub.hex()],
                             stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        try:
            cli = ms.Channel.initiator(self.pub)
            p.stdin.write(cli.take_output())
            p.stdin.flush()
            cli.feed(read_exact(p.stdout, 96))
            self.assertTrue(cli.established)
            msg = b"hello from python"
            cli.seal(msg)
            p.stdin.write(cli.take_output())
            p.stdin.flush()
            cli.feed(read_exact(p.stdout, 2 + len(msg) + 16))
            self.assertEqual(cli.take_plain(), msg[::-1])
        finally:
            p.stdin.close()
            p.wait(timeout=10)
            p.stdout.close()

    def test_interop_cpp_initiator(self):
        peer = find_peer()
        if not peer:
            self.skipTest("interop peer not built")
        p = subprocess.Popen([str(peer), "initiator", self.pub.hex()], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        try:
            srv = ms.Channel.responder(self.sec, self.pub)
            srv.feed(read_exact(p.stdout, 37))
            p.stdin.write(srv.take_output())
            p.stdin.flush()
            msg = b"from-cpp"
            srv.feed(read_exact(p.stdout, 2 + len(msg) + 16))
            self.assertEqual(srv.take_plain(), msg)
            srv.seal(msg[::-1])
            p.stdin.write(srv.take_output())
            p.stdin.flush()
            self.assertEqual(p.wait(timeout=10), 0)
        finally:
            p.stdin.close()
            p.stdout.close()
            if p.poll() is None:
                p.kill()


if __name__ == "__main__":
    unittest.main()
