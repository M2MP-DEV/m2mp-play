#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 M2MP and contributors
"""Encrypted tunnel connections (Noise NX between the two companions), 127.0.0.1 only, no service needed.

A dummy echo server stands in for the game. Direct path: guest tunnel -> host tunnel port -> echo.
Relay path: the same through an in-memory stand-in of the service's relay channel.
Skipped when the secure channel library is not built (M2PLAY_SECURE_LIB, see secure/README.md).
    python3 -m unittest discover companion/tests
"""
import base64
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.dirname(HERE))
import m2play_companion as mo  # noqa: E402
import m2play_net as net  # noqa: E402

try:
    SECURE = net.secure_lib()
except net.SecureUnavailable as e:
    SECURE = None
    WHY = str(e)

MARK = b"GAME-SECRET-MARKER-0123456789"


def _free_on_ipv4(port):
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind(("127.0.0.1", port))
        return True
    except OSError:
        return False
    finally:
        s.close()


class Echo:
    """Game stand-in: echoes everything; keeps what it received."""

    def __init__(self, host="127.0.0.1"):
        for _ in range(50):
            self.s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET)
            self.s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.s.bind((host, 0))
            self.port = self.s.getsockname()[1]
            if ":" not in host or _free_on_ipv4(self.port):
                break   # the guest tunnel listens on 127.0.0.1 with the same port: it must be free there too
            self.s.close()
        self.s.listen(8)
        self.received = bytearray()
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c):
        try:
            while True:
                d = c.recv(65536)
                if not d:
                    break
                self.received += d
                c.sendall(d)
        except OSError:
            pass
        c.close()

    def close(self):
        self.s.close()


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def exchange(port, payload, timeout=20):
    """Sends payload, returns what comes back until the peer closes or the payload is complete."""
    c = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    got = b""
    try:
        threading.Thread(target=lambda: _send(c, payload), daemon=True).start()
        while len(got) < len(payload):
            d = c.recv(65536)
            if not d:
                break
            got += d
    except OSError:
        pass
    finally:
        c.close()
    return got


def _send(c, payload):
    try:
        c.sendall(payload)
    except OSError:
        pass


class Proxy:
    """TCP proxy in front of the host tunnel that records the guest->host bytes and can flip one bit."""

    def __init__(self, target_port, flip_at=None):
        self.target = target_port
        self.flip_at = flip_at
        self.seen = bytearray()
        self.s = socket.socket()
        self.s.bind(("127.0.0.1", 0))
        self.s.listen(8)
        self.port = self.s.getsockname()[1]
        threading.Thread(target=self._loop, daemon=True).start()

    def _loop(self):
        while True:
            try:
                c, _ = self.s.accept()
            except OSError:
                return
            up = socket.create_connection(("127.0.0.1", self.target))
            threading.Thread(target=self._pipe, args=(c, up, True), daemon=True).start()
            threading.Thread(target=self._pipe, args=(up, c, False), daemon=True).start()

    def _pipe(self, a, b, forward):
        n = 0
        try:
            while True:
                d = a.recv(4096)
                if not d:
                    break
                if forward:
                    self.seen += d
                    if self.flip_at is not None and n <= self.flip_at < n + len(d):
                        d = bytearray(d)
                        d[self.flip_at - n] ^= 1
                        d = bytes(d)
                    n += len(d)
                b.sendall(d)
        except OSError:
            pass
        for s in (a, b):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def close(self):
        self.s.close()


class FakeRelayService:
    """In-memory stand-in of the service's relay channel (send/recv per direction); keeps every body."""

    def __init__(self):
        self.msgs = {"h2c": [], "c2h": []}
        self.cv = threading.Condition()
        self.bodies = []

    def call(self, method, path, body=None):
        if method == "POST" and path.endswith("/send"):
            with self.cv:
                self.msgs[body["dir"]].append(body["body"])
                self.bodies.append(body["body"])
                self.cv.notify_all()
            return {}
        d = path.split("dir=")[1].split("&")[0]
        after = int(path.split("after=")[1].split("&")[0])
        end = time.time() + 1.0
        with self.cv:
            while len(self.msgs[d]) <= after and time.time() < end:
                self.cv.wait(0.1)
            return {"messages": [{"seq": i + 1, "body": b} for i, b in enumerate(self.msgs[d]) if i + 1 > after]}


def direct_route(host, key_pub, gid, secret):
    return {"kind": "lan", "host": "127.0.0.1", "port": host.port, "gid": gid, "secret": secret, "pin": key_pub}


@unittest.skipIf(SECURE is None, "secure channel library not available")
class SecureTunnelTest(unittest.TestCase):
    def setUp(self):
        self.pub, self.sec = SECURE.generate_keypair()
        self.echo = Echo("::1")   # like the real game on the host; the guest listens on 127.0.0.1 with the same port
        self.closers = [self.echo]

    def tearDown(self):
        for c in self.closers:
            c.close()

    def host(self):
        h = net.TunnelHost([self.echo.port], game_host="::1", bind_port=0, key=(self.pub, self.sec))
        self.closers.append(h)
        return h

    def guest(self, route):
        g = net.GuestTunnel([self.echo.port], route)
        self.closers.append(g)
        return g, self.echo.port

    def test_direct_roundtrip_and_large_transfer(self):
        h = self.host()
        gid, secret = h.add_guest()
        _, lport = self.guest(direct_route(h, self.pub, gid, secret))
        self.assertEqual(exchange(lport, b"hello"), b"hello")
        big = os.urandom(3 * 1024 * 1024)
        self.assertEqual(exchange(lport, big, timeout=60), big)

    def test_wire_carries_no_plaintext(self):
        h = self.host()
        gid, secret = h.add_guest()
        proxy = Proxy(h.port)
        self.closers.append(proxy)
        route = direct_route(h, self.pub, gid, secret)
        route["port"] = proxy.port
        _, lport = self.guest(route)
        payload = MARK * 50
        self.assertEqual(exchange(lport, payload), payload)
        self.assertNotIn(MARK, bytes(proxy.seen))
        self.assertGreater(len(proxy.seen), len(payload))

    def test_wrong_pin_refused(self):
        h = self.host()
        gid, secret = h.add_guest()
        other_pub, _ = SECURE.generate_keypair()
        g, lport = self.guest(direct_route(h, other_pub, gid, secret))
        self.assertEqual(exchange(lport, b"hello", timeout=10), b"")
        self.assertTrue(g.pin_failed)
        self.assertEqual(bytes(self.echo.received), b"")

    def test_tampering_closes(self):
        h = self.host()
        gid, secret = h.add_guest()
        # guest->host: 50 bytes of tunnel auth, ~48 bytes handshake hello, then frames; flip a bit inside the first frame
        proxy = Proxy(h.port, flip_at=140)
        self.closers.append(proxy)
        route = direct_route(h, self.pub, gid, secret)
        route["port"] = proxy.port
        _, lport = self.guest(route)
        payload = b"x" * 4000
        self.assertNotEqual(exchange(lport, payload, timeout=10), payload)
        self.assertEqual(bytes(self.echo.received), b"")

    def test_plain_client_refused_by_secure_host(self):
        h = self.host()
        gid, secret = h.add_guest()
        with self.assertRaises(ConnectionError):   # require: a plain MAC is refused, there is no downgrade
            net.tunnel_connect("127.0.0.1", h.port, gid, secret, self.echo.port)
        # a secure MAC followed by plaintext instead of a handshake does not get through either
        s = net.tunnel_connect("127.0.0.1", h.port, gid, secret, self.echo.port, secure=True)
        s.settimeout(10)
        s.sendall(b"plain game data" * 10)
        try:
            data = s.recv(100)
        except OSError:
            data = b""
        s.close()
        self.assertEqual(data, b"")
        self.assertEqual(bytes(self.echo.received), b"")

    def test_secure_guest_against_plain_only_host_refused(self):
        h = net.TunnelHost([self.echo.port], game_host="::1", bind_port=0, insecure=True)   # old host, no key
        self.closers.append(h)
        gid, secret = h.add_guest()
        with self.assertRaises(ConnectionError):
            net.tunnel_open("127.0.0.1", h.port, gid, secret, self.echo.port, self.pub)

    def test_prefer_host_serves_secure_and_old_plain_guests(self):
        h = net.TunnelHost([self.echo.port], game_host="::1", bind_port=0, key=(self.pub, self.sec), insecure=True)
        self.closers.append(h)
        gid, secret = h.add_guest()
        _, lport = self.guest(direct_route(h, self.pub, gid, secret))
        self.assertEqual(exchange(lport, b"secure guest"), b"secure guest")
        self.closers.pop().close()
        old = {"kind": "lan", "host": "127.0.0.1", "port": h.port, "gid": gid, "secret": secret, "insecure": True}
        _, lport = self.guest(old)
        self.assertEqual(exchange(lport, b"old guest"), b"old guest")
        # the control ping of an old guest works against every host
        self.assertTrue(net.tunnel_ping("127.0.0.1", h.port, gid, secret))

    def test_plaintext_needs_explicit_flag(self):
        with self.assertRaises(ValueError):
            net.TunnelHost([self.echo.port], bind_port=0)
        with self.assertRaises(ValueError):
            net.GuestTunnel([self.echo.port], {"kind": "lan", "host": "127.0.0.1", "port": 1, "gid": "00", "secret": "00"})
        with self.assertRaises(ValueError):
            net.RelayLink(FakeRelayService(), "c", "guest")
        h = net.TunnelHost([self.echo.port], game_host="::1", bind_port=0, insecure=True)
        self.closers.append(h)
        gid, secret = h.add_guest()
        route = {"kind": "lan", "host": "127.0.0.1", "port": h.port, "gid": gid, "secret": secret, "insecure": True}
        _, lport = self.guest(route)
        self.assertEqual(exchange(lport, b"plain"), b"plain")

    def relay(self, pin, host_key=True, host_insecure=False):
        """Game stand-in on ::1 (host side), guest ports on 127.0.0.1, the relay in between.
        pin None: plaintext guest (old version)."""
        self.echo6 = self.echo
        svc = FakeRelayService()
        host_link = net.RelayLink(svc, "c1", "host", [self.echo6.port], "::1", key=(self.pub, self.sec) if host_key else None,
                                  insecure=host_insecure)
        guest_link = net.RelayLink(svc, "c1", "guest", pin=pin, insecure=pin is None)
        self.closers += [host_link, guest_link]
        g = net.GuestTunnel([self.echo6.port], {"kind": "relay", "link": guest_link})
        self.closers.append(g)
        return svc

    def test_relay_prefer_host_serves_old_plain_guest(self):
        self.relay(None, host_insecure=True)
        self.assertEqual(exchange(self.echo6.port, b"old guest", timeout=20), b"old guest")

    def test_relay_require_host_refuses_plain_guest(self):
        self.relay(None)
        self.assertEqual(exchange(self.echo6.port, b"old guest", timeout=8), b"")
        self.assertEqual(bytes(self.echo6.received), b"")

    def test_relay_old_host_refuses_secure_guest(self):
        self.relay(self.pub, host_key=False, host_insecure=True)
        self.assertEqual(exchange(self.echo6.port, b"hello", timeout=8), b"")
        self.assertEqual(bytes(self.echo6.received), b"")

    def test_relay_prefer_host_serves_secure_guest(self):
        self.relay(self.pub, host_insecure=True)
        self.assertEqual(exchange(self.echo6.port, b"hello", timeout=20), b"hello")

    def test_relay_ciphertext_only(self):
        svc = self.relay(self.pub)
        payload = MARK * 200
        self.assertEqual(exchange(self.echo6.port, payload), payload)
        big = os.urandom(300000)
        self.assertEqual(exchange(self.echo6.port, big, timeout=60), big)
        seen = b"".join(base64.b64decode(f[3]) for b in svc.bodies for f in json.loads(b) if f[1] == "d" and f[3])
        self.assertGreater(len(seen), len(payload))
        self.assertNotIn(MARK, seen)

    def test_relay_wrong_pin_refused(self):
        other_pub, _ = SECURE.generate_keypair()
        self.relay(other_pub)
        self.assertEqual(exchange(self.echo6.port, b"hello", timeout=10), b"")
        self.assertEqual(bytes(self.echo6.received), b"")


@unittest.skipIf(SECURE is None, "secure channel library not available")
class CompanionKeyTest(unittest.TestCase):
    def test_key_is_created_once_and_owner_only(self):
        with tempfile.TemporaryDirectory() as d:
            pub1, sec1 = mo.load_tunnel_key(d)
            pub2, sec2 = mo.load_tunnel_key(d)
            self.assertEqual((pub1, sec1), (pub2, sec2))
            self.assertEqual(len(pub1), 32)
            if os.name == "posix":
                self.assertEqual(os.stat(os.path.join(d, "tunnel.key")).st_mode & 0o077, 0)

    def companion(self, security):
        c = mo.Companion.__new__(mo.Companion)
        c.security = security
        c.insecure = security != "require"
        return c

    NO_KEY = {"tunnel": {"gid": "00" * 16, "secret": "00" * 32, "candidates": []}, "ports": [1]}

    def test_old_host_without_key(self):
        with self.assertRaises(mo.ServiceError) as cm:
            self.companion("require").connect_route(self.NO_KEY)
        self.assertEqual(cm.exception.code, "tunnel_unsecured")
        for mode in ("prefer", "off"):   # old host: plain tunnel, so only the missing route is reported
            c = self.companion(mode)
            with self.assertRaises(mo.ServiceError) as cm:
                c.connect_route(self.NO_KEY)
            self.assertEqual(cm.exception.code, "no_route")
            self.assertFalse(c.guest_secure)

    def test_security_state(self):
        c = self.companion("require")
        c.tunnel_key = (b"a" * 32, b"b" * 32)
        self.assertEqual(c.tunnel_security_state(), "encrypted")
        c.security = "prefer"
        self.assertEqual(c.tunnel_security_state(), "encrypted_optional")
        c.tunnel_key = None
        self.assertEqual(c.tunnel_security_state(), "plain")


class NoLibraryTest(unittest.TestCase):
    def setUp(self):
        self.orig = net.secure_lib

        def missing():
            raise net.SecureUnavailable("not found")
        net.secure_lib = missing

    def tearDown(self):
        net.secure_lib = self.orig

    def companion(self, security):
        c = mo.Companion.__new__(mo.Companion)
        c.security = security
        c.insecure = security != "require"
        return c

    DOC = {"tunnel": {"gid": "00" * 16, "secret": "00" * 32, "candidates": [], "key": "ab" * 32}, "ports": [1]}

    def test_no_silent_plaintext_without_library(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaises(mo.ServiceError) as cm:
                mo.load_tunnel_key(d)
            self.assertEqual(cm.exception.code, "secure_unavailable")
        with self.assertRaises(mo.ServiceError) as cm:
            self.companion("require").connect_route(self.DOC)
        self.assertEqual(cm.exception.code, "secure_unavailable")

    def test_prefer_without_library_falls_back_to_plain(self):
        c = self.companion("prefer")
        with self.assertRaises(mo.ServiceError) as cm:
            c.connect_route(self.DOC)
        self.assertEqual(cm.exception.code, "no_route")   # not secure_unavailable: the plain tunnel is tried
        self.assertFalse(c.guest_secure)


if __name__ == "__main__":
    unittest.main()
