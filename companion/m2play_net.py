#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 M2MP and contributors
"""Connection ways for hosting a game, standard library only.

The client only knows IPv4 and connects for login, world and every map
change to the address the server names (127.0.0.1 for an own world). A
guest therefore always goes through a local tunnel:

  guest client -> 127.0.0.1:<game port> (the guest's companion)
      -> way: home network | IPv6 direct | IPv4 with port mapping | relay
      -> host's tunnel port (a single port) -> 127.0.0.1:<game port> on the host

Only the auth and channel ports pass (never the cores' P2P ports). The
tunnel checks who may enter (HMAC over a random number of the host, the
secret only in the encrypted join answer). Every tunnel connection is then
end-to-end encrypted between the two companions (Noise NX through
extern/m2play/secure): the host proves its static tunnel key, the guest
pins it. This holds for all four ways and is independent of the game
protocol; a relay sees only ciphertext. Plaintext needs the explicit
insecure flag (local tests).

Parts: TunnelHost, GuestTunnel, RelayLink (through the matchmaking service),
PortMapper (PCP, NAT-PMP, UPnP-IGD), LAN search (UDP broadcast), address lookup.
"""
import base64
import hashlib
import hmac
import ipaddress
import json
import os
import re
import secrets
import socket
import struct
import subprocess
import sys
import threading
import time
import urllib.request
import xml.etree.ElementTree as ET

_SECURE_DIRS = (os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "secure", "python"),)

MAGIC = b"M2MPT1"
SECURE_TAG = b"S"      # appended to the MAC input by a guest that continues with the encrypted handshake
PORT_CONTROL = 0
PORT_LAN_JOIN = 0xFFFF
LAN_PORT = 11901
LAN_QUERY = b"M2MP-LAN1?"
LAN_REPLY = b"M2MP-LAN1!"
DEFAULT_TUNNEL_PORT = 11900


def log(msg):
    if os.environ.get("M2PLAY_DEBUG"):
        sys.stderr.write("[m2play_net] %s\n" % msg)


def game_ports(auth_port, channel_port):
    """The auth port and the channel ports (up to 4 channels, up to 10 cores
    each); the cores' P2P ports (14000 ...) are never part of it."""
    return [auth_port] + list(range(channel_port, channel_port + 40))


def listening_ports(host, ports, timeout=0.15):
    found = []
    for p in ports:
        try:
            with socket.create_connection((host, p), timeout=timeout):
                found.append(p)
        except OSError:
            pass
    return found


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed")
        buf += chunk
    return buf


def _recv_line(sock, limit=8192):
    buf = b""
    while not buf.endswith(b"\n"):
        c = sock.recv(1)
        if not c:
            raise ConnectionError("closed")
        buf += c
        if len(buf) > limit:
            raise ValueError("line too long")
    return buf


def splice(a, b):
    """Forwards between two sockets in both directions until one side closes."""
    def pump(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
    t = threading.Thread(target=pump, args=(b, a), daemon=True)
    t.start()
    pump(a, b)
    t.join(5)
    for s in (a, b):
        try:
            s.close()
        except OSError:
            pass


# ---- encryption of the tunnel connections ---------------------------------

class SecureUnavailable(Exception):
    """The secure channel library cannot be loaded."""


MAX_RELAY_QUEUE = 128      # data frames waiting for the relay before a pump waits
_secure_mod = None


def secure_lib():
    """The m2play_secure module (ctypes wrapper); SecureUnavailable with the reason if the library is missing."""
    global _secure_mod
    if _secure_mod is None:
        for d in _SECURE_DIRS:
            if os.path.isfile(os.path.join(d, "m2play_secure.py")) and d not in sys.path:
                sys.path.append(d)
        try:
            import m2play_secure
        except Exception as e:   # ImportError, OSError, SecureError
            raise SecureUnavailable(str(e))
        _secure_mod = m2play_secure
    return _secure_mod


class SecureConn:
    """One encrypted connection (Noise NX) with a lock: feed() and seal() may come from different threads."""

    def __init__(self, channel):
        self.chan = channel
        self.lock = threading.Lock()
        self.ready = threading.Event()

    @classmethod
    def initiator(cls, pinned):
        return cls(secure_lib().Channel.initiator(pinned_server_key=pinned))

    @classmethod
    def responder(cls, key):
        return cls(secure_lib().Channel.responder(key[1], key[0]))

    def hello(self):
        with self.lock:
            return self.chan.take_output()

    def feed(self, data):
        """(plain, out): decrypted bytes and bytes to send back. SecureError / PinMismatch: close the connection."""
        with self.lock:
            self.chan.feed(data)
            return self.chan.take_plain(), self.chan.take_output()

    def seal(self, data):
        with self.lock:
            self.chan.seal(data)
            return self.chan.take_output()

    @property
    def established(self):
        return self.chan.established

    def close(self):
        with self.lock:
            self.chan.close()


def _shutdown(*socks):
    for s in socks:
        try:
            s.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass


def secure_connect(sock, pinned, timeout=10.0):
    """Initiator handshake on a connected socket; (conn, plain bytes that arrived with the reply).
    Raises PinMismatch / SecureError / ConnectionError."""
    conn = SecureConn.initiator(pinned)
    sock.settimeout(timeout)
    sock.sendall(conn.hello())
    plain = b""
    while not conn.established:
        data = sock.recv(4096)
        if not data:
            raise ConnectionError("closed during the handshake")
        p, out = conn.feed(data)
        plain += p
        if out:
            sock.sendall(out)
    sock.settimeout(None)
    return conn, plain


def secure_accept(sock, key, timeout=10.0):
    """Responder handshake; (conn, plain bytes that arrived with the hello)."""
    conn = SecureConn.responder(key)
    sock.settimeout(timeout)
    plain = b""
    while not conn.established:
        data = sock.recv(4096)
        if not data:
            raise ConnectionError("closed during the handshake")
        p, out = conn.feed(data)
        plain += p
        if out:
            sock.sendall(out)
    sock.settimeout(None)
    return conn, plain


def secure_splice(wire, plain, conn, first=b""):
    """Carries bytes between the encrypted socket `wire` and the plain socket `plain` until one side
    closes or a frame fails to verify. sendall blocks, so a slow side slows the other one down."""
    wlock = threading.Lock()

    def wire_to_plain():
        try:
            if first:
                plain.sendall(first)
            while True:
                data = wire.recv(65536)
                if not data:
                    break
                p, out = conn.feed(data)
                if out:
                    with wlock:
                        wire.sendall(out)
                if p:
                    plain.sendall(p)
        except Exception as e:
            if not isinstance(e, OSError):
                log("secure: %s" % e)
        finally:
            _shutdown(wire, plain)

    def plain_to_wire():
        try:
            while True:
                data = plain.recv(16384)
                if not data:
                    break
                out = conn.seal(data)
                with wlock:
                    wire.sendall(out)
        except Exception as e:
            if not isinstance(e, OSError):
                log("secure: %s" % e)
        finally:
            _shutdown(wire, plain)

    t = threading.Thread(target=plain_to_wire, daemon=True)
    t.start()
    wire_to_plain()
    t.join(5)
    for s in (wire, plain):
        try:
            s.close()
        except OSError:
            pass
    conn.close()


# ---- host side of the tunnel -------------------------------------------------

class TunnelHost:
    """One port for all guests (IPv6 and IPv4). The check comes first, then
    the forwarding to exactly one allowed game port on the host."""

    def __init__(self, ports, game_host="127.0.0.1", bind_port=DEFAULT_TUNNEL_PORT, lan_join=None, key=None, insecure=False):
        """key: (public, secret) static tunnel key of this host. insecure=True also accepts plaintext guests
        (old versions, local tests); without a key that is the only mode, and key=None needs insecure=True."""
        if key is None and not insecure:
            raise ValueError("tunnel key missing (plaintext needs insecure=True)")
        self.key = key
        self.insecure = insecure
        self.allowed = set(ports)
        self.game_host = game_host
        self.guests = {}          # guest_id (bytes) -> secret (bytes)
        self.conns = {}           # guest_id -> [sockets]
        self.lock = threading.Lock()
        self.lan_join = lan_join  # callback for joining in the home network without the service
        self.sock = None
        self.port = 0
        self.stop = False
        self._open(bind_port)

    def _open(self, port):
        last = None
        for family, addr in ((socket.AF_INET6, "::"), (socket.AF_INET, "0.0.0.0")):
            try:
                s = socket.socket(family, socket.SOCK_STREAM)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if family == socket.AF_INET6:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                s.bind((addr, port))
                s.listen(32)
                self.sock = s
                self.port = s.getsockname()[1]
                self.dual = family == socket.AF_INET6
                threading.Thread(target=self._accept_loop, daemon=True).start()
                return
            except OSError as e:
                last = e
        raise last

    def add_guest(self):
        gid, secret = secrets.token_bytes(16), secrets.token_bytes(32)
        with self.lock:
            self.guests[gid] = secret
        return gid.hex(), secret.hex()

    def remove_guest(self, gid_hex):
        gid = bytes.fromhex(gid_hex)
        with self.lock:
            self.guests.pop(gid, None)
            socks = self.conns.pop(gid, [])
        for s in socks:
            try:
                s.close()
            except OSError:
                pass

    def close(self):
        self.stop = True
        _shutdown(self.sock)   # Linux: close() alone leaves the port bound while accept() blocks
        try:
            self.sock.close()
        except OSError:
            pass
        for gid in list(self.guests):
            self.remove_guest(gid.hex())

    def _accept_loop(self):
        while not self.stop:
            try:
                c, _addr = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c,), daemon=True).start()

    def _serve(self, c):
        try:
            c.settimeout(10)
            nonce = secrets.token_bytes(16)
            c.sendall(MAGIC + nonce)
            head = _recv_exact(c, 16 + 2)
            gid, port = head[:16], struct.unpack(">H", head[16:])[0]
            if port == PORT_LAN_JOIN and gid == bytes(16) and self.lan_join:
                req = json.loads(_recv_line(c).decode("utf-8"))
                answer = self.lan_join(req)
                c.sendall(json.dumps(answer).encode() + b"\n")
                c.close()
                return
            mac = _recv_exact(c, 32)
            with self.lock:
                secret = self.guests.get(gid)
            base = MAGIC + nonce + head
            secure_guest = False
            good = False
            if secret is not None:
                plain_mac = hmac.new(secret, base, hashlib.sha256).digest()
                secure_mac = hmac.new(secret, base + SECURE_TAG, hashlib.sha256).digest()
                if self.key is not None and hmac.compare_digest(mac, secure_mac):
                    good = secure_guest = True
                elif hmac.compare_digest(mac, plain_mac) and (self.insecure or port == PORT_CONTROL):
                    good = True
            if not good or (port != PORT_CONTROL and port not in self.allowed):
                c.sendall(b"\x01")
                c.close()
                return
            c.sendall(b"\x00")
            if port == PORT_CONTROL:
                c.sendall(b"pong\n")
                c.close()
                return
            conn, first = None, b""
            if secure_guest:
                c.settimeout(10)
                conn, first = secure_accept(c, self.key)
            up = socket.create_connection((self.game_host, port), timeout=5)
            c.settimeout(None)
            up.settimeout(None)
            with self.lock:
                self.conns.setdefault(gid, []).append(c)
            if conn is None:
                splice(c, up)
            else:
                secure_splice(c, up, conn, first)
        except (OSError, ValueError, ConnectionError, SecureUnavailable) as e:
            log("tunnel serve: %r" % e)
            try:
                c.close()
            except OSError:
                pass
        except Exception as e:   # SecureError: bad handshake or forged frame
            log("tunnel serve: %s" % e)
            try:
                c.close()
            except OSError:
                pass


def tunnel_connect(host, port, gid_hex, secret_hex, target, timeout=4.0, secure=False):
    """Guest: authenticated connection to the host's tunnel port; returns the socket.
    secure: the MAC announces that the encrypted handshake follows (see tunnel_open)."""
    s = socket.create_connection((host, port), timeout=timeout)
    try:
        hello = _recv_exact(s, len(MAGIC) + 16)
        if not hello.startswith(MAGIC):
            raise ConnectionError("not a tunnel")
        head = bytes.fromhex(gid_hex) + struct.pack(">H", target)
        mac = hmac.new(bytes.fromhex(secret_hex), hello + head + (SECURE_TAG if secure else b""), hashlib.sha256).digest()
        s.sendall(head + mac)
        if _recv_exact(s, 1) != b"\x00":
            raise ConnectionError("refused")
        s.settimeout(None)
        return s
    except Exception:
        s.close()
        raise


def tunnel_open(host, port, gid_hex, secret_hex, target, pin, timeout=4.0):
    """Guest: authenticated and encrypted connection; (socket, conn, plain). pin: 32-byte host tunnel key."""
    s = tunnel_connect(host, port, gid_hex, secret_hex, target, timeout, secure=True)
    try:
        conn, first = secure_connect(s, pin, max(timeout, 10.0))
        return s, conn, first
    except Exception:
        s.close()
        raise


def tunnel_ping(host, port, gid_hex, secret_hex, timeout=3.0):
    try:
        s = tunnel_connect(host, port, gid_hex, secret_hex, PORT_CONTROL, timeout)
        s.settimeout(timeout)
        ok = _recv_line(s) == b"pong\n"
        s.close()
        return ok
    except (OSError, ValueError, ConnectionError):
        return False


def lan_join_request(host, port, request, timeout=10.0):
    """Guest in the home network without the service: join request straight to the tunnel port."""
    s = socket.create_connection((host, port), timeout=timeout)
    try:
        hello = _recv_exact(s, len(MAGIC) + 16)
        if not hello.startswith(MAGIC):
            raise ConnectionError("not a tunnel")
        s.sendall(bytes(16) + struct.pack(">H", PORT_LAN_JOIN) + json.dumps(request).encode() + b"\n")
        return json.loads(_recv_line(s, 65536).decode("utf-8"))
    finally:
        s.close()


# ---- relay through the service -----------------------------------

class RelayLink:
    """Several TCP connections over one channel of the matchmaking service.
    Frame (JSON): [conn, "o"|"d"|"c", port, data_b64]. The service only sees
    the tunnel content, which is ciphertext (Noise NX per connection) except for
    the target port in the open frame.

    Host: key=(public, secret). Guest: pin=32-byte host tunnel key. Without it
    the link is plaintext, which needs insecure=True (local tests)."""

    def __init__(self, service, channel, role, allowed=None, game_host="127.0.0.1", key=None, pin=None, insecure=False):
        if (key if role == "host" else pin) is None and not insecure:
            raise ValueError("tunnel key missing (plaintext needs insecure=True)")
        self.key = key
        self.pin = pin
        self.insecure = insecure             # host: also accept plaintext guests
        self.chans = {}                      # conn -> SecureConn
        self.svc = service
        self.ch = channel
        self.role = role                     # "host" or "guest"
        self.send_dir = "h2c" if role == "host" else "c2h"
        self.recv_dir = "c2h" if role == "host" else "h2c"
        self.allowed = set(allowed or [])
        self.game_host = game_host
        self.socks = {}
        self.out = []
        self.cv = threading.Condition()
        self.after = 0
        self.stop = False
        self.next_conn = 1 if role == "guest" else 0
        threading.Thread(target=self._sender, daemon=True).start()
        threading.Thread(target=self._receiver, daemon=True).start()

    def close(self):
        self.stop = True
        with self.cv:
            self.cv.notify_all()
        for s in list(self.socks.values()):
            try:
                s.close()
            except OSError:
                pass

    def _queue(self, frame, block=False):
        with self.cv:
            while block and len(self.out) >= MAX_RELAY_QUEUE and not self.stop:
                self.cv.wait(0.2)
            self.out.append(frame)
            self.cv.notify_all()

    def _sender(self):
        while not self.stop:
            with self.cv:
                while not self.out and not self.stop:
                    self.cv.wait(1.0)
                frames, self.out = self.out, []
                self.cv.notify_all()
            if not frames:
                continue
            time.sleep(0.02)   # small batching delay
            with self.cv:
                frames += self.out
                self.out = []
            body = json.dumps(frames, separators=(",", ":"))
            while len(body) > 40000 and len(frames) > 1:
                half = len(frames) // 2
                with self.cv:
                    self.out = frames[half:] + self.out
                frames = frames[:half]
                body = json.dumps(frames, separators=(",", ":"))
            for attempt in range(5):
                try:
                    self.svc.call("POST", "/v1/relay/%s/send" % self.ch, {"dir": self.send_dir, "body": body})
                    break
                except Exception as e:
                    log("relay send: %s" % e)
                    time.sleep(0.5 * (attempt + 1))

    def _receiver(self):
        while not self.stop:
            try:
                r = self.svc.call("GET", "/v1/relay/%s/recv?dir=%s&after=%d&wait=15" % (self.ch, self.recv_dir, self.after))
            except Exception as e:
                log("relay recv: %s" % e)
                time.sleep(1)
                continue
            for m in r.get("messages", []):
                self.after = max(self.after, int(m["seq"]))
                try:
                    frames = json.loads(m["body"])
                except ValueError:
                    continue
                for f in frames:
                    self._frame(f)

    def _frame(self, f):
        conn, kind, port, data = f[0], f[1], f[2], f[3]
        if kind == "o" and self.role == "host":
            secure_guest = data == "s"
            if port not in self.allowed or (secure_guest and self.key is None) or (not secure_guest and not self.insecure):
                self._queue([conn, "c", 0, ""])
                return
            try:
                up = socket.create_connection((self.game_host, port), timeout=5)
            except OSError:
                self._queue([conn, "c", 0, ""])
                return
            if self.key is not None and data == "s":
                self.chans[conn] = SecureConn.responder(self.key)
            self.socks[conn] = up
            threading.Thread(target=self._pump, args=(conn, up), daemon=True).start()
        elif kind == "d":
            s = self.socks.get(conn)
            if s:
                try:
                    raw = base64.b64decode(data)
                    ch = self.chans.get(conn)
                    if ch is not None:
                        raw, out = ch.feed(raw)
                        if out:
                            self._queue([conn, "d", 0, base64.b64encode(out).decode()])
                        if ch.established:
                            ch.ready.set()
                    if raw:
                        s.sendall(raw)
                except Exception as e:   # socket error, forged frame, wrong pin
                    log("relay conn %s: %s" % (conn, e))
                    self._close_conn(conn, notify=True)
        elif kind == "c":
            self._close_conn(conn, notify=False)

    def _close_conn(self, conn, notify):
        ch = self.chans.pop(conn, None)
        if ch:
            ch.ready.set()
            ch.close()
        s = self.socks.pop(conn, None)
        if s:
            try:
                s.close()
            except OSError:
                pass
        if notify:
            self._queue([conn, "c", 0, ""])

    def _pump(self, conn, s):
        ch = self.chans.get(conn)
        try:
            if ch is not None and not (ch.ready.wait(30) and ch.established):
                raise OSError("handshake did not finish")
            while True:
                data = s.recv(16384)
                if not data:
                    break
                if ch is not None:
                    data = ch.seal(data)
                self._queue([conn, "d", 0, base64.b64encode(data).decode()], block=True)
        except Exception as e:
            log("relay pump %s: %s" % (conn, e))
        if conn in self.socks:
            self._close_conn(conn, notify=True)

    def open_stream(self, client_sock, port):
        """Guest: carry one local connection over the relay."""
        conn = self.next_conn
        self.next_conn += 2
        self.socks[conn] = client_sock
        if self.pin is not None:
            ch = SecureConn.initiator(self.pin)
            self.chans[conn] = ch
            self._queue([conn, "o", port, "s"])
            self._queue([conn, "d", 0, base64.b64encode(ch.hello()).decode()])
        else:
            self._queue([conn, "o", port, ""])
        self._pump(conn, client_sock)


# ---- guest side: local ports -----------------------------------------------

class GuestTunnel:
    """Listens on 127.0.0.1 on the same game ports as on the host and carries
    every connection over the chosen way."""

    def __init__(self, ports, route, listen_host="127.0.0.1"):
        # {"kind", "host", "port", "gid", "secret", "pin"} or {"kind": "relay", "link": RelayLink}; pin: host tunnel key
        # (32 bytes); without it the connection would be plaintext, which needs route["insecure"]
        if route["kind"] != "relay" and route.get("pin") is None and not route.get("insecure"):
            raise ValueError("tunnel key missing (plaintext needs insecure)")
        self.route = route
        self.socks = []
        self.stop = False
        self.pin_failed = False   # a host proved another key than the pinned one
        busy = []
        for p in ports:
            s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            try:
                s.bind((listen_host, p))
                s.listen(16)
            except OSError:
                busy.append(p)
                s.close()
                continue
            self.socks.append(s)
            threading.Thread(target=self._accept, args=(s, p), daemon=True).start()
        if busy:
            self.close()
            raise OSError("ports busy: %s" % ",".join(map(str, busy)))

    def close(self):
        self.stop = True
        for s in self.socks:
            _shutdown(s)   # Linux: close() alone leaves the port bound while accept() blocks
            try:
                s.close()
            except OSError:
                pass
        for key in ("link", "fallback"):
            if self.route.get(key):
                self.route[key].close()

    def _accept(self, srv, port):
        while not self.stop:
            try:
                c, _ = srv.accept()
            except OSError:
                return
            threading.Thread(target=self._serve, args=(c, port), daemon=True).start()

    def _serve(self, c, port):
        r = self.route
        if r["kind"] == "relay":
            r["link"].open_stream(c, port)
            return
        try:
            if r.get("pin") is not None:
                up, conn, first = tunnel_open(r["host"], r["port"], r["gid"], r["secret"], port, r["pin"])
            else:
                up, conn, first = tunnel_connect(r["host"], r["port"], r["gid"], r["secret"], port), None, b""
        except Exception as e:
            if type(e).__name__ == "PinMismatch":
                log("tunnel: host key does not match the pinned key")
                self.pin_failed = True
                c.close()
                return
            if not isinstance(e, (OSError, ConnectionError, ValueError)) and type(e).__name__ != "SecureError":
                raise
            fb = r.get("fallback")
            if fb is not None:
                fb.open_stream(c, port)
            else:
                c.close()
            return
        if conn is None:
            splice(c, up)
        else:
            secure_splice(up, c, conn, first)


# ---- addresses ---------------------------------------------------------------

def _probe_source(family, target):
    s = socket.socket(family, socket.SOCK_DGRAM)
    try:
        s.connect((target, 9))
        return s.getsockname()[0]
    except OSError:
        return ""
    finally:
        s.close()


def lan_ipv4():
    ip = _probe_source(socket.AF_INET, "192.0.2.1")
    return ip if ip and not ip.startswith("127.") else ""


def global_ipv6():
    ip = _probe_source(socket.AF_INET6, "2001:db8::1")
    try:
        a = ipaddress.IPv6Address(ip.split("%")[0])
    except ValueError:
        return ""
    return str(a) if a.is_global else ""


def is_private_v4(ip):
    try:
        a = ipaddress.IPv4Address(ip)
    except ValueError:
        return False
    return a.is_private or a in ipaddress.IPv4Network("100.64.0.0/10")


def default_gateway():
    """IPv4 gateway, platform specific without extra packages; '' if unknown."""
    try:
        if sys.platform == "darwin":
            out = subprocess.run(["route", "-n", "get", "default"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=3).stdout.decode()
            m = re.search(r"gateway:\s*([0-9.]+)", out)
            return m.group(1) if m else ""
        if sys.platform.startswith("linux"):
            with open("/proc/net/route") as f:
                for line in f.readlines()[1:]:
                    parts = line.split()
                    if parts[1] == "00000000":
                        return socket.inet_ntoa(struct.pack("<L", int(parts[2], 16)))
        if sys.platform == "win32":
            out = subprocess.run(["route", "print", "0.0.0.0"], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=3).stdout.decode(errors="replace")
            m = re.search(r"^\s*0\.0\.0\.0\s+0\.0\.0\.0\s+([0-9.]+)", out, re.M)
            return m.group(1) if m else ""
    except (OSError, subprocess.SubprocessError, ValueError, IndexError):
        pass
    return ""


# ---- automatic port mapping ----------------------------------------------

class PortMapper:
    """Tries PCP, then NAT-PMP, then UPnP-IGD for the tunnel port. Returns
    (kind, public_ipv4, public_port) or None. The mapping is removed again
    on exit. gateway/ssdp can be set for tests."""

    def __init__(self, internal_port, gateway=None, pmp_port=5351, ssdp_addr=("239.255.255.250", 1900),
                 lifetime=3600, local_ip=None, timeout=1.5):
        self.port = internal_port
        self.gateway = gateway if gateway is not None else default_gateway()
        self.pmp_port = pmp_port
        self.ssdp = ssdp_addr
        self.lifetime = lifetime
        self.local_ip = local_ip or lan_ipv4()
        self.timeout = timeout
        self.result = None
        self.kind = ""
        self._upnp = None
        self._pcp_nonce = secrets.token_bytes(12)

    def map(self):
        for kind, fn in (("pcp", self._pcp), ("natpmp", self._natpmp), ("upnp", self._upnp_map)):
            try:
                r = fn(self.lifetime)
            except (OSError, ValueError, ET.ParseError) as e:
                log("%s: %s" % (kind, e))
                r = None
            if r:
                self.kind = kind
                self.result = (kind,) + r
                return self.result
        return None

    def unmap(self):
        try:
            if self.kind == "pcp":
                self._pcp(0)
            elif self.kind == "natpmp":
                self._natpmp(0)
            elif self.kind == "upnp" and self._upnp:
                self._soap(self._upnp, "DeletePortMapping",
                           "<NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort><NewProtocol>TCP</NewProtocol>" % self.port)
        except (OSError, ValueError):
            pass
        self.kind = ""

    def _udp(self, data, expect_len):
        if not self.gateway:
            return None
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(self.timeout)
        try:
            s.sendto(data, (self.gateway, self.pmp_port))
            reply, _ = s.recvfrom(1100)
            return reply if len(reply) >= expect_len else None
        except socket.timeout:
            return None
        finally:
            s.close()

    def _pcp(self, lifetime):
        # RFC 6887: MAP, TCP, requested: same external port
        client = socket.inet_pton(socket.AF_INET6, "::ffff:" + (self.local_ip or "0.0.0.0"))
        req = struct.pack(">BBHI", 2, 1, 0, lifetime) + client
        req += self._pcp_nonce + struct.pack(">B3xHH", 6, self.port, self.port) + bytes(16)
        r = self._udp(req, 60)
        if not r or r[0] != 2 or r[1] != 0x81 or r[3] != 0:
            return None
        ext_port = struct.unpack(">H", r[42:44])[0]
        ext_ip = socket.inet_ntop(socket.AF_INET6, r[44:60])
        if ext_ip.startswith("::ffff:"):
            ext_ip = ext_ip[7:]
        return (ext_ip, ext_port)

    def _natpmp(self, lifetime):
        r = self._udp(struct.pack(">BB", 0, 0), 12)
        if not r or r[1] != 128 or struct.unpack(">H", r[2:4])[0] != 0:
            return None
        ext_ip = socket.inet_ntoa(r[8:12])
        r = self._udp(struct.pack(">BBHHHI", 0, 2, 0, self.port, self.port, lifetime), 16)
        if not r or r[1] != 130 or struct.unpack(">H", r[2:4])[0] != 0:
            return None
        return (ext_ip, struct.unpack(">H", r[10:12])[0])

    def _upnp_find(self):
        msg = ("M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\n"
               "ST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\n\r\n").encode()
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(self.timeout)
        try:
            s.sendto(msg, self.ssdp)
            data, _ = s.recvfrom(4096)
        except socket.timeout:
            return None
        finally:
            s.close()
        m = re.search(rb"(?im)^location:\s*(\S+)", data)
        if not m:
            return None
        loc = m.group(1).decode()
        if not loc.startswith("http://"):
            return None
        with urllib.request.urlopen(loc, timeout=3) as r:
            xml = r.read(65536)
        root = ET.fromstring(xml)
        for svc in root.iter():
            if not svc.tag.endswith("service"):
                continue
            stype = ctrl = ""
            for ch in svc:
                if ch.tag.endswith("serviceType"):
                    stype = (ch.text or "").strip()
                elif ch.tag.endswith("controlURL"):
                    ctrl = (ch.text or "").strip()
            if ("WANIPConnection" in stype or "WANPPPConnection" in stype) and ctrl:
                base = re.match(r"(http://[^/]+)", loc).group(1)
                return (base + ctrl if ctrl.startswith("/") else ctrl, stype)
        return None

    def _soap(self, svc, action, args):
        url, stype = svc
        body = ('<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
                's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
                '<u:%s xmlns:u="%s">%s</u:%s></s:Body></s:Envelope>') % (action, stype, args, action)
        req = urllib.request.Request(url, data=body.encode(), method="POST", headers={
            "Content-Type": 'text/xml; charset="utf-8"', "SOAPAction": '"%s#%s"' % (stype, action)})
        with urllib.request.urlopen(req, timeout=3) as r:
            return r.read(65536).decode(errors="replace")

    def _upnp_map(self, lifetime):
        if not self.local_ip:
            return None
        svc = self._upnp_find()
        if not svc:
            return None
        self._upnp = svc
        self._soap(svc, "AddPortMapping",
                   ("<NewRemoteHost></NewRemoteHost><NewExternalPort>%d</NewExternalPort><NewProtocol>TCP</NewProtocol>"
                    "<NewInternalPort>%d</NewInternalPort><NewInternalClient>%s</NewInternalClient><NewEnabled>1</NewEnabled>"
                    "<NewPortMappingDescription>m2play</NewPortMappingDescription><NewLeaseDuration>%d</NewLeaseDuration>")
                   % (self.port, self.port, self.local_ip, lifetime))
        out = self._soap(svc, "GetExternalIPAddress", "")
        m = re.search(r"<NewExternalIPAddress>([0-9.]+)</NewExternalIPAddress>", out)
        return (m.group(1), self.port) if m else None


# ---- search in the home network ------------------------------------------------------

class LanResponder:
    """Answers the broadcast of guests in the same network (UDP 11901)."""

    def __init__(self, info_fn, port=LAN_PORT, bind="0.0.0.0"):
        self.info_fn = info_fn
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if hasattr(socket, "SO_REUSEPORT"):
            try:
                self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
            except OSError:
                pass
        self.sock.bind((bind, port))
        self.stop = False
        threading.Thread(target=self._loop, daemon=True).start()

    def close(self):
        self.stop = True
        try:
            self.sock.close()
        except OSError:
            pass

    def _loop(self):
        while not self.stop:
            try:
                data, addr = self.sock.recvfrom(256)
            except OSError:
                return
            if data.strip() != LAN_QUERY:
                continue
            info = self.info_fn()
            if info:
                try:
                    self.sock.sendto(LAN_REPLY + json.dumps(info).encode()[:900], addr)
                except OSError:
                    pass


def lan_search(timeout=1.5, port=LAN_PORT, targets=("255.255.255.255",)):
    """Returns [(ip, info)] of the hosts in the home network."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    s.settimeout(0.3)
    found = {}
    try:
        for t in targets:
            try:
                s.sendto(LAN_QUERY, (t, port))
            except OSError:
                pass
        end = time.time() + timeout
        while time.time() < end:
            try:
                data, addr = s.recvfrom(1024)
            except socket.timeout:
                continue
            if data.startswith(LAN_REPLY):
                try:
                    found[addr[0]] = json.loads(data[len(LAN_REPLY):].decode("utf-8"))
                except ValueError:
                    pass
    finally:
        s.close()
    return sorted(found.items())
