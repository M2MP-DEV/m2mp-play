#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 M2MP and contributors
"""Local test of the connection ways, 127.0.0.1 and ::1 only.

- Game stand-in: an echo server per port on ::1 (the "host"); the guest tunnel
  listens on 127.0.0.1 on the same ports (as in the real game).
- Ways: home network/direct, relay through the service (the direct way is made
  unreachable on purpose), joining in the home network without a service, LAN search.
- Port mapping against stand-ins: PCP, NAT-PMP, UPnP-IGD (SSDP + SOAP).
The real router is never contacted (--no-portmap or a stand-in gateway).
The service parts run when the matchmaking service is present (M2PLAY_SERVICE_DIR
or ../../service) and Docker has the image dev-php; otherwise they are skipped.
    python3 -m unittest discover companion/tests   or   python3 companion/tests/test_net.py
"""
import http.server
import os
import re
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import unittest
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
sys.path.insert(0, REPO)
SERVICE_DIR = os.environ.get("M2PLAY_SERVICE_DIR") or os.path.join(os.path.dirname(REPO), "service")
START_LOCAL = os.path.join(SERVICE_DIR, "tools", "start-local.sh")
if os.name == "nt":   # start-local.sh and the pkill clean-up are POSIX only: the service parts are not run on Windows
    START_LOCAL = os.path.join(SERVICE_DIR, "tools", "start-local.sh-not-on-windows")
import m2play_companion as mo  # noqa: E402
import m2play_net as net  # noqa: E402
sys.path.insert(0, HERE)
from service_helper import stop_services  # noqa: E402

PORT = 18482
AUTH, CHANNEL = 31000, 33000
FAILS = []


def check(cond, what):
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        FAILS.append(what)


def echo_server(host, port):
    s = socket.socket(socket.AF_INET6 if ":" in host else socket.AF_INET, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((host, port))
    s.listen(8)

    def serve(c):
        try:
            c.sendall(b"P%d\n" % port)
            while True:
                d = c.recv(65536)
                if not d:
                    break
                c.sendall(d)
        except OSError:
            pass
        c.close()

    def loop():
        while True:
            try:
                c, _ = s.accept()
            except OSError:
                return
            threading.Thread(target=serve, args=(c,), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
    return s


def talk(port, payload=b"hello", host="127.0.0.1", timeout=10):
    """Connects like the client, reads the greeting and the echo."""
    c = socket.create_connection((host, port), timeout=timeout)
    c.settimeout(timeout)
    buf = b""
    try:
        while not buf.endswith(b"\n"):
            d = c.recv(64)
            if not d:
                return b""
            buf += d
        c.sendall(payload)
        echo = b""
        while len(echo) < len(payload):
            d = c.recv(65536)
            if not d:
                break
            echo += d
        return buf + echo
    except OSError:
        return buf
    finally:
        c.close()


class A:
    pass


def comp_args(data_dir, client_dir, admit=""):
    a = A()
    a.data_dir, a.client_dir, a.admit = data_dir, client_dir, admit
    a.address, a.auth_port, a.channel_port, a.fp, a.fp_from_log = "", AUTH, CHANNEL, "ab" * 16, ""
    a.game_host, a.tunnel_port, a.lan_port, a.listen_host = "::1", 0, 0, "127.0.0.1"
    a.no_portmap, a.no_relay, a.gateway, a.ssdp = True, False, "", ""
    return a


def wait_state(client_dir, cond, secs=40):
    st = {}
    end = time.time() + secs
    while time.time() < end:
        st = mo.read_kv(os.path.join(client_dir, "online", "state.cfg"))
        if cond(st):
            return st
        time.sleep(0.2)
    return st


def request(client_dir, rid, **kw):
    lines = ["id=%d" % rid] + ["%s=%s" % kv for kv in kw.items()] + ["end=1"]
    with open(os.path.join(client_dir, "online", "request.cfg"), "w") as f:
        f.write("\n".join(lines) + "\n")


# ---- stand-ins for port mapping ----------------------------------------

def fake_pmp(mode):
    """UDP stand-in: mode 'pcp' answers PCP MAP, 'natpmp' only NAT-PMP."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0))
    seen = []

    def loop():
        while True:
            try:
                d, addr = s.recvfrom(1100)
            except OSError:
                return
            seen.append(d)
            if d[0] == 2 and mode == "pcp" and d[1] == 1:
                lifetime = struct.unpack(">I", d[4:8])[0]
                r = struct.pack(">BBBBII", 2, 0x81, 0, 0, lifetime, 0) + bytes(12) + d[24:36] + d[36:40]
                r += struct.pack(">HH", struct.unpack(">H", d[40:42])[0], 40001)
                r += socket.inet_pton(socket.AF_INET6, "::ffff:198.51.100.7")
                s.sendto(r, addr)
            elif d[0] == 2:
                s.sendto(struct.pack(">BBBB", 2, 0x81, 1, 1) + bytes(20), addr)   # UNSUPP_VERSION
            elif d[0] == 0 and d[1] == 0 and mode == "natpmp":
                s.sendto(struct.pack(">BBHI", 0, 128, 0, 1) + socket.inet_aton("198.51.100.8"), addr)
            elif d[0] == 0 and d[1] == 2 and mode == "natpmp":
                iport, eport, life = struct.unpack(">HHI", d[4:12])
                s.sendto(struct.pack(">BBHIHHI", 0, 130, 0, 1, iport, 40002 if life else 0, life), addr)
    threading.Thread(target=loop, daemon=True).start()
    return s, seen


def fake_upnp():
    calls = []

    class H(http.server.BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def do_GET(self):
            xml = ('<?xml version="1.0"?><root xmlns="urn:schemas-upnp-org:device-1-0"><device><deviceList><device>'
                   '<serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>'
                   '<controlURL>/ctl</controlURL></service></serviceList></device></deviceList></device></root>')
            self.send_response(200)
            self.end_headers()
            self.wfile.write(xml.encode())

        def do_POST(self):
            body = self.rfile.read(int(self.headers["Content-Length"])).decode()
            action = re.search(r"<u:(\w+)", body).group(1)
            calls.append((action, body))
            out = "<NewExternalIPAddress>198.51.100.9</NewExternalIPAddress>" if action == "GetExternalIPAddress" else ""
            self.send_response(200)
            self.end_headers()
            self.wfile.write(("<s:Envelope><s:Body>%s</s:Body></s:Envelope>" % out).encode())
    httpd = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    ssdp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ssdp.bind(("127.0.0.1", 0))

    def loop():
        while True:
            try:
                d, addr = ssdp.recvfrom(2048)
            except OSError:
                return
            if b"M-SEARCH" in d:
                ssdp.sendto(("HTTP/1.1 200 OK\r\nLOCATION: http://127.0.0.1:%d/desc.xml\r\n\r\n" % httpd.server_port).encode(), addr)
    threading.Thread(target=loop, daemon=True).start()
    return httpd, ssdp, calls


def main():
    # port mapping (without the service)
    s, seen = fake_pmp("pcp")
    m = net.PortMapper(11900, gateway="127.0.0.1", pmp_port=s.getsockname()[1], local_ip="192.0.2.20", ssdp_addr=("127.0.0.1", 9))
    r = m.map()
    check(r == ("pcp", "198.51.100.7", 40001), "PCP mapping %r" % (r,))
    m.unmap()
    check(seen and struct.unpack(">I", seen[-1][4:8])[0] == 0, "PCP mapping removed (lifetime 0)")
    s.close()
    s, seen = fake_pmp("natpmp")
    m = net.PortMapper(11900, gateway="127.0.0.1", pmp_port=s.getsockname()[1], local_ip="192.0.2.20", ssdp_addr=("127.0.0.1", 9))
    r = m.map()
    check(r == ("natpmp", "198.51.100.8", 40002), "NAT-PMP mapping after PCP refused %r" % (r,))
    m.unmap()
    check(struct.unpack(">I", seen[-1][8:12])[0] == 0, "NAT-PMP mapping removed")
    s.close()
    httpd, ssdp, calls = fake_upnp()
    dead = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dead.bind(("127.0.0.1", 0))   # gateway that does not answer
    m = net.PortMapper(11900, gateway="127.0.0.1", pmp_port=dead.getsockname()[1], local_ip="192.0.2.20",
                       ssdp_addr=("127.0.0.1", ssdp.getsockname()[1]), timeout=0.5)
    r = m.map()
    check(r == ("upnp", "198.51.100.9", 11900), "UPnP-IGD mapping when PCP/NAT-PMP are silent %r" % (r,))
    check(any(a == "AddPortMapping" and "<NewInternalClient>192.0.2.20<" in b for a, b in calls), "UPnP AddPortMapping to this PC")
    m.unmap()
    check(calls[-1][0] == "DeletePortMapping", "UPnP mapping removed")
    httpd.shutdown()

    # game stand-in on the "host" (::1), P2P port 34000 not allowed
    servers = [echo_server("::1", p) for p in (AUTH, CHANNEL, CHANNEL + 1, 34000)]
    check(net.listening_ports("::1", net.game_ports(AUTH, CHANNEL)) == [AUTH, CHANNEL, CHANNEL + 1], "only auth and channel ports are forwarded")

    if not os.path.isfile(START_LOCAL):
        for s in servers:
            s.close()
        print("skip: no matchmaking service at %s, relay and companion parts not run" % SERVICE_DIR)
        print("\n%d failure(s)" % len(FAILS))
        return 1 if FAILS else 0

    tmp = tempfile.mkdtemp(prefix="m2play-net-test-")
    data = os.path.join(tmp, "service")
    out = subprocess.run([START_LOCAL, str(PORT), data],
                         stdout=subprocess.PIPE, check=True).stdout.decode()
    cfg = dict(l.split("=", 1) for l in out.split() if "=" in l)
    for _ in range(40):
        try:
            urllib.request.urlopen(cfg["service_url"] + "/v1/info", timeout=1)
        except urllib.error.HTTPError:
            break
        except OSError:
            time.sleep(0.25)
    try:
        dirs = {}
        for who, handle in (("host", "HostAnna"), ("guest", "GuestGina"), ("lan", "LanLars")):
            d = os.path.join(tmp, who)
            mo.main(["setup", "--data-dir", d, "--service-url", cfg["service_url"], "--service-key", cfg["service_key"]])
            mo.load_service(d).call("POST", "/v1/register", {"handle": handle})
            dirs[who] = d
        hclient, gclient, lclient = (os.path.join(tmp, n + "-client") for n in ("host", "guest", "lan"))
        host = mo.Companion(comp_args(dirs["host"], hclient, "test"))
        threading.Thread(target=host.run, daemon=True).start()
        guest = mo.Companion(comp_args(dirs["guest"], gclient))
        threading.Thread(target=guest.run, daemon=True).start()
        time.sleep(0.6)

        # 1. Direct (home network address of this machine), code
        request(hclient, 1, action="host", visibility="invite", name="Anna's world")
        st = wait_state(hclient, lambda s: s.get("code"))
        check(st.get("status") == "hosting" and "relay" in st.get("reach", ""), "hosting, reach=%s" % st.get("reach"))
        request(gclient, 1, action="join", code=st["code"])
        gs = wait_state(gclient, lambda s: s.get("status") == "joined" or s.get("message", "").startswith("err_"))
        check(gs.get("status") == "joined" and gs.get("route") in ("lan", "ipv6"), "guest joined directly, route=%s (%s)" % (gs.get("route"), gs.get("message")))
        coop = mo.read_kv(os.path.join(gclient, "coop.cfg"))
        check(coop.get("host") == "127.0.0.1" and coop.get("auth") == str(AUTH), "coop.cfg points at the local tunnel")
        check(talk(AUTH) == b"P%d\nhello" % AUTH and talk(CHANNEL + 1) == b"P%d\nhello" % (CHANNEL + 1), "client traffic reaches host ports through the tunnel")
        big = os.urandom(300000)
        check(talk(CHANNEL, big) == b"P%d\n" % CHANNEL + big, "300 KB through the tunnel intact")
        gid = next(iter(host.guest_net.values()))["gid"]
        try:
            net.tunnel_connect("127.0.0.1", host.tunnel.port, gid, "00" * 32, AUTH)
            check(False, "wrong tunnel secret refused")
        except ConnectionError:
            check(True, "wrong tunnel secret refused")
        sec = None
        try:
            # correct secret, but P2P port: refused
            sec = [g for g in host.tunnel.guests.items()][0][1].hex()
            net.tunnel_connect("127.0.0.1", host.tunnel.port, gid, sec, 34000)
            check(False, "P2P port refused")
        except ConnectionError:
            check(True, "P2P port refused")

        # 2. Relay: direct ways made unreachable on purpose
        request(gclient, 2, action="leave")
        wait_state(gclient, lambda s: s.get("last_id") == "2")
        host.candidates = lambda: [{"kind": "lan", "host": "127.0.0.1", "port": 1}]
        request(hclient, 2, action="invite")
        st = wait_state(hclient, lambda s: s.get("last_id") == "2")
        request(gclient, 3, action="join", code=st["code"])
        gs = wait_state(gclient, lambda s: s.get("last_id") == "3" and s.get("status") in ("joined", "idle") and s.get("message") != "info_joining")
        check(gs.get("status") == "joined" and gs.get("route") == "relay", "guest joined over the relay (route=%s, %s)" % (gs.get("route"), gs.get("message")))
        t0 = time.time()
        res = talk(AUTH, b"x" * 2000, timeout=20)
        check(res == b"P%d\n" % AUTH + b"x" * 2000, "client traffic over the relay (%.2f s round trip)" % (time.time() - t0))
        t0 = time.time()
        mid = os.urandom(120000)
        check(talk(CHANNEL, mid, timeout=40) == b"P%d\n" % CHANNEL + mid, "120 KB over the relay intact (%.1f s)" % (time.time() - t0))

        # 3. Remove the guest: new connections fail
        request(hclient, 3, action="kick", handle="GuestGina")
        wait_state(hclient, lambda s: s.get("last_id") == "3")
        check(talk(AUTH, timeout=6) in (b"",) or not talk(AUTH, timeout=6).startswith(b"P"), "kicked guest gets no further connection")
        request(gclient, 4, action="leave")
        wait_state(gclient, lambda s: s.get("last_id") == "4")

        # 4. Home network: search and join without the service (public game)
        request(hclient, 4, action="stop_host")
        wait_state(hclient, lambda s: s.get("last_id") == "4")
        host.args.lan_port = 0
        del host.candidates
        request(hclient, 5, action="host", visibility="public", name="Open world")
        wait_state(hclient, lambda s: s.get("last_id") == "5")
        lan_port = host.lan.sock.getsockname()[1]
        found = net.lan_search(timeout=1.0, port=lan_port, targets=("127.0.0.1",))
        check(found and found[0][1].get("name") == "Open world" and found[0][1].get("tunnel_port") == host.tunnel.port, "LAN search finds the host")
        lan = mo.Companion(comp_args(dirs["lan"], lclient))
        lan.service = mo.Service("http://127.0.0.1:1", cfg["service_key"], lan.service.id, timeout=1)   # no service
        lan.args.lan_port = lan_port
        threading.Thread(target=lan.run, daemon=True).start()
        time.sleep(0.5)
        request(lclient, 1, action="join", lan="127.0.0.1:%d" % host.tunnel.port)
        ls = wait_state(lclient, lambda s: s.get("last_id") == "1" and s.get("status") in ("joined", "idle") and s.get("message") != "info_joining")
        check(ls.get("status") == "joined" and ls.get("route") == "lan", "LAN join without the service (route=%s, %s)" % (ls.get("route"), ls.get("message")))
        check(talk(AUTH) == b"P%d\nhello" % AUTH, "LAN guest reaches the host's game")
        lan.stop = True
        host.stop = True
        guest.stop = True
        time.sleep(1)
        check(host.tunnel is None and host.lobby is None, "host closed tunnel and lobby on exit")
    finally:
        stop_services(tmp, "m2play-service")
        shutil.rmtree(tmp, ignore_errors=True)
        for s in servers:
            s.close()
    print("\n%d failure(s)" % len(FAILS))
    return 1 if FAILS else 0


class NetTest(unittest.TestCase):
    def test_net(self):
        self.assertEqual(main(), 0)


if __name__ == "__main__":
    sys.exit(main())
