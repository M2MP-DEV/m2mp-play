#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 M2MP and contributors
"""Local test: matchmaking service plus companion with stand-ins.

Starts the service with a fresh data folder on 127.0.0.1 (service/tools/start-local.sh,
Docker image dev-php), plays host, friend, stranger and a guest client through the
file interface, and cleans up afterwards. No network except 127.0.0.1. Skipped when
the service is not present (M2PLAY_SERVICE_DIR or ../../service).
    python3 -m unittest discover companion/tests   or   python3 companion/tests/test_companion.py
"""
import base64
import hashlib
import json
import os
import shutil
import socket
import sqlite3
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

PORT = 18481
FAILS = []


def check(cond, what):
    print(("ok   " if cond else "FAIL ") + what)
    if not cond:
        FAILS.append(what)


def free_game_ports():
    """An auth port and the channel block after it (net.game_ports) on which nothing listens here. Fixed numbers
    collide with a game server running on the same machine: the host reports its ports and the guest's tunnel
    cannot listen on them."""
    for _ in range(50):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", 0))
            base = s.getsockname()[1]
        ports = net.game_ports(base, base + 1)
        if ports[-1] < 65536 and not net.listening_ports("127.0.0.1", ports, timeout=0.05):
            return base, base + 1
    raise RuntimeError("no free block of game ports on 127.0.0.1")


def expect_error(fn, code, what):
    try:
        fn()
    except mo.ServiceError as e:
        check(e.code == code, "%s -> %s (got %s)" % (what, code, e.code))
        return
    check(False, "%s -> %s (no error)" % (what, code))


def main():
    if not os.path.isfile(START_LOCAL):
        print("skip: no matchmaking service at %s" % SERVICE_DIR)
        return 0
    tmp = tempfile.mkdtemp(prefix="m2play-test-")
    data = os.path.join(tmp, "service")
    out = subprocess.run([START_LOCAL, str(PORT), data],
                         stdout=subprocess.PIPE, check=True).stdout.decode()
    cfg = dict(l.split("=", 1) for l in out.split() if "=" in l)
    url, key = cfg["service_url"], cfg["service_key"]
    for _ in range(40):
        try:
            urllib.request.urlopen(url + "/v1/info", timeout=1)
        except urllib.error.HTTPError:
            break
        except OSError:
            time.sleep(0.25)

    def user(name):
        d = os.path.join(tmp, name)
        mo.main(["setup", "--data-dir", d, "--service-url", url, "--service-key", key])
        return d, mo.load_service(d)

    try:
        host_dir, host = user("host")
        friend_dir, friend = user("friend")
        _, stranger = user("stranger")
        guest_dir, guest = user("guest")

        # accounts
        check(host.call("POST", "/v1/register", {"handle": "HostAnna"})["handle"] == "HostAnna", "register host")
        friend.call("POST", "/v1/register", {"handle": "FriendFred"})
        stranger.call("POST", "/v1/register", {"handle": "StrangerStan"})
        guest.call("POST", "/v1/register", {"handle": "GuestGina"})
        _, dup = user("dup")
        expect_error(lambda: dup.call("POST", "/v1/register", {"handle": "hostanna"}), "handle_taken", "handle unique (case-insensitive)")
        expect_error(lambda: dup.call("GET", "/v1/me"), "not_registered", "unregistered key")

        # signatures and replay
        bad = mo.Service(url, "00" * 32, host.id)
        expect_error(lambda: bad.call("GET", "/v1/me"), "bad_service_signature", "wrong pinned service key refused")
        ts, nonce = str(int(time.time())), "ab" * 16
        msg = ("M2MP-V1\nGET\n/v1/me\n%s\n%s\n%s" % (ts, nonce, hashlib.sha256(b"").hexdigest())).encode()
        hdr = {"X-M2MP-Key": base64.b64encode(host.id.pk).decode(), "X-M2MP-Time": ts, "X-M2MP-Nonce": nonce,
               "X-M2MP-Sig": base64.b64encode(mo.sodium().sign_detached(msg, host.id.sk)).decode()}
        codes = []
        for _ in range(2):
            try:
                with urllib.request.urlopen(urllib.request.Request(url + "/v1/me", headers=hdr)) as r:
                    codes.append(r.status)
            except urllib.error.HTTPError as e:
                codes.append(e.code)
        check(codes == [200, 401], "replayed request refused %s" % codes)
        hdr["X-M2MP-Nonce"] = "cd" * 16
        try:
            urllib.request.urlopen(urllib.request.Request(url + "/v1/me", headers=hdr))
            check(False, "tampered request refused")
        except urllib.error.HTTPError as e:
            check(e.code == 401, "tampered request refused")

        # friends
        check(friend.call("POST", "/v1/friends/request", {"handle": "HostAnna"})["state"] == "outgoing", "friend request")
        fl = host.call("GET", "/v1/friends")["friends"]
        check(fl and fl[0]["state"] == "incoming", "host sees incoming request")
        host.call("POST", "/v1/friends/accept", {"handle": "FriendFred"})
        check(friend.call("GET", "/v1/friends")["friends"][0]["state"] == "friend", "friendship accepted")

        # "friends" lobby
        lob = host.call("POST", "/v1/lobbies", {"name": "Anna's world", "visibility": "friends", "max_players": 4, "game_version": "m2mp-1"})
        lid = lob["lobby_id"]
        check(any(l["id"] == lid for l in friend.call("GET", "/v1/lobbies")["lobbies"]), "friend sees friends lobby")
        check(not any(l["id"] == lid for l in stranger.call("GET", "/v1/lobbies")["lobbies"]), "stranger does not see friends lobby")
        expect_error(lambda: stranger.call("POST", "/v1/join", {"lobby_id": lid, "box_pub": "11" * 32}), "not_allowed", "stranger cannot join friends lobby")
        check(any(f.get("lobby") for f in friend.call("GET", "/v1/friends")["friends"]), "friend list shows hosting friend")

        # host companion with a stand-in server; the guest joins as a friend without a code
        class A:
            pass
        args = A()
        args.data_dir, args.client_dir, args.admit = host_dir, os.path.join(tmp, "host-client"), "test"
        auth_port, channel_port = free_game_ports()
        args.address, args.auth_port, args.channel_port, args.fp, args.fp_from_log = "198.51.100.54", auth_port, channel_port, "0123456789abcdef0123456789abcdef", ""
        args.game_host, args.tunnel_port, args.lan_port, args.listen_host = "127.0.0.1", 0, 0, "127.0.0.1"
        args.no_portmap, args.no_relay, args.gateway, args.ssdp = True, True, "", ""
        args.insecure_lan = True   # this test covers matchmaking and relay; the secure tunnel has its own tests
        comp = mo.Companion(args)
        comp.lobby = {"id": lid, "name": "Anna's world", "visibility": "friends"}
        comp.open_network()
        comp.next_beat = time.time() + 30
        stop = threading.Event()

        def host_loop():
            while not stop.is_set():
                try:
                    comp.host_tick()
                except mo.ServiceError as e:
                    print("host tick:", e.code)
                time.sleep(0.2)
        th = threading.Thread(target=host_loop, daemon=True)
        th.start()
        fclient = os.path.join(tmp, "friend-client")
        os.makedirs(fclient)
        with open(os.path.join(fclient, "known_servers.txt"), "w") as f:
            f.write("127.0.0.1 " + "cd" * 32 + "\n")   # the guest's own server
        doc = mo.join(friend, lobby_id=lid, wait=20, poll=0.3)
        name = mo.write_client_server(fclient, doc)
        cands = doc.get("tunnel", {}).get("candidates", [])
        check(cands and cands[0]["host"] == "198.51.100.54" and doc["auth"] == auth_port and doc["login"].startswith("ofriendfred"), "friend got sealed answer (address, ports, login)")
        coop = mo.read_kv(os.path.join(fclient, "coop.cfg"))
        check(coop.get("host") == "127.0.0.1" and name == "Anna's world", "coop.cfg written (local tunnel)")
        with open(os.path.join(fclient, "known_servers.txt")) as f:
            check(f.read().split("\n")[:2] == ["127.0.0.1 " + "cd" * 32, "127.0.0.1 fp:0123456789abcdef0123456789abcdef"], "server pin added, own server's pin kept")
        # --listen-host: coop.cfg and pin name the address the tunnel listens on
        lclient = os.path.join(tmp, "friend-client-lan")
        os.makedirs(lclient)
        mo.write_client_server(lclient, doc, "192.0.2.7")
        coop = mo.read_kv(os.path.join(lclient, "coop.cfg"))
        with open(os.path.join(lclient, "known_servers.txt")) as f:
            check(coop.get("host") == "192.0.2.7" and "192.0.2.7 fp:0123456789abcdef0123456789abcdef" in f.read(), "coop.cfg and pin follow --listen-host")

        # lobby "invite only" with a code
        comp.lobby = None
        stop.set()
        th.join()
        comp.close_network()
        comp.start_host("invite", "Anna's world")
        code = comp.state["code"]
        check(len(code) == 11 and code[5] == "-", "invite code format %s" % code)
        check(not any(l["id"] == comp.lobby["id"] for l in friend.call("GET", "/v1/lobbies")["lobbies"]), "invite lobby not listed")
        expect_error(lambda: friend.call("POST", "/v1/join", {"lobby_id": comp.lobby["id"], "box_pub": "11" * 32}), "not_allowed", "invite lobby needs code")
        expect_error(lambda: stranger.call("POST", "/v1/join", {"code": "AAAAA-AAAAA", "box_pub": "11" * 32}), "bad_code", "wrong code refused")

        # guest client through the file interface (like the game). The host is made reachable on
        # loopback: the documentation address above has no route and not every machine has global IPv6.
        comp.args.address = "127.0.0.1"
        gclient = os.path.join(tmp, "guest-client")
        gargs = A()
        gargs.data_dir, gargs.client_dir, gargs.admit = guest_dir, gclient, ""
        gargs.address, gargs.auth_port, gargs.channel_port, gargs.fp, gargs.fp_from_log = "", auth_port, channel_port, "", ""
        gargs.game_host, gargs.tunnel_port, gargs.lan_port, gargs.listen_host = "127.0.0.1", 0, 0, "127.0.0.1"
        gargs.no_portmap, gargs.no_relay, gargs.gateway, gargs.ssdp = True, True, "", ""
        gargs.insecure_lan = True
        gcomp = mo.Companion(gargs)
        gth = threading.Thread(target=gcomp.run, daemon=True)
        gth.start()
        stop2 = threading.Event()

        def host_loop2():
            while not stop2.is_set():
                try:
                    comp.host_tick()
                except mo.ServiceError as e:
                    print("host tick:", e.code)
                time.sleep(0.2)
        th2 = threading.Thread(target=host_loop2, daemon=True)
        th2.start()
        time.sleep(0.5)
        with open(os.path.join(gclient, "online", "request.cfg"), "w") as f:
            f.write("id=7\naction=join\ncode=%s\nend=1\n" % code.lower().replace("-", " "))
        st = {}
        for _ in range(100):
            st = mo.read_kv(os.path.join(gclient, "online", "state.cfg"))
            if st.get("status") == "joined" or st.get("message", "").startswith("err_"):
                break
            time.sleep(0.2)
        check(st.get("status") == "joined" and st.get("last_id") == "7" and st.get("route") in ("lan", "ipv6") and st.get("login", "").startswith("oguestgina"), "guest client joined via file interface (%s)" % st.get("message"))
        check(st.get("handle") == "GuestGina", "guest handle shown")
        check("GuestGina" in comp.guests, "host lists guest")
        expect_error(lambda: stranger.call("POST", "/v1/join", {"code": code, "box_pub": "11" * 32}), "bad_code", "used code refused (one use)")
        with open(os.path.join(gclient, "online", "request.cfg"), "w") as f:
            f.write("id=8\naction=clear_secret\nend=1\n")
        for _ in range(30):
            st = mo.read_kv(os.path.join(gclient, "online", "state.cfg"))
            if st.get("last_id") == "8":
                break
            time.sleep(0.2)
        check("password" not in st, "password cleared from state file")

        # invite link and QR code with the host key
        def guest_join(rid, text):
            with open(os.path.join(gclient, "online", "request.cfg"), "w") as f:
                f.write("id=%s\naction=join\ncode=%s\nend=1\n" % (rid, text))
            got = {}
            for _ in range(100):
                got = mo.read_kv(os.path.join(gclient, "online", "state.cfg"))
                if got.get("last_id") == rid and got.get("status") != "joining":
                    break
                time.sleep(0.2)
            return got
        comp.new_invite("")
        link, pin = comp.state.get("code_link", ""), mo.invite_pin(host.id.key_hex)
        check(link == "%s/join#%s.%s" % (url, comp.state["code"], pin) and comp.state.get("code_pin") == mo.key_fingerprint(host.id.key_hex),
              "invite link carries code and host key pin (%s)" % link)
        qr = comp.state.get("code_qr", "")
        size = int(qr.split(":")[0]) if ":" in qr else 0
        check(size >= 21 and len(qr.split(":")[1].split(".")) == size, "QR matrix in the state (%d modules)" % size)
        check(mo.parse_invite(link) == (comp.state["code"], pin), "link parsed into code and pin")
        check(mo.parse_invite(" abcde-fghjk ") == ("abcde-fghjk", ""), "plain code still works (no pin)")
        expect_error(lambda: mo.parse_invite(url + "/join#ABCDE-FGHJK.12ab"), "bad_link", "link with a broken key part refused")
        st = guest_join("9", link)
        check(st.get("status") == "joined" and st.get("message") == "ok_joined", "guest joined with the link, host key checked (%s)" % st.get("message"))
        comp.new_invite("")
        forged = "%s/join#%s.%s" % (url, comp.state["code"], "0" * 32)
        st = guest_join("10", forged)
        check(st.get("status") == "idle" and st.get("message") == "err_pin_mismatch", "link with another host key: join stopped (%s)" % st.get("message"))
        st = guest_join("11", url + "/join#ABCDE-FGHJK.12ab")
        check(st.get("message") == "err_bad_link", "broken link: clear message (%s)" % st.get("message"))
        with urllib.request.urlopen(url + "/join") as r:
            page = r.read().decode()
            check(r.status == 200 and r.headers.get("Content-Type", "").startswith("text/html") and "Join with a code" in page and "VK9" not in page,
                  "service shows the static invite page")

        # private: code for one account only
        saved_lobby = comp.lobby
        comp.lobby = None
        stop2.set()
        th2.join()
        # revoke a code: invalid at once, only the host may do it
        comp.lobby = saved_lobby
        comp.invite_minutes = 3
        comp.new_invite("")
        rc = comp.state["code"]
        left = int(comp.state["code_expires"]) - time.time()
        check(comp.state.get("code_minutes") == 3 and 170 <= left <= 185, "code lifetime from the host setting (%d s)" % left)
        comp.revoke_code()
        check(comp.state.get("code") == "" and comp.state.get("message") == "ok_code_revoked", "revoked code cleared in the window state")
        expect_error(lambda: stranger.call("POST", "/v1/join", {"code": rc, "box_pub": "11" * 32}), "bad_code", "revoked code refused")
        expect_error(lambda: stranger.call("POST", "/v1/invites/revoke", {"lobby_id": comp.lobby["id"]}), "no_lobby", "only the host revokes codes")
        # remove a guest: access gone, joining again in this session refused
        comp.remove_guest("GuestGina")
        check("GuestGina" not in comp.guests and "GuestGina" in comp.removed and comp.state.get("message") == "ok_removed", "guest removed from the game")
        comp.new_invite("")
        jr = guest.call("POST", "/v1/join", {"code": comp.state["code"], "box_pub": "11" * 32})
        comp.next_poll = 0
        comp.host_tick()
        check(guest.call("GET", "/v1/requests/" + jr["request_id"])["state"] == "denied", "removed guest refused when joining again")
        expect_error(lambda: comp.remove_guest("Nobody"), "unknown_guest", "removing a non-guest is refused")
        # multi-use code: two guests with one code (setting online_invite_uses)
        comp.invite_uses = 2
        comp.new_invite("")
        mc = comp.state["code"]
        check(comp.state.get("code_uses") == 2, "code for two guests")
        friend.call("POST", "/v1/join", {"code": mc, "box_pub": "11" * 32})
        guest.call("POST", "/v1/join", {"code": mc, "box_pub": "11" * 32})
        expect_error(lambda: stranger.call("POST", "/v1/join", {"code": mc, "box_pub": "11" * 32}), "bad_code", "third use of a two-guest code refused")
        comp.invite_uses = 1

        # old service without revoke: code joins are refused until the code expires
        real_call = comp.service.call

        def old_service(method, path, body=None):
            if path == "/v1/invites/revoke":
                raise mo.ServiceError("not_found", 404)
            return real_call(method, path, body)
        comp.service.call = old_service
        comp.new_invite("")
        oc = comp.state["code"]
        comp.revoke_code()
        check(comp.code_deny_until >= int(time.time()) + 170, "old service: code joins refused until the code expires")
        expect_error(lambda: comp.new_invite(""), "service_old", "old service: no new code while refusing")
        jr = stranger.call("POST", "/v1/join", {"code": oc, "box_pub": "11" * 32})
        comp.next_poll = 0
        comp.host_tick()
        check(stranger.call("GET", "/v1/requests/" + jr["request_id"])["state"] == "denied", "old service: withdrawn code refused by the host")
        comp.service.call = real_call
        comp.code_deny_until = 0
        host.call("POST", "/v1/friends/unblock", {"handle": "StrangerStan"})

        comp.start_host("private", "Anna's world")
        expect_error(lambda: comp.new_invite(""), "private_needs_handle", "private lobby needs named invite")
        comp.new_invite("FriendFred")
        expect_error(lambda: stranger.call("POST", "/v1/join", {"code": comp.state["code"], "box_pub": "11" * 32}), "bad_code", "personal code refused for other account")
        j = friend.call("POST", "/v1/join", {"code": comp.state["code"], "box_pub": "11" * 32})
        check(bool(j.get("request_id")), "personal code accepted for its account")

        # public and blocking
        comp.start_host("public", "Open world")
        check(any(l["id"] == comp.lobby["id"] for l in stranger.call("GET", "/v1/lobbies")["lobbies"]), "public lobby listed for stranger")
        host.call("POST", "/v1/friends/block", {"handle": "StrangerStan"})
        check(not any(l["id"] == comp.lobby["id"] for l in stranger.call("GET", "/v1/lobbies")["lobbies"]), "blocked stranger no longer sees lobby")
        expect_error(lambda: stranger.call("POST", "/v1/join", {"lobby_id": comp.lobby["id"], "box_pub": "11" * 32}), "not_allowed", "blocked stranger cannot join")
        check(stranger.call("POST", "/v1/friends/request", {"handle": "HostAnna"})["state"] == "outgoing", "request to blocker looks normal (invisible block)")
        check(not any(f["handle"] == "StrangerStan" for f in host.call("GET", "/v1/friends")["friends"]), "blocker gets no request")

        # lock state for later character transfers
        lock = {"char_uid": "srv1:char:000042", "version": 1, "state": "home"}
        check(host.call("POST", "/v1/transfer/lock", lock)["version"] == 1, "lock created")
        expect_error(lambda: host.call("POST", "/v1/transfer/lock", lock), "stale_version", "lock version must rise")
        expect_error(lambda: friend.call("POST", "/v1/transfer/lock", dict(lock, version=5)), "not_home", "only home server changes lock")
        check(host.call("POST", "/v1/transfer/lock", dict(lock, version=2, state="away", away_fp="ab" * 16))["state"] == "away", "lock away v2")
        check(friend.call("GET", "/v1/transfer/lock/srv1:char:000042")["version"] == 2, "lock readable")

        # privacy: no host address, no codes and no IPs at the service
        comp.stop_host()
        gcomp.stop = True
        gth.join(5)
        db = sqlite3.connect(os.path.join(data, "service.sqlite"))
        dump = "\n".join(db.iterdump())
        check("198.51.100.54" not in dump and "127.0.0.1" not in dump and "198.51.100" not in dump, "no IP address stored in service")
        check(code.replace("-", "") not in dump.upper(), "invite code stored only as hash")
        check(db.execute("SELECT COUNT(*) FROM lobby").fetchone()[0] == 0, "lobby removed on stop")
        n = host.call("DELETE", "/v1/me")
        check(n.get("deleted") is True and db.execute("SELECT COUNT(*) FROM account WHERE handle='HostAnna'").fetchone()[0] == 0, "account deleted with its data")
        db.close()

        # move: a second service with the same key and the same data;
        # the old one only delivers the signed move notice
        data2 = os.path.join(tmp, "service2")
        os.makedirs(data2)
        for f in ("service.key", "pepper", "service.sqlite"):
            shutil.copy2(os.path.join(data, f), os.path.join(data2, f))
        env2 = dict(os.environ, M2PLAY_SERVICE_NAME="m2play-service2")
        out2 = subprocess.run([START_LOCAL, str(PORT + 1), data2],
                              stdout=subprocess.PIPE, check=True, env=env2).stdout.decode()
        cfg2 = dict(l.split("=", 1) for l in out2.split() if "=" in l)
        url2 = cfg2["service_url"]
        check(cfg2["service_key"] == key, "moved service keeps the key")
        for _ in range(40):
            try:
                urllib.request.urlopen(url2 + "/v1/info", timeout=1)
                break
            except urllib.error.HTTPError:
                break
            except OSError:
                time.sleep(0.25)
        conf = os.path.join(data, "config.php")
        with open(conf) as fh:
            text = fh.read()
        with open(conf, "w") as fh:
            fh.write(text.replace("'base_path' => '',", "'base_path' => '',\n    'moved_to' => '%s'," % url2))
        # no wait: the service reloads its config file on every request (opcache_invalidate in cfg())
        moved = mo.load_service(friend_dir)
        check(moved.call("GET", "/v1/me")["handle"] == "FriendFred" and moved.url == url2, "client follows signed move notice")
        check(mo.read_kv(os.path.join(friend_dir, "online.cfg")).get("service_url") == url2, "new address remembered")
        stale = mo.load_service(guest_dir)
        ok = stale.follow_move({"url": "https://evil.example.com", "issued": int(time.time()),
                                "sig": base64.b64encode(b"\0" * 64).decode()})
        check(not ok and stale.url == url, "forged move notice ignored")
        sig = mo.sodium().sign_detached(b"x", host.id.sk)
        check(not stale.follow_move({"url": url2, "issued": 1, "sig": base64.b64encode(sig).decode()}), "old move notice ignored")

        # defaults from online-service.cfg; the panel setting takes precedence
        dfile = os.path.join(tmp, "online-service.cfg")
        with open(dfile, "w") as fh:
            fh.write("# test\nservice_url=%s\nservice_key=%s\n" % (url2, key))
        os.environ[mo.DEFAULTS_ENV] = dfile
        try:
            plain = os.path.join(tmp, "plain")
            mo.main(["setup", "--data-dir", plain])
            check(mo.read_kv(os.path.join(plain, "online.cfg")) == {}, "setup without values keeps only defaults")
            svc = mo.load_service(plain)
            check(svc.url == url2 and svc.call("GET", "/v1/info").get("ok") is not False, "defaults file gives address and key")
            check(mo.load_service(plain, "", "https://panel.example.com").url == "https://panel.example.com", "panel address overrides defaults")
        finally:
            os.environ.pop(mo.DEFAULTS_ENV, None)
    finally:
        stop_services(tmp, "m2play-service", "m2play-service2")
        shutil.rmtree(tmp, ignore_errors=True)
    print("\n%d failure(s)" % len(FAILS))
    return 1 if FAILS else 0


class CompanionTest(unittest.TestCase):
    def test_companion(self):
        self.assertEqual(main(), 0)


if __name__ == "__main__":
    sys.exit(main())
