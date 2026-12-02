#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 M2MP and contributors
"""Play Together companion: talks to the matchmaking service, hosts a
lobby, admits guests to the host's own server and joins with an invite
code. The game client has no HTTP; it talks to the companion through two
small files in the client folder:

  online/request.cfg   client -> companion (key=value, last line "end=1")
  online/state.cfg     companion -> client (key=value, replaced atomically)

Launcher interface: docs/launcher-integration.md.

Crypto through libsodium (the same library as the secure game channel):
Ed25519 for the account and signatures, crypto_box_seal (X25519) for the
host's answer to the guest. Python standard library only otherwise.

Commands:
  setup  --data-dir D --service-url URL --service-key HEX
  register --data-dir D HANDLE
  run    --data-dir D --client-dir C [--admit test|cmd:<program>]
         [--address A] [--auth-port 11000] [--channel-port 13000] [--fp HEX | --fp-from-log FILE]
  (more for tests: friends, lobbies, host, invite, join)
"""
import argparse
import base64
import ctypes
import ctypes.util
import hashlib
import json
import os
import queue
import re
import secrets
import signal
import socket
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import m2play_net as net  # noqa: E402

GAME_VERSION = "m2mp-1"
INVITE_MAX_SECONDS = 900   # the service never gives a code more than 15 minutes
VISIBILITIES = ("private", "friends", "invite", "public")
LOCAL_HOSTS = ("127.0.0.1", "localhost", "::1", "[::1]")
MAX_ANSWER = 2 * 1024 * 1024   # the relay delivers up to ~1 MB per poll


# ---- hooks ------------------------------------------------------------------
# A host program that embeds the companion (a launcher, a server package)
# replaces attributes of `hooks` to add its own behaviour. The defaults make
# the companion work stand-alone.

TEXTS = {
    "bad_action": "Unknown action.",
    "bad_answer": "The host's answer is not usable.",
    "bad_handle": "The name is not valid.",
    "bad_visibility": "Unknown visibility.",
    "lobby_gone": "The lobby is closed.",
    "no_route": "No connection way to the host works.",
    "no_server": "Hosting needs an admit program (--admit cmd:<program>).",
    "ports_busy": "The local game ports are in use.",
    "secure_unavailable": "The secure channel library cannot be loaded; set M2PLAY_SECURE_LIB or build extern/m2play/secure.",
    "tunnel_unsecured": "The host offers no encrypted connection (old version). Update the host.",
    "internal": "Internal error.",
}


class Hooks:
    # encryption of the tunnel between the companions: "require" (default: no plaintext, no downgrade),
    # "prefer" (encrypted when both sides can, else the plain tunnel, which the state names), "off"
    tunnel_security = "require"
    # file in the client folder that holds the pinned server keys
    known_servers_file = "known_servers.txt"
    # lobby name when the host gives none and has no handle
    default_player_name = "Player"

    def text(self, code):
        """English text for a status or error code; a host program injects its own languages here."""
        return TEXTS.get(code, code)

    def make_admitter(self, spec, data_dir):
        """An Admitter for `spec`, or None to use the built-in one."""
        return None

    def service_url(self, admit_spec):
        """Service address configured elsewhere (for example in a panel), or ""."""
        return ""

    def host_settings(self, admit_spec):
        """Host settings from elsewhere: {name: int} for the names of HOST_SETTINGS; out-of-range values are ignored."""
        return {}

    def extensions(self, companion):
        """Objects with start(), tick(now), handles(action) and request(action, req); see Companion."""
        return []

    def add_run_arguments(self, parser):
        """Extra command line options of `run`."""


hooks = Hooks()


# ---- libsodium --------------------------------------------------------------

class Sodium:
    def __init__(self):
        lib = None
        names = [os.environ.get("M2PLAY_LIBSODIUM", "")]
        here = os.path.dirname(os.path.abspath(__file__))
        names += [os.path.join(here, n) for n in ("libsodium.dll", "libsodium.dylib", "libsodium.so")]
        names += [ctypes.util.find_library("sodium") or "", ctypes.util.find_library("libsodium") or "",
                  "/opt/homebrew/lib/libsodium.dylib", "/usr/local/lib/libsodium.dylib",
                  "libsodium.so.26", "libsodium.so.23"]
        for n in names:
            if not n:
                continue
            try:
                lib = ctypes.CDLL(n)
                break
            except OSError:
                continue
        if lib is None:
            raise RuntimeError("libsodium not found (set M2PLAY_LIBSODIUM)")
        if lib.sodium_init() < 0:
            raise RuntimeError("sodium_init failed")
        self.lib = lib

    def sign_seed_keypair(self, seed):
        pk = ctypes.create_string_buffer(32)
        sk = ctypes.create_string_buffer(64)
        self.lib.crypto_sign_seed_keypair(pk, sk, seed)
        return pk.raw, sk.raw

    def sign_detached(self, msg, sk):
        sig = ctypes.create_string_buffer(64)
        self.lib.crypto_sign_detached(sig, None, msg, ctypes.c_ulonglong(len(msg)), sk)
        return sig.raw

    def verify_detached(self, sig, msg, pk):
        if len(sig) != 64 or len(pk) != 32:
            return False
        return self.lib.crypto_sign_verify_detached(sig, msg, ctypes.c_ulonglong(len(msg)), pk) == 0

    def box_keypair(self):
        pk = ctypes.create_string_buffer(32)
        sk = ctypes.create_string_buffer(32)
        self.lib.crypto_box_keypair(pk, sk)
        return pk.raw, sk.raw

    def box_seal(self, msg, pk):
        out = ctypes.create_string_buffer(len(msg) + 48)
        self.lib.crypto_box_seal(out, msg, ctypes.c_ulonglong(len(msg)), pk)
        return out.raw

    def box_seal_open(self, c, pk, sk):
        if len(c) < 48:
            return None
        out = ctypes.create_string_buffer(len(c) - 48)
        if self.lib.crypto_box_seal_open(out, c, ctypes.c_ulonglong(len(c)), pk, sk) != 0:
            return None
        return out.raw


_SODIUM = None


def sodium():
    global _SODIUM
    if _SODIUM is None:
        _SODIUM = Sodium()
    return _SODIUM


# ---- configuration and identity -------------------------------------------

def _write_private(path, text):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    tmp = path + ".tmp"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(text)
    os.replace(tmp, path)


def read_kv(path):
    values = {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.rstrip("\r\n")
                if "=" in line and not line.startswith("#"):
                    k, v = line.split("=", 1)
                    values[k.strip()] = v.strip()
    except OSError:
        pass
    return values


def kv_text(values):
    lines = []
    for k, v in values.items():
        v = str(v).replace("\r", " ").replace("\n", " ")
        lines.append("%s=%s" % (k, v))
    return "\n".join(lines) + "\n"


class Identity:
    """The player's Ed25519 key; only the 32-byte seed is stored on disk."""

    def __init__(self, data_dir):
        path = os.path.join(data_dir, "identity.key")
        seed_hex = ""
        try:
            with open(path) as f:
                seed_hex = f.read().strip()
        except OSError:
            pass
        if not re.fullmatch(r"[0-9a-f]{64}", seed_hex):
            seed_hex = secrets.token_hex(32)
            _write_private(path, seed_hex + "\n")
        self.pk, self.sk = sodium().sign_seed_keypair(bytes.fromhex(seed_hex))

    @property
    def key_hex(self):
        return self.pk.hex()


def load_tunnel_key(data_dir):
    """The host's static tunnel key (public, secret): created once, kept owner-only in tunnel.key (secret as hex).
    ServiceError secure_unavailable if the secure channel library cannot be loaded."""
    try:
        sec = net.secure_lib()
    except net.SecureUnavailable as e:
        net.log("secure library: %s" % e)
        raise ServiceError("secure_unavailable")
    path = os.path.join(data_dir, "tunnel.key")
    secret_hex = ""
    try:
        with open(path) as f:
            secret_hex = f.read().strip()
    except OSError:
        pass
    if not re.fullmatch(r"[0-9a-f]{64}", secret_hex):
        pub, secret = sec.generate_keypair()
        _write_private(path, secret.hex() + "\n")
    else:
        secret = bytes.fromhex(secret_hex)
    return sec.public_from_secret(secret), secret


class ServiceError(Exception):
    def __init__(self, code, status=0):
        Exception.__init__(self, code)
        self.code = code
        self.status = status


class Service:
    def __init__(self, url, service_key_hex, identity, timeout=10):
        url = url.rstrip("/")
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "https" and not (parts.scheme == "http" and parts.hostname in LOCAL_HOSTS):
            raise ValueError("service must use https (plain http only for 127.0.0.1)")
        if not re.fullmatch(r"[0-9a-f]{64}", service_key_hex or ""):
            raise ValueError("service key missing (setup --service-key)")
        self.url = url
        self.base_path = parts.path
        self.service_key = bytes.fromhex(service_key_hex)
        self.id = identity
        self.timeout = timeout
        self.on_move = None      # callback(url): remember the new address permanently

    def follow_move(self, notice):
        """Signed move notice of the service: accepted only with a valid
        signature of the known service key (the key moves along)."""
        if not isinstance(notice, dict):
            return False
        url = str(notice.get("url", "")).rstrip("/")
        try:
            issued = int(notice.get("issued", 0))
            sig = base64.b64decode(str(notice.get("sig", "")), validate=True)
        except (TypeError, ValueError):
            return False
        if abs(time.time() - issued) > 30 * 86400 or url == self.url:
            return False
        if not sodium().verify_detached(sig, ("M2MP-MOVE1\n%s\n%d" % (url, issued)).encode(), self.service_key):
            return False
        parts = urllib.parse.urlsplit(url)
        if parts.scheme != "https" and not (parts.scheme == "http" and parts.hostname in LOCAL_HOSTS):
            return False
        self.url, self.base_path = url, parts.path
        if self.on_move:
            self.on_move(url)
        return True

    def call(self, method, path, body=None, _moved=False):
        raw = b"" if body is None else json.dumps(body, separators=(",", ":")).encode("utf-8")
        ts = str(int(time.time()))
        nonce = secrets.token_hex(16)
        full_path = self.base_path + path
        msg = ("M2MP-V1\n%s\n%s\n%s\n%s\n%s" % (method, path, ts, nonce, hashlib.sha256(raw).hexdigest())).encode()
        headers = {
            "X-M2MP-Key": base64.b64encode(self.id.pk).decode(),
            "X-M2MP-Time": ts,
            "X-M2MP-Nonce": nonce,
            "X-M2MP-Sig": base64.b64encode(sodium().sign_detached(msg, self.id.sk)).decode(),
            "Content-Type": "application/json",
            "User-Agent": "m2mp-online/1",
        }
        req = urllib.request.Request(self.url + path, data=raw if method != "GET" else None, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as r:
                status, data, sig = r.status, r.read(MAX_ANSWER), r.headers.get("X-M2MP-Sig", "")
        except urllib.error.HTTPError as e:
            status, data, sig = e.code, e.read(MAX_ANSWER), e.headers.get("X-M2MP-Sig", "")
        except (urllib.error.URLError, OSError, socket.timeout):
            raise ServiceError("no_service")
        # Every answer must be signed with the service key and bound to this request.
        check = ("M2MP-R1\n%s\n%s" % (nonce, hashlib.sha256(data).hexdigest())).encode()
        try:
            sig_raw = base64.b64decode(sig, validate=True)
        except ValueError:
            sig_raw = b""
        if not sodium().verify_detached(sig_raw, check, self.service_key):
            raise ServiceError("bad_service_signature", status)
        try:
            doc = json.loads(data.decode("utf-8"))
        except ValueError:
            raise ServiceError("bad_answer", status)
        if not doc.get("ok"):
            if doc.get("error") == "moved" and not _moved and self.follow_move(doc.get("moved")):
                return self.call(method, path, body, _moved=True)
            raise ServiceError(str(doc.get("error", "internal")), status)
        return doc.get("data") or {}


DEFAULTS_NAME = "online-service.cfg"
DEFAULTS_ENV = "M2PLAY_DEFAULTS"


def key_fingerprint(key_hex):
    """Short check number as on the setup page: sha256 of the public key,
    the first 16 hex characters in groups of four."""
    h = hashlib.sha256(key_hex.encode()).hexdigest()[:16]
    return " ".join(h[i:i + 4] for i in range(0, 16, 4))


# ---- invite link and QR code with the host's key (E11, decision 2026-11-19) ----
# Link: <service>/join#<CODE>.<PIN>. The part after "#" never reaches the
# service (browsers keep the fragment to themselves); the page /join only
# explains how to use it. PIN = the first 32 hex of sha256 over the host's
# public key (hex), so its first 16 are the short check number. A guest who
# joins with the link checks the host key the service names against the PIN
# and stops on a mismatch; the plain code works as before (without the check).

PIN_HEX = 32
_LINK_RE = re.compile(r"([A-Za-z0-9]{5})-?([A-Za-z0-9]{5})\.([0-9A-Fa-f]{%d})(?![0-9A-Fa-f])" % PIN_HEX)


def invite_pin(key_hex):
    return hashlib.sha256(key_hex.encode()).hexdigest()[:PIN_HEX]


def invite_link(service_url, code, pin):
    return "%s/join#%s.%s" % (service_url.rstrip("/"), code, pin)


def parse_invite(text):
    """(code, pin) from what a player pasted: a link (pin checked later) or
    a plain code (pin ""). A link with a broken key part is refused instead of
    being used without the check."""
    text = (text or "").strip()
    m = _LINK_RE.search(text)
    if m:
        return "%s-%s" % (m.group(1).upper(), m.group(2).upper()), m.group(3).lower()
    if "#" in text or "/" in text or "." in text:
        raise ServiceError("bad_link")
    return text, ""


def check_pin(pin, host_key_hex):
    if pin and invite_pin(str(host_key_hex or "")) != pin:
        net.log("join: host key does not match the invite link")
        raise ServiceError("pin_mismatch")


def service_defaults(client_dir=""):
    """Defaults for the service address (no address in the code): the first
    existing file out of M2PLAY_DEFAULTS, <client>/online-service.cfg,
    online-service.cfg next to this script."""
    for path in (os.environ.get(DEFAULTS_ENV, ""),
                 os.path.join(client_dir, DEFAULTS_NAME) if client_dir else "",
                 os.path.join(os.path.dirname(os.path.abspath(__file__)), DEFAULTS_NAME)):
        if path and os.path.isfile(path):
            return read_kv(path)
    return {}


def load_service(data_dir, client_dir="", url_override=""):
    """Address: url_override first, then online.cfg of the data folder, then
    the defaults; key: online.cfg, then the defaults. A move notice rewrites online.cfg."""
    path = os.path.join(data_dir, "online.cfg")
    cfg = read_kv(path)
    defaults = service_defaults(client_dir)
    url = url_override or cfg.get("service_url") or defaults.get("service_url", "")
    key = cfg.get("service_key") or defaults.get("service_key", "")
    svc = Service(url, key, Identity(data_dir))

    def remember(new_url):
        _write_private(path, "service_url=%s\nservice_key=%s\n" % (new_url, key))
    svc.on_move = remember
    return svc


# Host settings: name -> (lowest, highest, default).
HOST_SETTINGS = {
    "online_invite_minutes": (1, 15, 10),   # how long a new invite code works
    "online_invite_uses": (1, 10, 1),       # how many guests one code lets in
    "online_max_guests": (1, 20, 7),        # guests at the same time
}


def clamp_setting(name, value):
    low, high, default = HOST_SETTINGS[name]
    try:
        v = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, v))


# ---- invite: the host's answer to the guest -------------------------------

def seal_answer(identity, request_id, guest_box_hex, payload):
    """Host: sign the payload and encrypt it for the guest only."""
    payload = dict(payload)
    payload["v"] = 1
    payload["req"] = request_id
    payload["exp"] = int(time.time()) + 300
    body = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode()
    sig = sodium().sign_detached(b"M2MP-JOIN1\n" + body, identity.sk)
    return base64.b64encode(sodium().box_seal(sig + body, bytes.fromhex(guest_box_hex))).decode()


def open_answer(sealed_b64, box_pk, box_sk, host_key_hex, request_id):
    """Guest: decrypt, check the host's signature and the binding to this request."""
    try:
        sealed = base64.b64decode(sealed_b64, validate=True)
    except ValueError:
        return None
    plain = sodium().box_seal_open(sealed, box_pk, box_sk)
    if plain is None or len(plain) < 65:
        return None
    sig, body = plain[:64], plain[64:]
    if not sodium().verify_detached(sig, b"M2MP-JOIN1\n" + body, bytes.fromhex(host_key_hex)):
        return None
    try:
        doc = json.loads(body.decode("utf-8"))
    except ValueError:
        return None
    if doc.get("v") != 1 or doc.get("req") != request_id or int(doc.get("exp", 0)) < time.time():
        return None
    return doc


# ---- admitting guests on the host's own server ----------------------------------------

class Admitter:
    """Creates a game account for an admitted guest on the host's own server and
    locks it again at the end of the session. The game database is never
    touched here: an external program does it (see docs/admit-contract.md).

      --admit test          no accounts (tests, demos)
      --admit cmd:<program> <program> admit <login>   password on stdin
                            <program> revoke <login>

    A host program can add kinds by subclassing and overriding create() and lock().
    """

    KINDS = ("test", "cmd")
    NOT_YET = ("stackctl", "docker")

    def __init__(self, spec):
        self.spec = spec or ""
        self.kind, _, self.arg = self.spec.partition(":")
        if self.kind in self.NOT_YET and self.kind not in self.KINDS:
            raise ValueError("--admit %s is not supported yet; use --admit cmd:<program> (docs/admit-contract.md)" % self.kind)
        self.accounts = {}   # handle -> login

    @staticmethod
    def _login_for(handle):
        base = re.sub(r"[^a-z0-9]", "", handle.lower())[:10] or "guest"
        return "o" + base + secrets.token_hex(2)

    def create(self, login, password, handle):
        if self.kind == "cmd":
            r = subprocess.run([self.arg, "admit", login], input=(password + "\n").encode(), stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=30)
            if r.returncode != 0:
                raise RuntimeError("admit command failed")
        elif self.kind != "test":
            raise ValueError("unknown admitter " + self.kind)

    def lock(self, login):
        if self.kind == "cmd":
            subprocess.run([self.arg, "revoke", login], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)

    def login_for(self, handle):
        return self.accounts.get(handle) if self.kind != "test" else None

    def admit(self, handle):
        if not self.kind:
            raise RuntimeError("no admitter")
        login = self.login_for(handle) or self._login_for(handle)
        password = "".join(secrets.choice("abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789") for _ in range(14))
        self.create(login, password, handle)
        self.accounts[handle] = login
        return login, password

    def revoke(self, handle):
        login = self.accounts.get(handle)
        if not login:
            return
        self.lock(login)

    def revoke_all(self):
        for handle in list(self.accounts):
            try:
                self.revoke(handle)
            except Exception:
                pass


def lan_address():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("192.0.2.1", 9))   # no connection is made, only the route is chosen
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def fp_from_log(path):
    fp = ""
    try:
        with open(path, "r", errors="replace") as f:
            for line in f:
                m = re.search(r"server key ([0-9a-f]{32})", line)
                if m:
                    fp = m.group(1)
    except OSError:
        pass
    return fp


# ---- guest: joining ---------------------------------------------------------

def join(service, code=None, lobby_id=None, wait=120, poll=1.5, pin=""):
    """pin: from an invite link; the host key the service names must match it
    (else nothing is waited for or written: pin_mismatch)."""
    box_pk, box_sk = sodium().box_keypair()
    body = {"box_pub": box_pk.hex()}
    if code:
        body["code"] = code
    else:
        body["lobby_id"] = lobby_id
    j = service.call("POST", "/v1/join", body)
    check_pin(pin, j.get("host_key", ""))
    rid = j["request_id"]
    deadline = time.time() + wait
    while time.time() < deadline:
        st = service.call("GET", "/v1/requests/" + rid)
        state = st.get("state")
        if state == "accepted":
            doc = open_answer(st.get("sealed", ""), box_pk, box_sk, j["host_key"], rid)
            if doc is None:
                raise ServiceError("bad_answer")
            doc["host_handle"] = j.get("host", "")
            doc["lobby_name"] = j.get("lobby_name", "")
            return doc
        if state in ("denied", "expired", "done"):
            raise ServiceError("denied" if state == "denied" else "timeout")
        time.sleep(poll)
    raise ServiceError("timeout")


_HOST_RE = re.compile(r"^[A-Za-z0-9.-]{1,253}$")


def write_client_server(client_dir, doc, local_host="127.0.0.1"):
    """Writes coop.cfg (server list) and the pin of the server key."""
    # With a tunnel the client connects to the address the companion
    # listens on (otherwise 127.0.0.1; the server names the same address
    # for the world and for map changes, its PROXY_IP).
    host = local_host if doc.get("tunnel") else str(doc.get("host", ""))
    fp = str(doc.get("fp", ""))
    auth = int(doc.get("auth", 0))
    channel = int(doc.get("channel", 0))
    if not _HOST_RE.match(host) or not (0 < auth < 65536 and 0 < channel < 65000):
        raise ServiceError("bad_answer")
    name = re.sub(r"[^ -~]", "", str(doc.get("name", host)))[:32] or host
    _write_private(os.path.join(client_dir, "coop.cfg"),
                   "# written by m2play_companion (join)\nhost=%s\nauth=%d\nchannel=%d\nname=%s\n" % (host, auth, channel, name))
    if re.fullmatch(r"[0-9a-f]{32}", fp):
        path = os.path.join(client_dir, hooks.known_servers_file)
        lines = []
        try:
            with open(path, "r") as f:
                lines = [l.rstrip("\r\n") for l in f]
        except OSError:
            pass
        # Several lines per address are allowed (each matching one counts): the
        # own server on 127.0.0.1 stays valid, the host's is added.
        pin = "%s fp:%s" % (host, fp)
        if pin not in lines:
            lines.append(pin)
        _write_private(path, "\n".join(l for l in lines if l) + "\n")
    return name


# ---- companion loop ---------------------------------------------------------

class Companion:
    def __init__(self, args):
        self.args = args
        self.data_dir = args.data_dir
        self.client_dir = args.client_dir
        self.service = load_service(self.data_dir, self.client_dir or "", hooks.service_url(args.admit))
        self.admitter = hooks.make_admitter(args.admit, self.data_dir) or Admitter(args.admit)
        self.extensions = []       # started in run(), see Hooks.extensions
        self.lock = threading.Lock()
        self.state = {"status": "idle", "message": "", "seq": 0, "last_id": ""}
        self.lobby = None          # {"id", "name", "visibility"}
        self.next_beat = 0
        self.next_poll = 0
        self.next_friends = 0
        self.guests = []
        self.guest_net = {}        # handle -> {"gid", "relay"}
        self.tunnel = None         # Host: TunnelHost
        self.tunnel_key = None     # Host: (public, secret) static tunnel key, None when plain (tunnel_security off or prefer without library)
        self.guest_secure = False
        mode = "off" if getattr(args, "insecure_lan", False) else hooks.tunnel_security
        self.security = mode if mode in ("require", "prefer", "off") else "require"
        self.insecure = self.security != "require"   # plaintext tunnel connections are acceptable
        self.mapper = None
        self.mapped = None
        self.lan = None
        self.local_codes = {}      # host: code -> expiry (for joining in the home network without the service)
        self.removed = set()       # Host: guests removed in this session (their join requests are refused)
        self.code_deny_until = 0   # Host: old service without revoke: refuse code joins until the code expired
        self.load_host_settings()
        self.guest_tunnel = None   # guest: GuestTunnel
        self.stop = False

    def load_host_settings(self):
        """Command line values clamped to the limits, hook values go first; read at start and at every "Start hosting"."""
        a = self.args
        extra = hooks.host_settings(a.admit)
        self.invite_minutes = extra.get("online_invite_minutes", clamp_setting("online_invite_minutes", getattr(a, "invite_minutes", 10)))
        self.invite_uses = extra.get("online_invite_uses", clamp_setting("online_invite_uses", getattr(a, "invite_uses", 1)))
        self.max_guests = extra.get("online_max_guests", clamp_setting("online_max_guests", getattr(a, "max_guests", 7)))

    # state for the client
    def set(self, **kw):
        with self.lock:
            self.state.update(kw)
            self.state["seq"] = int(self.state["seq"]) + 1
            self.state["updated"] = int(time.time())
            if self.client_dir:
                _write_private(os.path.join(self.client_dir, "online", "state.cfg"), kv_text(self.state))

    def fail(self, e):
        code = e.code if isinstance(e, ServiceError) else "internal"
        self.set(message="err_" + code)

    def refresh_me(self):
        try:
            me = self.service.call("GET", "/v1/me")
            self.set(handle=me.get("handle", ""))
        except ServiceError as e:
            self.set(handle="")
            if e.code != "not_registered":
                self.fail(e)

    def refresh_friends(self):
        try:
            f = self.service.call("GET", "/v1/friends")
        except ServiceError:
            return
        items = []
        for it in f.get("friends", []):
            entry = "%s:%s" % (it["handle"], it["state"])
            if it.get("lobby"):
                entry += ":" + it["lobby"]["id"]
            items.append(entry)
        self.set(friends=";".join(items))

    def refresh_lobbies(self):
        try:
            l = self.service.call("GET", "/v1/lobbies")
        except ServiceError as e:
            self.fail(e)
            return
        rows = []
        for it in l.get("lobbies", [])[:8]:
            name = re.sub(r"[;|=]", " ", it["name"])
            rows.append("%s|%s|%s|%d|%d|%s" % (it["id"], name, it["host"], it["players"], it["max_players"], it["visibility"]))
        self.set(lobbies=";".join(rows))

    # actions from the client
    def handle_request(self, req):
        action = req.get("action", "")
        try:
            if action == "register":
                self.service.call("POST", "/v1/register", {"handle": req.get("handle", "")})
                self.refresh_me()
                self.set(message="ok_registered")
            elif action == "host":
                self.start_host(req.get("visibility", "friends"), req.get("name", ""))
            elif action == "stop_host":
                self.stop_host()
                self.set(message="ok_stopped")
            elif action == "invite":
                self.new_invite(req.get("for", ""))
            elif action == "revoke_code":
                self.revoke_code()
            elif action == "remove_guest":
                self.remove_guest(req.get("handle", ""))
            elif action == "delete_account":
                if self.lobby:
                    self.stop_host()
                self.leave()
                self.service.call("DELETE", "/v1/me")
                self.set(status="idle", handle="", friends="", lobbies="", route="", message="ok_account_deleted")
            elif action == "join":
                if self.state.get("status") == "joining":
                    return
                parse_invite(req.get("code", ""))   # a broken link stops here, before anything is left
                self.leave()
                self.set(status="joining", message="info_joining", route="")
                code, pin = parse_invite(req.get("code", ""))
                t = threading.Thread(target=self.join_worker, args=(code, req.get("lobby", ""), req.get("lan", ""), pin), daemon=True)
                t.start()
            elif action == "leave":
                self.leave()
                self.set(status="idle", route="", message="ok_left")
            elif action == "lan_search":
                found = net.lan_search(timeout=1.5, port=self.args.lan_port)
                rows = []
                for ip, info in found[:8]:
                    name = re.sub(r"[;|=:]", " ", str(info.get("name", "")))[:32]
                    rows.append("%s|%d|%s|%s|%s" % (ip, int(info.get("tunnel_port", 0)), name,
                                                   re.sub(r"[^A-Za-z0-9_]", "", str(info.get("handle", ""))), info.get("visibility", "")))
                self.set(lan=";".join(rows), message="ok_lan" if rows else "info_no_lan")
            elif action in ("friend_add", "friend_accept", "friend_remove", "friend_block", "friend_unblock"):
                path = {"friend_add": "request", "friend_accept": "accept", "friend_remove": "remove",
                        "friend_block": "block", "friend_unblock": "unblock"}[action]
                self.service.call("POST", "/v1/friends/" + path, {"handle": req.get("handle", "")})
                self.refresh_friends()
                self.set(message="ok_" + action)
            elif action == "kick":
                # remove from the game and block on the service for good
                handle = req.get("handle", "")
                self.remove_guest(handle, message="")
                if not handle.startswith("lan_"):
                    self.service.call("POST", "/v1/friends/block", {"handle": handle})
                self.set(message="ok_kick")
            elif action == "lobbies":
                self.refresh_lobbies()
            elif action == "refresh":
                self.refresh_me()
                self.refresh_friends()
            elif action == "clear_secret":
                with self.lock:
                    self.state.pop("password", None)
                self.set()
            else:
                for ext in self.extensions:
                    if ext.handles(action):
                        ext.request(action, req)
                        break
        except (ServiceError, ValueError, RuntimeError) as e:
            self.fail(e)

    def join_worker(self, code, lobby_id, lan, pin=""):
        try:
            if lan:
                doc = self.lan_join(lan, code, pin)
            else:
                doc = join(self.service, code=code or None, lobby_id=lobby_id or None, pin=pin)
            route = self.connect_route(doc, lan)
            name = write_client_server(self.client_dir, doc, self.args.listen_host) if self.client_dir else doc.get("name", "")
            self.set(status="joined", message="ok_joined", server_name=name, login=doc.get("login", ""),
                     password=doc.get("password", ""), joined_host=doc.get("host_handle", ""), route=route,
                     tunnel_security="encrypted" if self.guest_secure else "plain")
        except ServiceError as e:
            self.set(status="idle")
            self.fail(e)
        except Exception as e:
            net.log("join: %r" % e)
            self.set(status="idle", message="err_internal")

    def lan_join(self, lan, code, pin=""):
        """Join in the home network without the service: straight to the host's tunnel port."""
        ip, _, port = lan.rpartition(":")
        box_pk, box_sk = sodium().box_keypair()
        rid = secrets.token_hex(16)
        try:
            ans = net.lan_join_request(ip, int(port), {"handle": self.state.get("handle") or "guest", "code": code,
                                                       "box_pub": box_pk.hex(), "req": rid})
        except (OSError, ValueError):
            raise ServiceError("no_host")
        if not ans.get("ok"):
            raise ServiceError(str(ans.get("error", "not_allowed")))
        check_pin(pin, ans.get("host_key", ""))
        doc = open_answer(ans.get("sealed", ""), box_pk, box_sk, str(ans.get("host_key", "")), rid)
        if doc is None:
            raise ServiceError("bad_answer")
        doc["host_handle"] = ans.get("handle", "")
        return doc

    def connect_route(self, doc, lan=""):
        """Chooses the way (home network, IPv6, IPv4, relay) and opens the local ports."""
        t = doc.get("tunnel")
        if not t:
            return "direct"
        ports = [int(p) for p in doc.get("ports", [])][:64]
        pin = None
        mode = getattr(self, "security", "require")
        if re.fullmatch(r"[0-9a-f]{64}", str(t.get("key", ""))) and mode != "off":
            pin = bytes.fromhex(t["key"])
            try:
                net.secure_lib()
            except net.SecureUnavailable as e:
                net.log("secure library: %s" % e)
                if mode == "require":
                    raise ServiceError("secure_unavailable")
                pin = None
        elif mode == "require":
            raise ServiceError("tunnel_unsecured")
        self.guest_secure = pin is not None
        net.log("tunnel to the host: %s" % ("encrypted" if pin else "plain"))
        cands = list(t.get("candidates", []))
        if lan:
            ip, _, port = lan.rpartition(":")
            cands.insert(0, {"kind": "lan", "host": ip, "port": int(port)})
        relay = None
        if doc.get("relay") and not lan:
            relay = net.RelayLink(self.service, doc["relay"], "guest", pin=pin, insecure=self.insecure)
        route = None
        for c in cands:
            if c.get("kind") not in ("lan", "ipv6", "ipv4") or not c.get("host"):
                continue
            if net.tunnel_ping(c["host"], int(c["port"]), t["gid"], t["secret"], timeout=2.0):
                route = {"kind": c["kind"], "host": c["host"], "port": int(c["port"]), "gid": t["gid"],
                         "secret": t["secret"], "pin": pin, "insecure": self.insecure, "fallback": relay}
                break
        if route is None:
            if relay is None:
                raise ServiceError("no_route")
            route = {"kind": "relay", "link": relay}
        try:
            self.guest_tunnel = net.GuestTunnel(ports, route, listen_host=self.args.listen_host)
        except OSError:
            if relay:
                relay.close()
            raise ServiceError("ports_busy")
        return route["kind"]

    def leave(self):
        if self.guest_tunnel:
            self.guest_tunnel.close()
            self.guest_tunnel = None

    def start_host(self, visibility, name):
        if visibility not in VISIBILITIES:
            raise ServiceError("bad_visibility")
        if not self.admitter.kind:
            raise ServiceError("no_server")
        name = re.sub(r"[^\w .'-]", "", name, flags=re.UNICODE)[:32] or (self.state.get("handle") or hooks.default_player_name)
        self.load_host_settings()
        self.tunnel_key = None
        if self.security != "off":
            try:
                self.tunnel_key = load_tunnel_key(self.data_dir)
            except ServiceError:
                if self.security == "require":
                    raise
        net.log("tunnel security: %s" % self.tunnel_security_state())
        r = self.service.call("POST", "/v1/lobbies", {"name": name, "visibility": visibility, "max_players": self.max_guests + 1,
                                                      "game_version": GAME_VERSION})
        self.lobby = {"id": r["lobby_id"], "name": name, "visibility": visibility}
        self.open_network()
        self.next_beat = time.time() + 30
        self.removed = set()
        self.code_deny_until = 0
        self.set(tunnel_security=self.tunnel_security_state())
        self.set(status="hosting", visibility=visibility, lobby_name=name, code="", code_expires=0, code_for="", guests="",
                 code_link="", code_qr="", code_pin="",
                 code_minutes=self.invite_minutes, code_uses=self.invite_uses, max_guests=self.max_guests, message="ok_hosting")
        if visibility in ("invite",):
            self.new_invite("")

    def stop_host(self):
        if self.lobby:
            try:
                self.service.call("DELETE", "/v1/lobbies/" + self.lobby["id"])
            except ServiceError:
                pass
        self.lobby = None
        for handle in list(self.guest_net):
            self.drop_guest(handle)
        self.close_network()
        self.admitter.revoke_all()
        self.guests = []
        self.local_codes = {}
        self.removed = set()
        self.code_deny_until = 0
        self.set(status="idle", code="", code_expires=0, code_for="", guests="", lobby_name="", reach="",
                 code_link="", code_qr="", code_pin="")

    # ---- host network ----
    def tunnel_security_state(self):
        if self.tunnel_key is None:
            return "plain"
        return "encrypted" if self.security == "require" else "encrypted_optional"

    def open_network(self):
        if self.tunnel:
            return
        a = self.args
        ports = net.listening_ports(a.game_host, net.game_ports(a.auth_port, a.channel_port))
        self.tunnel = net.TunnelHost(ports, game_host=a.game_host, bind_port=a.tunnel_port, lan_join=self.on_lan_join,
                                    key=self.tunnel_key, insecure=self.insecure)
        self.game_ports_open = ports
        try:
            self.lan = net.LanResponder(self.lan_info, port=a.lan_port)
        except OSError:
            self.lan = None
        reach = ["lan"]
        if net.global_ipv6() and self.tunnel.dual:
            reach.append("ipv6")
        self.mapped = None
        if not a.no_portmap:
            gw = None
            pmp_port = 5351
            if a.gateway:
                gw, _, gp = a.gateway.partition(":")
                pmp_port = int(gp or 5351)
            ssdp = ("239.255.255.250", 1900)
            if a.ssdp:
                sh, _, sp = a.ssdp.partition(":")
                ssdp = (sh, int(sp))
            self.mapper = net.PortMapper(self.tunnel.port, gateway=gw, pmp_port=pmp_port, ssdp_addr=ssdp,
                                         local_ip=a.address or None)
            self.mapped = self.mapper.map()
            if self.mapped:
                reach.append("ipv4:" + self.mapped[0])
        reach.append("relay")
        self.set(reach=",".join(reach))

    def close_network(self):
        if self.mapper:
            self.mapper.unmap()
            self.mapper = None
        if self.lan:
            self.lan.close()
            self.lan = None
        if self.tunnel:
            self.tunnel.close()
            self.tunnel = None

    def candidates(self):
        a = self.args
        out = []
        lan = a.address or net.lan_ipv4()
        if lan:
            out.append({"kind": "lan", "host": lan, "port": self.tunnel.port})
        v6 = net.global_ipv6()
        if v6 and self.tunnel.dual:
            out.append({"kind": "ipv6", "host": v6, "port": self.tunnel.port})
        if self.mapped:
            out.append({"kind": "ipv4", "host": self.mapped[1], "port": self.mapped[2]})
        return out

    def lan_info(self):
        if not self.lobby or not self.tunnel:
            return None
        return {"name": self.lobby["name"], "handle": self.state.get("handle", ""), "visibility": self.lobby["visibility"],
                "tunnel_port": self.tunnel.port, "players": 1 + len(self.guests)}

    def guest_payload(self, handle, relay_id=None):
        login, password = self.admitter.admit(handle)
        gid, secret = self.tunnel.add_guest()
        self.guest_net[handle] = {"gid": gid, "relay": None}
        if relay_id:
            self.guest_net[handle]["relay"] = net.RelayLink(self.service, relay_id, "host", self.game_ports_open, self.args.game_host,
                                                         key=self.tunnel_key, insecure=self.insecure)
        return {"auth": self.args.auth_port, "channel": self.args.channel_port, "fp": self.fp(), "name": self.lobby["name"],
                "login": login, "password": password, "ports": self.game_ports_open,
                "tunnel": {"gid": gid, "secret": secret, "candidates": self.candidates(),
                              "key": self.tunnel_key[0].hex() if self.tunnel_key else ""}, "relay": relay_id or ""}

    def drop_guest(self, handle):
        g = self.guest_net.pop(handle, None)
        if not g:
            return
        if self.tunnel:
            self.tunnel.remove_guest(g["gid"])
        if g["relay"]:
            g["relay"].close()

    def on_lan_join(self, req):
        """Home network without the service: public games and valid codes;
        friends and private games need the service (friendship and account can be checked)."""
        if not self.lobby:
            return {"ok": False, "error": "lobby_gone"}
        handle = re.sub(r"[^A-Za-z0-9_]", "", str(req.get("handle", "")))[:24] or "guest"
        box = str(req.get("box_pub", ""))
        rid = str(req.get("req", ""))
        if not re.fullmatch(r"[0-9a-f]{64}", box) or not re.fullmatch(r"[0-9a-f]{32}", rid):
            return {"ok": False, "error": "bad_request"}
        vis = self.lobby["visibility"]
        code = re.sub(r"[^A-Z0-9]", "", str(req.get("code", "")).upper())
        if vis == "invite" and code:
            exp = self.local_codes.pop(code, 0)
            if exp < time.time():
                return {"ok": False, "error": "bad_code"}
        elif vis != "public":
            return {"ok": False, "error": "not_allowed"}
        if "lan_" + handle in self.removed:
            return {"ok": False, "error": "not_allowed"}
        if len(self.guests) >= self.max_guests:
            return {"ok": False, "error": "lobby_full"}
        try:
            payload = self.guest_payload("lan_" + handle)
        except Exception:
            return {"ok": False, "error": "internal"}
        if "lan_" + handle not in self.guests:
            self.guests.append("lan_" + handle)
            self.set(guests=",".join(self.guests), message="ok_guest")
        return {"ok": True, "sealed": seal_answer(self.service.id, rid, box, payload),
                "host_key": self.service.id.key_hex, "handle": self.state.get("handle", "")}

    def new_invite(self, for_handle):
        if not self.lobby:
            raise ServiceError("not_hosting")
        if self.code_deny_until > time.time():
            # an old service could not withdraw the last code; until it has
            # expired every code join is refused, so no new code is made
            raise ServiceError("service_old")
        uses = 1 if for_handle else self.invite_uses   # a personal code is for one player
        r = self.service.call("POST", "/v1/invites", {"lobby_id": self.lobby["id"], "for_handle": for_handle,
                                                      "ttl": self.invite_minutes * 60, "uses": uses})
        if not for_handle:
            self.local_codes[re.sub(r"[^A-Z0-9]", "", r["code"])] = r["expires_at"]
        self.set(code=r["code"], code_expires=r["expires_at"], code_for=for_handle, code_minutes=self.invite_minutes,
                 code_uses=int(r.get("uses", uses)), message="ok_code", **self.share_values(r["code"]))

    def share_values(self, code):
        """Link and QR code (code + the host key's pin) for the window and
        the server tool; empty when the QR code cannot be made."""
        pin = invite_pin(self.service.id.key_hex)
        link = invite_link(self.service.url, code, pin)
        try:
            import m2play_qr
            qr = m2play_qr.pack(m2play_qr.matrix(link))
        except (ImportError, ValueError) as e:
            net.log("invite qr: %r" % e)
            qr = ""
        return {"code_link": link, "code_qr": qr, "code_pin": " ".join(pin[i:i + 4] for i in range(0, 16, 4))}

    def revoke_code(self):
        """Withdraws the shown code (and every other open code of the lobby) at
        once: on the service, in the home network list and in the window."""
        if not self.lobby:
            raise ServiceError("not_hosting")
        expires = int(self.state.get("code_expires") or 0)
        self.local_codes = {}
        try:
            self.service.call("POST", "/v1/invites/revoke", {"lobby_id": self.lobby["id"]})
        except ServiceError as e:
            if e.code != "not_found":
                raise
            # service from before 2026-11-19: refuse every code join here
            # until the withdrawn code would have expired anyway
            self.code_deny_until = max(self.code_deny_until, expires if expires > time.time() else time.time() + INVITE_MAX_SECONDS)
        self.set(code="", code_expires=0, code_for="", code_link="", code_qr="", code_pin="", message="ok_code_revoked")

    def remove_guest(self, handle, message="ok_removed"):
        """Ends a guest's visit: tunnel and relay closed, guest login locked,
        and new join requests of this player are refused until hosting ends."""
        if handle not in self.guests:
            raise ServiceError("unknown_guest")
        self.drop_guest(handle)
        self.admitter.revoke(handle)
        self.removed.add(handle)
        self.guests = [g for g in self.guests if g != handle]
        if message:
            self.set(guests=",".join(self.guests), message=message)
        else:
            self.set(guests=",".join(self.guests))

    def host_tick(self):
        now = time.time()
        if now >= self.next_beat:
            self.service.call("POST", "/v1/lobbies/%s/heartbeat" % self.lobby["id"], {"players": 1 + len(self.guests)})
            self.next_beat = now + 30
        if now < self.next_poll:
            return
        self.next_poll = now + 2
        reqs = self.service.call("GET", "/v1/lobbies/%s/requests" % self.lobby["id"]).get("requests", [])
        for r in reqs:
            accept = True
            sealed = None
            refuse = (r["guest"] in self.removed or (r.get("via") == "code" and self.code_deny_until > now)
                      or (r["guest"] not in self.guests and len(self.guests) >= self.max_guests))
            if refuse:
                self.service.call("POST", "/v1/requests/%s/answer" % r["request_id"], {"accept": False})
                continue
            try:
                relay_id = None
                if not self.args.no_relay:
                    relay_id = self.service.call("POST", "/v1/requests/%s/relay" % r["request_id"]).get("relay_id")
                payload = self.guest_payload(r["guest"], relay_id)
                sealed = seal_answer(self.service.id, r["request_id"], r["box_pub"], payload)
            except Exception as e:
                net.log("admit: %r" % e)
                accept = False
            self.service.call("POST", "/v1/requests/%s/answer" % r["request_id"],
                              {"accept": accept, "sealed": sealed} if accept else {"accept": False})
            if accept and r["guest"] not in self.guests:
                self.guests.append(r["guest"])
                self.set(guests=",".join(self.guests), message="ok_guest")

    def fp(self):
        if self.args.fp:
            return self.args.fp
        if self.args.fp_from_log:
            return fp_from_log(self.args.fp_from_log)
        return ""

    def run(self):
        req_path = os.path.join(self.client_dir, "online", "request.cfg") if self.client_dir else ""
        if self.client_dir:
            os.makedirs(os.path.join(self.client_dir, "online"), exist_ok=True)
        self.set(status="idle", hosting_possible=1 if self.admitter.kind else 0)
        self.refresh_me()
        self.refresh_friends()
        for ext in hooks.extensions(self):
            try:
                ext.start()
                self.extensions.append(ext)
            except Exception as e:   # an extension never takes the companion down
                net.log("extension off (%r)" % (e,))
        while not self.stop:
            if req_path and os.path.exists(req_path):
                req = read_kv(req_path)
                if req.get("end") == "1":
                    try:
                        os.remove(req_path)
                    except OSError:
                        pass
                    self.handle_request(req)
                    self.set(last_id=req.get("id", ""))
            if self.lobby:
                try:
                    self.host_tick()
                except ServiceError as e:
                    self.fail(e)
                    self.next_poll = time.time() + 5
            if time.time() >= self.next_friends:
                self.next_friends = time.time() + 20
                self.refresh_friends()
            for ext in self.extensions:
                ext.tick(time.time())
            time.sleep(0.3)
        self.stop_host()
        self.leave()


# ---- command line -----------------------------------------------------------

def main(argv=None):
    p = argparse.ArgumentParser(description="Play Together companion")
    sub = p.add_subparsers(dest="cmd", required=True)

    def common(sp):
        sp.add_argument("--data-dir", required=True)
        return sp

    s = common(sub.add_parser("setup"))
    s.add_argument("--service-url", default="", help="default: online-service.cfg")
    s.add_argument("--service-key", default="", help="default: online-service.cfg")
    s = common(sub.add_parser("register"))
    s.add_argument("handle")
    common(sub.add_parser("whoami"))
    s = sub.add_parser("fingerprint", help="short check number of the configured service key (compare with the setup page)")
    s.add_argument("--data-dir", default="")
    s.add_argument("--client-dir", default="")
    common(sub.add_parser("delete-account", help="delete the account and all its data on the service"))
    s = common(sub.add_parser("friend"))
    s.add_argument("action", choices=["request", "accept", "remove", "block", "unblock", "list"])
    s.add_argument("handle", nargs="?", default="")
    common(sub.add_parser("lobbies"))
    s = common(sub.add_parser("join"))
    s.add_argument("--code", default="", help="invite code or invite link (the link also checks the host key)")
    s.add_argument("--lobby", default="")
    s.add_argument("--client-dir", default="")
    s = common(sub.add_parser("run"))
    s.add_argument("--client-dir", default="")
    s.add_argument("--admit", default="")
    s.add_argument("--address", default="")
    s.add_argument("--auth-port", type=int, default=11000)
    s.add_argument("--channel-port", type=int, default=13000)
    s.add_argument("--fp", default="")
    s.add_argument("--fp-from-log", default="")
    s.add_argument("--game-host", default="127.0.0.1", help="where the host's game ports are reached")
    s.add_argument("--tunnel-port", type=int, default=net.DEFAULT_TUNNEL_PORT)
    s.add_argument("--lan-port", type=int, default=net.LAN_PORT)
    s.add_argument("--listen-host", default="127.0.0.1", help="guest: local address of the game ports")
    s.add_argument("--invite-minutes", type=int, default=10, help="invite code lifetime 1-15")
    s.add_argument("--invite-uses", type=int, default=1, help="guests per code 1-10")
    s.add_argument("--max-guests", type=int, default=7, help="guests at the same time 1-20")
    s.add_argument("--no-portmap", action="store_true")
    s.add_argument("--no-relay", action="store_true")
    s.add_argument("--insecure-lan", action="store_true",
                   help="local tests only: plain tunnel connections without encryption (same as tunnel_security off)")
    s.add_argument("--gateway", default="", help="test: NAT-PMP/PCP gateway host[:port]")
    s.add_argument("--ssdp", default="", help="test: SSDP address host:port")
    hooks.add_run_arguments(s)
    a = p.parse_args(argv)

    if a.cmd == "fingerprint":
        key = read_kv(os.path.join(a.data_dir, "online.cfg")).get("service_key", "") if a.data_dir else ""
        defaults = service_defaults(a.client_dir)
        key = key or defaults.get("service_key", "")
        if not re.fullmatch(r"[0-9a-f]{64}", key):
            print("no service key yet: enter service_key in online-service.cfg (shown by the setup page)")
            return 1
        print(key_fingerprint(key))
        return 0
    if a.cmd == "setup":
        defaults = service_defaults(getattr(a, "client_dir", "") or "")
        url = a.service_url or defaults.get("service_url", "")
        key = a.service_key or defaults.get("service_key", "")
        if not re.fullmatch(r"[0-9a-f]{64}", key):
            p.error("service key: 64 hex (--service-key or online-service.cfg)")
        Service(url, key, Identity(a.data_dir))   # validates the URL
        # explicit values only; otherwise the defaults apply (an address change happens in one place)
        lines = "".join("%s=%s\n" % (k, v) for k, v in (("service_url", a.service_url), ("service_key", a.service_key)) if v)
        _write_private(os.path.join(a.data_dir, "online.cfg"), lines)
        print("ok")
        return 0
    try:
        svc = load_service(a.data_dir, getattr(a, "client_dir", "") or "")
        if a.cmd == "register":
            print(json.dumps(svc.call("POST", "/v1/register", {"handle": a.handle})))
        elif a.cmd == "whoami":
            print(json.dumps(svc.call("GET", "/v1/me")))
        elif a.cmd == "delete-account":
            print(json.dumps(svc.call("DELETE", "/v1/me")))
        elif a.cmd == "friend":
            if a.action == "list":
                print(json.dumps(svc.call("GET", "/v1/friends")))
            else:
                print(json.dumps(svc.call("POST", "/v1/friends/" + a.action, {"handle": a.handle})))
        elif a.cmd == "lobbies":
            print(json.dumps(svc.call("GET", "/v1/lobbies")))
        elif a.cmd == "join":
            code, pin = parse_invite(a.code)
            doc = join(svc, code=code or None, lobby_id=a.lobby or None, pin=pin)
            if a.client_dir:
                write_client_server(a.client_dir, doc)
            doc.pop("password", None)   # never on the console
            print(json.dumps(doc))
        elif a.cmd == "run":
            c = Companion(a)
            signal.signal(signal.SIGTERM, lambda *_: setattr(c, "stop", True))
            try:
                c.run()
            except KeyboardInterrupt:
                c.stop_host()
    except ServiceError as e:
        print("error: " + hooks.text(e.code), file=sys.stderr)
        return 1
    except ValueError as e:
        print("error: %s" % e, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
