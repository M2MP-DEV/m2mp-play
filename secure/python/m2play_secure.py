#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 M2MP and contributors
"""ctypes wrapper for the secure channel (Noise NX, X25519, ChaCha20-Poly1305).

    from m2play_secure import Channel, generate_keypair
    srv_pub, srv_sec = generate_keypair()
    cli = Channel.initiator(pinned_server_key=srv_pub)   # pin: check after the handshake
    srv = Channel.responder(srv_sec, srv_pub)
    srv.feed(cli.take_output()); cli.feed(srv.take_output())
    cli.seal(b"hello"); srv.feed(cli.take_output()); srv.take_plain()   # b"hello"

The channel does no I/O. Send what take_output() returns, feed what the socket delivered.
feed() raises SecureError on a protocol error or forgery: close the connection.
The library is searched in: env M2PLAY_SECURE_LIB (file), the folder of this script, and the
build folder build/secure in a parent folder.
"""
from __future__ import annotations

import ctypes
import os
import sys
from ctypes import POINTER, c_char_p, c_int, c_size_t, c_uint8, c_void_p
from pathlib import Path

KEY_BYTES = 32
HASH_BYTES = 64
MAX_FRAME_PLAIN = 16384

OK, ERR_ARG, ERR_PROTOCOL, ERR_PIN = 0, -1, -2, -4
STATE_IDLE, STATE_HANDSHAKE, STATE_ESTABLISHED, STATE_FAILED = 0, 1, 2, 3


class SecureError(Exception):
    pass


class PinMismatch(SecureError):
    pass


def _lib_names() -> list[str]:
    if sys.platform == "win32":
        return ["m2play_secure_c.dll"]
    if sys.platform == "darwin":
        return ["libm2play_secure_c.dylib"]
    return ["libm2play_secure_c.so"]


def _candidates() -> list[Path]:
    out: list[Path] = []
    env = os.environ.get("M2PLAY_SECURE_LIB")
    if env:
        out.append(Path(env))
    here = Path(__file__).resolve().parent
    names = _lib_names()
    dirs = [here, here.parent / "build", here.parent / "build" / "secure"]
    for up in here.parents:
        dirs.append(up / "build" / "secure")
        build = up / "_work" / "build"
        if build.is_dir():
            dirs.extend(sorted(p for p in build.iterdir() if "secure" in p.name))
            dirs.extend(sorted(p / "secure" for p in build.iterdir() if "secure" in p.name))
    for d in dirs:
        for n in names:
            out.append(d / n)
    return out


def _load() -> ctypes.CDLL:
    tried = []
    for p in _candidates():
        if p.is_file():
            try:
                return ctypes.CDLL(str(p))
            except OSError as e:
                tried.append(f"{p}: {e}")
    raise SecureError("secure channel library not found (set M2PLAY_SECURE_LIB); " + "; ".join(tried))


_lib = _load()
_u8p = POINTER(c_uint8)
_lib.m2ps_init.restype = c_int
_lib.m2ps_api_version.restype = c_int
_lib.m2ps_keygen.argtypes = [c_void_p, c_void_p]
_lib.m2ps_public_from_secret.argtypes = [c_char_p, c_void_p]
_lib.m2ps_new_initiator.restype = c_void_p
_lib.m2ps_new_responder.argtypes = [c_char_p, c_char_p]
_lib.m2ps_new_responder.restype = c_void_p
_lib.m2ps_free.argtypes = [c_void_p]
_lib.m2ps_feed.argtypes = [c_void_p, c_char_p, c_size_t]
_lib.m2ps_seal.argtypes = [c_void_p, c_char_p, c_size_t]
_lib.m2ps_output_size.argtypes = [c_void_p]
_lib.m2ps_output_size.restype = c_size_t
_lib.m2ps_plain_size.argtypes = [c_void_p]
_lib.m2ps_plain_size.restype = c_size_t
_lib.m2ps_take_output.argtypes = [c_void_p, c_void_p, c_size_t, POINTER(c_size_t)]
_lib.m2ps_take_plain.argtypes = [c_void_p, c_void_p, c_size_t, POINTER(c_size_t)]
_lib.m2ps_state.argtypes = [c_void_p]
_lib.m2ps_is_established.argtypes = [c_void_p]
_lib.m2ps_error.argtypes = [c_void_p]
_lib.m2ps_error.restype = c_char_p
_lib.m2ps_remote_static.argtypes = [c_void_p, c_void_p]
_lib.m2ps_check_pin.argtypes = [c_void_p, c_char_p]
_lib.m2ps_handshake_hash.argtypes = [c_void_p, c_void_p]

if _lib.m2ps_init() != OK:
    raise SecureError("no usable random source")


def api_version() -> int:
    return _lib.m2ps_api_version()


def generate_keypair() -> tuple[bytes, bytes]:
    """Returns (public, secret), 32 bytes each."""
    pub, sec = ctypes.create_string_buffer(KEY_BYTES), ctypes.create_string_buffer(KEY_BYTES)
    if _lib.m2ps_keygen(pub, sec) != OK:
        raise SecureError("key generation failed")
    return pub.raw, sec.raw


def public_from_secret(secret: bytes) -> bytes:
    if len(secret) != KEY_BYTES:
        raise ValueError("secret key must be 32 bytes")
    pub = ctypes.create_string_buffer(KEY_BYTES)
    if _lib.m2ps_public_from_secret(secret, pub) != OK:
        raise SecureError("bad secret key")
    return pub.raw


class Channel:
    def __init__(self, handle: int, pinned: bytes | None = None):
        if not handle:
            raise SecureError("could not create channel")
        self._h = handle
        self._pinned = pinned

    @classmethod
    def initiator(cls, pinned_server_key: bytes | None = None) -> "Channel":
        """Client side; the hello is waiting in take_output(). With pinned_server_key, the handshake
        fails (PinMismatch) when the server proves another static key."""
        if pinned_server_key is not None and len(pinned_server_key) != KEY_BYTES:
            raise ValueError("pinned key must be 32 bytes")
        return cls(_lib.m2ps_new_initiator(), pinned_server_key)

    @classmethod
    def responder(cls, secret: bytes, public: bytes) -> "Channel":
        if len(secret) != KEY_BYTES or len(public) != KEY_BYTES:
            raise ValueError("keys must be 32 bytes")
        return cls(_lib.m2ps_new_responder(secret, public))

    def close(self) -> None:
        if self._h:
            _lib.m2ps_free(self._h)
            self._h = None

    __del__ = close

    def __enter__(self) -> "Channel":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def _check(self) -> int:
        if not self._h:
            raise SecureError("channel closed")
        return self._h

    def feed(self, data: bytes) -> None:
        h = self._check()
        rc = _lib.m2ps_feed(h, bytes(data), len(data))
        if rc != OK:
            raise SecureError(self.error or f"feed failed ({rc})")
        if self._pinned is not None and self.established:
            if _lib.m2ps_check_pin(h, self._pinned) != OK:
                self.close()
                raise PinMismatch("server key does not match the pinned key")

    def seal(self, data: bytes) -> None:
        """Encrypts data (any length) into frames; get them with take_output()."""
        h = self._check()
        for i in range(0, len(data), MAX_FRAME_PLAIN):
            chunk = bytes(data[i:i + MAX_FRAME_PLAIN])
            if _lib.m2ps_seal(h, chunk, len(chunk)) != OK:
                raise SecureError("seal failed (channel not established)")

    def _take(self, size_fn, take_fn) -> bytes:
        h = self._check()
        n = size_fn(h)
        buf = ctypes.create_string_buffer(max(n, 1))
        got = c_size_t(0)
        take_fn(h, buf, n, ctypes.byref(got))
        return buf.raw[:got.value]

    def take_output(self) -> bytes:
        return self._take(_lib.m2ps_output_size, _lib.m2ps_take_output)

    def take_plain(self) -> bytes:
        return self._take(_lib.m2ps_plain_size, _lib.m2ps_take_plain)

    @property
    def state(self) -> int:
        return _lib.m2ps_state(self._check())

    @property
    def established(self) -> bool:
        return bool(self._h) and _lib.m2ps_is_established(self._h) == 1

    @property
    def error(self) -> str:
        return (_lib.m2ps_error(self._check()) or b"").decode("utf-8", "replace")

    @property
    def remote_static(self) -> bytes:
        """Initiator: the server static key proven in the handshake."""
        out = ctypes.create_string_buffer(KEY_BYTES)
        if _lib.m2ps_remote_static(self._check(), out) != OK:
            raise SecureError("not an established initiator")
        return out.raw

    @property
    def handshake_hash(self) -> bytes:
        out = ctypes.create_string_buffer(HASH_BYTES)
        if _lib.m2ps_handshake_hash(self._check(), out) != OK:
            raise SecureError("not established")
        return out.raw


def handshake_pair(secret: bytes, public: bytes, pinned: bytes | None = None) -> tuple[Channel, Channel]:
    """Convenience for tests: (client, server), both established, in memory."""
    cli = Channel.initiator(pinned if pinned is not None else public)
    srv = Channel.responder(secret, public)
    srv.feed(cli.take_output())
    cli.feed(srv.take_output())
    return cli, srv
