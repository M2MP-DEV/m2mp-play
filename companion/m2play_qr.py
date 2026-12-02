#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2026 M2MP and contributors
"""Small QR code encoder (ISO/IEC 18004) for invite links: byte mode,
error correction M (falls back to L), versions 1-10 (up to 213 bytes).
Standard library only, no downloads. Used by the online companion
(m2play_companion.py: the client window draws the matrix) and by server tools
(text QR in the terminal).

  python3 m2play_qr.py [--plain] TEXT     print TEXT as a QR code in the terminal

matrix(text) -> list of rows, each a list of 0/1 (1 = dark), no quiet zone.
"""
import sys

# (ec codewords per block, [(blocks, data codewords per block), ...])
_BLOCKS = {
    "L": {1: (7, [(1, 19)]), 2: (10, [(1, 34)]), 3: (15, [(1, 55)]), 4: (20, [(1, 80)]),
          5: (26, [(1, 108)]), 6: (18, [(2, 68)]), 7: (20, [(2, 78)]), 8: (24, [(2, 97)]),
          9: (30, [(2, 116)]), 10: (18, [(2, 68), (2, 69)])},
    "M": {1: (10, [(1, 16)]), 2: (16, [(1, 28)]), 3: (26, [(1, 44)]), 4: (18, [(2, 32)]),
          5: (24, [(2, 43)]), 6: (16, [(4, 27)]), 7: (18, [(4, 31)]), 8: (22, [(2, 38), (2, 39)]),
          9: (22, [(3, 36), (2, 37)]), 10: (26, [(4, 43), (1, 44)])},
}
_ALIGN = {1: [], 2: [6, 18], 3: [6, 22], 4: [6, 26], 5: [6, 30], 6: [6, 34],
          7: [6, 22, 38], 8: [6, 24, 42], 9: [6, 26, 46], 10: [6, 28, 50]}
_ECL_BITS = {"L": 1, "M": 0}
MAX_VERSION = 10

# GF(256) with the QR polynomial x^8 + x^4 + x^3 + x^2 + 1
_EXP = [0] * 512
_LOG = [0] * 256
_x = 1
for _i in range(255):
    _EXP[_i] = _x
    _LOG[_x] = _i
    _x <<= 1
    if _x & 0x100:
        _x ^= 0x11D
for _i in range(255, 512):
    _EXP[_i] = _EXP[_i - 255]


def _mul(a, b):
    if a == 0 or b == 0:
        return 0
    return _EXP[_LOG[a] + _LOG[b]]


def _generator(n):
    g = [1]
    for i in range(n):
        nxt = [0] * (len(g) + 1)
        for j, c in enumerate(g):
            nxt[j] ^= c
            nxt[j + 1] ^= _mul(c, _EXP[i])
        g = nxt
    return g


def _rs_remainder(data, n):
    gen = _generator(n)
    rem = list(data) + [0] * n
    for i in range(len(data)):
        c = rem[i]
        if c:
            for j in range(1, len(gen)):
                rem[i + j] ^= _mul(gen[j], c)
    return rem[len(data):]


def _capacity(version, ecl):
    _ec, groups = _BLOCKS[ecl][version]
    return sum(n * k for n, k in groups)


def _codewords(data, version, ecl):
    cap = _capacity(version, ecl)
    bits = []

    def put(value, length):
        for i in range(length - 1, -1, -1):
            bits.append((value >> i) & 1)
    put(0b0100, 4)                                   # byte mode
    put(len(data), 8 if version < 10 else 16)
    for b in data:
        put(b, 8)
    put(0, min(4, cap * 8 - len(bits)))              # terminator
    while len(bits) % 8:
        bits.append(0)
    words = [int("".join(map(str, bits[i:i + 8])), 2) for i in range(0, len(bits), 8)]
    pad = (0xEC, 0x11)
    i = 0
    while len(words) < cap:
        words.append(pad[i % 2])
        i += 1
    # split into blocks, add error correction, interleave
    ec, groups = _BLOCKS[ecl][version]
    blocks, pos = [], 0
    for n, k in groups:
        for _ in range(n):
            blocks.append(words[pos:pos + k])
            pos += k
    ecs = [_rs_remainder(b, ec) for b in blocks]
    out = []
    for i in range(max(len(b) for b in blocks)):
        for b in blocks:
            if i < len(b):
                out.append(b[i])
    for i in range(ec):
        for e in ecs:
            out.append(e[i])
    return out


def _bch(value, poly, shift):
    v = value << shift
    top = poly.bit_length() - 1
    while v.bit_length() - 1 >= top:
        v ^= poly << (v.bit_length() - 1 - top)
    return (value << shift) | v


_MASKS = [
    lambda x, y: (x + y) % 2 == 0,
    lambda x, y: y % 2 == 0,
    lambda x, y: x % 3 == 0,
    lambda x, y: (x + y) % 3 == 0,
    lambda x, y: (x // 3 + y // 2) % 2 == 0,
    lambda x, y: (x * y) % 2 + (x * y) % 3 == 0,
    lambda x, y: ((x * y) % 2 + (x * y) % 3) % 2 == 0,
    lambda x, y: ((x + y) % 2 + (x * y) % 3) % 2 == 0,
]


class _Grid(object):
    def __init__(self, version):
        self.version = version
        self.size = 17 + 4 * version
        self.m = [[0] * self.size for _ in range(self.size)]
        self.fn = [[False] * self.size for _ in range(self.size)]

    def set(self, x, y, dark):
        self.m[y][x] = 1 if dark else 0
        self.fn[y][x] = True

    def functions(self):
        s = self.size
        for i in range(s):                           # timing patterns
            self.set(6, i, i % 2 == 0)
            self.set(i, 6, i % 2 == 0)
        for cx, cy in ((3, 3), (s - 4, 3), (3, s - 4)):   # finders with separators
            for dy in range(-4, 5):
                for dx in range(-4, 5):
                    x, y = cx + dx, cy + dy
                    if 0 <= x < s and 0 <= y < s:
                        d = max(abs(dx), abs(dy))
                        self.set(x, y, d != 2 and d != 4)
        pos = _ALIGN[self.version]
        last = len(pos) - 1
        for i, cx in enumerate(pos):
            for j, cy in enumerate(pos):
                if (i == 0 and j == 0) or (i == 0 and j == last) or (i == last and j == 0):
                    continue
                for dy in range(-2, 3):
                    for dx in range(-2, 3):
                        self.set(cx + dx, cy + dy, max(abs(dx), abs(dy)) != 1)
        self.format_bits(0, "M")                     # reserve the format areas
        if self.version >= 7:
            bits = _bch(self.version, 0x1F25, 12)
            for i in range(18):
                dark = (bits >> i) & 1
                a, b = s - 11 + i % 3, i // 3
                self.set(a, b, dark)
                self.set(b, a, dark)

    def format_bits(self, mask, ecl):
        s = self.size
        bits = _bch((_ECL_BITS[ecl] << 3) | mask, 0x537, 10) ^ 0x5412
        bit = lambda i: (bits >> i) & 1
        for i in range(6):
            self.set(8, i, bit(i))
        self.set(8, 7, bit(6))
        self.set(8, 8, bit(7))
        self.set(7, 8, bit(8))
        for i in range(9, 15):
            self.set(14 - i, 8, bit(i))
        for i in range(8):
            self.set(s - 1 - i, 8, bit(i))
        for i in range(8, 15):
            self.set(8, s - 15 + i, bit(i))
        self.set(8, s - 8, 1)                        # the dark module

    def place(self, words):
        s = self.size
        total = len(words) * 8
        i = 0
        right = s - 1
        while right >= 1:
            if right == 6:
                right = 5
            for vert in range(s):
                for j in range(2):
                    x = right - j
                    upward = ((right + 1) & 2) == 0
                    y = s - 1 - vert if upward else vert
                    if not self.fn[y][x] and i < total:
                        self.m[y][x] = (words[i >> 3] >> (7 - (i & 7))) & 1
                        i += 1
            right -= 2

    def masked(self, mask):
        f = _MASKS[mask]
        out = [row[:] for row in self.m]
        for y in range(self.size):
            for x in range(self.size):
                if not self.fn[y][x] and f(x, y):
                    out[y][x] ^= 1
        return out


def _penalty(m):
    s = len(m)
    score = 0
    lines = [row for row in m] + [[m[y][x] for y in range(s)] for x in range(s)]
    for line in lines:
        run, prev = 0, -1
        for v in line:
            if v == prev:
                run += 1
            else:
                if run >= 5:
                    score += run - 2
                run, prev = 1, v
        if run >= 5:
            score += run - 2
        text = "".join(map(str, line))
        score += 40 * (text.count("10111010000") + text.count("00001011101"))
    for y in range(s - 1):
        for x in range(s - 1):
            v = m[y][x]
            if v == m[y][x + 1] == m[y + 1][x] == m[y + 1][x + 1]:
                score += 3
    dark = sum(sum(row) for row in m)
    score += 10 * (abs(dark * 20 - s * s * 10) // (s * s))
    return score


def matrix(text, ecl="M"):
    """QR matrix of text (str or bytes): rows of 0/1, 1 = dark."""
    data = text.encode("utf-8") if not isinstance(text, bytes) else text
    for level in (ecl, "L"):
        for version in range(1, MAX_VERSION + 1):
            head = 4 + (8 if version < 10 else 16)
            if head + 8 * len(data) <= 8 * _capacity(version, level):
                grid = _Grid(version)
                grid.functions()
                grid.place(_codewords(data, version, level))
                best = None
                for mask in range(8):
                    grid.format_bits(mask, level)
                    m = grid.masked(mask)
                    p = _penalty(m)
                    if best is None or p < best[0]:
                        best = (p, mask, m)
                grid.format_bits(best[1], level)
                return grid.masked(best[1])
    raise ValueError("text too long for a QR code up to version %d" % MAX_VERSION)


def pack(m):
    """Compact form for a key=value file: '<size>:' and one hex string per row,
    rows separated by '.' (most significant bit = left module)."""
    rows = []
    for row in m:
        bits = "".join(map(str, row)) + "0" * (-len(row) % 4)
        rows.append("%0*x" % (len(bits) // 4, int(bits, 2)))
    return "%d:%s" % (len(m), ".".join(rows))


def terminal(m, colour=True, quiet=2):
    """Text QR with half blocks (two module rows per text line). With colour,
    dark modules are black on a white field on every terminal; without it,
    light modules are drawn (for dark terminals)."""
    s = len(m)
    full = [[0] * (s + 2 * quiet) for _ in range(quiet)]
    full += [[0] * quiet + list(row) + [0] * quiet for row in m]
    full += [[0] * (s + 2 * quiet) for _ in range(quiet + 1)]
    out = []
    for y in range(0, s + 2 * quiet, 2):
        line = []
        for x in range(s + 2 * quiet):
            top, bottom = full[y][x], full[y + 1][x]
            if not colour:
                top, bottom = 1 - top, 1 - bottom
            line.append({(1, 1): u"█", (1, 0): u"▀", (0, 1): u"▄", (0, 0): u" "}[(top, bottom)])
        text = "".join(line)
        out.append(u"\x1b[30;107m" + text + u"\x1b[0m" if colour else text)
    return u"\n".join(out)


def main(argv):
    colour = "--plain" not in argv
    args = [a for a in argv if a != "--plain"]
    if len(args) != 1:
        sys.stderr.write("usage: m2play_qr.py [--plain] TEXT\n")
        return 2
    out = (terminal(matrix(args[0]), colour) + u"\n").encode("utf-8")   # block characters on any locale
    getattr(sys.stdout, "buffer", sys.stdout).write(out)
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
