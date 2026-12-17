# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Matthew Stanley
"""GameCube containers written with CPython's zlib, bz2 and lzma encoders.

Usage: nintendo_disc_test.py <recomp_image_disc_hash executable>

Each fixture is decoded by the C++ reader (through recomp_image_open) and its
logical SHA-1/CRC32 must equal hashlib/zlib over the original bytes. This is
the cross-implementation check for real deflate, bzip2, LZMA1 and LZMA2
streams; Zstandard is covered in the C++ test with raw-block frames.
"""
import bz2
import hashlib
import lzma
import struct
import subprocess
import sys
import tempfile
import unittest
import zlib
from pathlib import Path

EXE = None
M32 = 0xFFFFFFFF
GC_MAGIC = 0xC2339F3D


def seed_words(id4, disc, sector):
    base = (id4[2] << 24 | id4[1] << 16 | ((id4[3] + id4[2]) & 255) << 8 | ((id4[0] + id4[1]) & 255)) ^ disc
    n = ((base * 0x260BCD5) & M32) ^ ((sector * 0x1EF29123) & M32)
    words = []
    for _ in range(17):
        v = 0
        for _ in range(32):
            n = (n * 0x5D588B65 + 1) & M32
            v = (v >> 1) | (n & 0x80000000)
        words.append(v)
    words[16] ^= (words[0] >> 9) ^ ((words[16] << 23) & M32)
    return words


def lfg_bytes(words, skip, length):
    b = list(words) + [0] * (521 - 17)
    for i in range(17, 521):
        b[i] = ((b[i - 17] << 23) & M32) ^ (b[i - 16] >> 9) ^ b[i - 1]

    def forward():
        for i in range(32):
            b[i] ^= b[i + 489]
        for i in range(32, 521):
            b[i] ^= b[i - 32]
    for _ in range(4):
        forward()
    out = bytearray()
    while len(out) < skip + length:
        for x in b:
            out += bytes(((x >> 24) & 255, (x >> 18) & 255, (x >> 8) & 255, x & 255))
        forward()
    return bytes(out[skip:skip + length])


def disc_junk(id4, disc, offset, length):
    out = bytearray()
    while length:
        take = min(length, 0x8000 - offset % 0x8000)
        out += lfg_bytes(seed_words(id4, disc, offset // 0x8000), offset % 0x8000, take)
        offset += take
        length -= take
    return bytes(out)


def pattern(n, seed):
    x = (0x12345678 ^ seed) & M32
    out = bytearray(n)
    for i in range(n):
        x = (x * 1103515245 + 12345) & M32
        out[i] = (x >> 16) & 255
    return bytes(out)


JUNK_FROM, JUNK_TO = 0x210000, 0x400000


def small_disc():
    d = bytearray(0x480000)
    d[0:6] = b'GTSE01'
    struct.pack_into('>I', d, 0x1C, GC_MAGIC)
    d[0x20:0x20 + 18] = b'PYTHON FIXTURE GCN'
    struct.pack_into('>III', d, 0x420, 0x3000, 0x4000, 12)
    d[0x4000] = 1
    struct.pack_into('>I', d, 0x4008, 1)
    d[0x10000:0x110000] = pattern(0x100000, 11)
    d[JUNK_FROM:JUNK_TO] = disc_junk(b'GTSE', 0, JUNK_FROM, JUNK_TO - JUNK_FROM)
    d[0x400000:0x480000] = pattern(0x80000, 12)
    return bytes(d)


LZMA1_FILTER = {'id': lzma.FILTER_LZMA1, 'dict_size': 1 << 20, 'lc': 3, 'lp': 0, 'pb': 2}
LZMA1_PROPS = bytes([(2 * 5 + 0) * 9 + 3]) + struct.pack('<I', 1 << 20)
LZMA2_FILTER = {'id': lzma.FILTER_LZMA2, 'dict_size': 1 << 20}
LZMA2_PROPS = bytes([16])  # (2 | 0) << (16 / 2 + 11) = 1 MiB


def compress(method, data):
    if method == 0:
        return data
    if method == 2:
        return bz2.compress(data, 9)
    if method == 3:
        return lzma.compress(data, format=lzma.FORMAT_RAW, filters=[LZMA1_FILTER])
    if method == 4:
        return lzma.compress(data, format=lzma.FORMAT_RAW, filters=[LZMA2_FILTER])
    raise ValueError(method)


def rvz_pack(plain, disc_at):
    lo, hi = max(disc_at, JUNK_FROM), min(disc_at + len(plain), JUNK_TO)
    if lo >= hi:
        return None
    out = bytearray()

    def raw(a, b):
        if a < b:
            out.extend(struct.pack('>I', b - a))
            out.extend(plain[a:b])
    raw(0, lo - disc_at)
    at = lo
    while at < hi:
        take = min(hi - at, 0x8000 - at % 0x8000)
        out.extend(struct.pack('>I', 0x80000000 | take))
        out.extend(struct.pack('>17I', *seed_words(b'GTSE', 0, at // 0x8000)))
        at += take
    raw(hi - disc_at, len(plain))
    return bytes(out)


def wia(disc, rvz, method, chunk):
    props = LZMA1_PROPS if method == 3 else LZMA2_PROPS if method == 4 else b''
    start, end = 0, len(disc)
    spans = [(a, min(a + chunk, end)) for a in range(start, end, chunk)]
    data, groups = bytearray(), []
    for index, (a, b) in enumerate(spans):
        plain = disc[a:b]
        if not any(plain):
            groups.append((0, 0, False, 0))
            continue
        body, packed = plain, 0
        if rvz:
            p = rvz_pack(plain, a)
            if p is not None:
                body, packed = p, len(p)
        use = method != 0 and not (rvz and index % 3 == 1)
        stored = compress(method, body) if use else body
        while len(data) % 4:
            data.append(0)
        groups.append((len(data), len(stored), use, packed))
        data += stored
    raw_table = struct.pack('>QQII', 0x80, len(disc) - 0x80, 0, len(spans))
    raw_stored = compress(method, raw_table)
    raw_at = 0x48 + 0xDC
    data_at = (raw_at + len(raw_stored) + 3) & ~3
    table = bytearray()
    for offset, size, use, packed in groups:
        word = size | (0x80000000 if rvz and use else 0)
        table += struct.pack('>II', (data_at + offset) // 4 if size else 0, word)
        if rvz:
            table += struct.pack('>I', packed)
    group_stored = compress(method, bytes(table))
    body = bytearray(data_at)
    body += data
    while len(body) % 4:
        body.append(0)
    group_at = len(body)
    body += group_stored
    d = bytearray(0xDC)
    struct.pack_into('>IIII', d, 0, 1, method, 9, chunk)
    d[0x10:0x90] = disc[:0x80]
    struct.pack_into('>IQI', d, 0xB4, 1, raw_at, len(raw_stored))
    struct.pack_into('>IQI', d, 0xC4, len(spans), group_at, len(group_stored))
    d[0xD4] = len(props)
    d[0xD5:0xD5 + len(props)] = props
    body[0x48:0x48 + 0xDC] = d
    body[raw_at:raw_at + len(raw_stored)] = raw_stored
    head = bytearray(0x48)
    head[0:4] = b'RVZ\x01' if rvz else b'WIA\x01'
    struct.pack_into('>III', head, 4, 0x01000000, 0x00030000 if rvz else 0x00090000, 0xDC)
    head[0x10:0x24] = hashlib.sha1(bytes(d)).digest()
    struct.pack_into('>QQ', head, 0x24, len(disc), len(body))
    head[0x34:0x48] = hashlib.sha1(bytes(head[:0x34])).digest()
    body[0:0x48] = head
    return bytes(body)


def gcz(disc, block, level):
    blocks = -(-len(disc) // block)
    data, pointers, hashes = bytearray(), [], []
    for i in range(blocks):
        plain = disc[i * block:(i + 1) * block]
        packed = zlib.compress(plain, level)
        stored = len(packed) >= len(plain)
        body = plain if stored else packed
        pointers.append(len(data) | (1 << 63 if stored else 0))
        hashes.append(zlib.adler32(body))
        data += body
    header = struct.pack('<IIQQII', 0xB10BC001, 0, len(data), len(disc), block, blocks)
    return header + struct.pack('<%dQ' % blocks, *pointers) + struct.pack('<%dI' % blocks, *hashes) + bytes(data)


def run(path):
    out = subprocess.run([EXE, str(path)], capture_output=True, text=True, check=False).stdout.strip()
    return dict(part.split('=', 1) for part in out.split(' ') if '=' in part)


class NintendoDiscTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory()
        cls.root = Path(cls.folder.name)
        cls.disc = small_disc()
        cls.sha1 = hashlib.sha1(cls.disc).hexdigest()
        cls.crc = '%08x' % zlib.crc32(cls.disc)

    @classmethod
    def tearDownClass(cls):
        cls.folder.cleanup()

    def check(self, name, data, container):
        path = self.root / name
        path.write_bytes(data)
        result = run(path)
        self.assertNotIn('error', result, result)
        self.assertEqual(result.get('container'), container)
        self.assertEqual(int(result['size']), len(self.disc))
        self.assertEqual(result['crc32'], self.crc)
        self.assertEqual(result['sha1'], self.sha1)

    def test_plain(self):
        self.check('disc.gcm', self.disc, 'gcm')

    def test_gcz(self):
        for block, level in ((0x4000, 6), (0x8000, 9), (0x10000, 1)):
            self.check('disc-%x-%d.gcz' % (block, level), gcz(self.disc, block, level), 'gcz')

    def test_wia(self):
        for method in (0, 2, 3, 4):
            self.check('disc-%d.wia' % method, wia(self.disc, False, method, 0x200000), 'wia')

    def test_rvz(self):
        for method in (0, 2, 3, 4):
            for chunk in (0x200000, 0x20000, 0x8000):
                self.check('disc-%d-%x.rvz' % (method, chunk), wia(self.disc, True, method, chunk), 'rvz')

    def test_corrupt_lzma(self):
        data = bytearray(wia(self.disc, False, 4, 0x200000))
        data[0x200] ^= 0xFF  # inside the first group's LZMA2 stream
        path = self.root / 'corrupt.wia'
        path.write_bytes(bytes(data))
        result = run(path)
        self.assertTrue('error' in result or result.get('sha1') != self.sha1)


if __name__ == '__main__':
    EXE = sys.argv.pop(1)
    unittest.main()
