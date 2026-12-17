# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Matthew Stanley
"""Tools-side CISO v1/v2 and ZISO reads against synthetic images."""
import hashlib
import struct
import tempfile
import unittest
import zlib
from pathlib import Path

from recomp_image.compressed_iso import IsoImage, inflate_raw_block, lz4_decode_block, open_image, probe


def lz4_length(out, value):
    while value >= 255:
        out.append(255)
        value -= 255
    out.append(value)


def lz4_encode(data):
    out, anchor, i = bytearray(), 0, 0

    def sequence(literals, offset=0, match=0):
        ml = match - 4 if match else 0
        out.append(min(len(literals), 15) << 4 | (min(ml, 15) if match else 0))
        if len(literals) >= 15:
            lz4_length(out, len(literals) - 15)
        out.extend(literals)
        if match:
            out.extend(struct.pack('<H', offset))
            if ml >= 15:
                lz4_length(out, ml - 15)

    while i + 12 <= len(data):
        best = offset = 0
        for back in range(1, min(i, 512) + 1):
            n = 0
            while i + n + 5 < len(data) and data[i + n] == data[i + n - back]:
                n += 1
            if n > best:
                best, offset = n, back
        if best >= 4:
            sequence(data[anchor:i], offset, best)
            i += best
            anchor = i
        else:
            i += 1
    sequence(data[anchor:])
    return bytes(out)


def deflate(data):
    packer = zlib.compressobj(9, zlib.DEFLATED, -15)
    return packer.compress(data) + packer.flush()


def build(logical, magic=b'CISO', version=1, block=2048, shift=0, kind=lambda b: 'deflate', header_size=0x18):
    blocks = -(-len(logical) // block)
    align = 1 << shift
    position = 0x18 + (blocks + 1) * 4
    body, index = bytearray(), []

    def pad():
        while (position + len(body)) % align:
            body.append(0xA5)
    pad()
    v2 = magic == b'CISO' and version == 2
    for b in range(blocks):
        data = logical[b * block:(b + 1) * block]
        k = kind(b)
        packed = data if k == 'plain' else deflate(data) if k == 'deflate' else lz4_encode(data)
        aligned = -(-len(packed) // align) * align
        if k != 'plain' and (aligned >= block if v2 else len(packed) >= len(data)):
            k, packed = 'plain', data
        entry = (position + len(body)) >> shift
        if (k == 'lz4') if v2 else (k == 'plain'):
            entry |= 0x80000000
        index.append(entry)
        body += packed
        pad()
    index.append((position + len(body)) >> shift)
    header = magic + struct.pack('<IQIBBxx', header_size, len(logical), block, version, shift)
    return header + struct.pack('<%dI' % len(index), *index) + bytes(body)


def volume(sectors=40):
    words = [b'alpha', b'bravo', b'charlie', b'delta', b'echo', b'foxtrot']
    data = bytearray()
    for s in range(sectors):
        if s % 4 == 0:
            sector = bytes(2048)
        elif s % 4 == 1:
            sector = b''.join(words[(s * i) % 6] for i in range(400)).ljust(2048, b'.')[:2048]
        elif s % 4 == 2:
            sector = bytes((i * 131 + s + (i >> 3)) & 255 for i in range(2048))
        else:
            sector = bytes([s]) * 2048
        data += sector
    return bytes(data)


class CompressedIsoTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.TemporaryDirectory()
        self.root = Path(self.folder.name)
        self.logical = volume()

    def tearDown(self):
        self.folder.cleanup()

    def write(self, name, data):
        path = self.root / name
        path.write_bytes(data)
        return path

    def check(self, path, logical, form):
        with open_image(path) as image:
            self.assertEqual((image.format, image.size, image.sector_count), (form, len(logical), len(logical) // 2048))
            self.assertEqual(image.read(0, len(logical)), logical)
            for offset in (5000, 100, 2047, len(logical) - 7):
                length = min(4100, len(logical) - offset)
                self.assertEqual(image.read(offset, length), logical[offset:offset + length])
            self.assertEqual(image.sha256(), hashlib.sha256(logical).hexdigest())
            self.assertEqual(b''.join(image.chunks(3000)), logical)
            with self.assertRaises(ValueError):
                image.read(len(logical) - 1, 2)

    def test_formats(self):
        cases = [
            ('v1.cso', dict(), 'ciso1'),
            ('v1-old.cso', dict(version=0, header_size=0, shift=2, kind=lambda b: 'plain' if b % 3 == 0 else 'deflate'), 'ciso1'),
            ('v1-4k.cso', dict(block=4096, shift=3), 'ciso1'),
            ('v2.cso', dict(version=2, kind=lambda b: ('lz4', 'deflate', 'plain')[b % 3]), 'ciso2'),
            ('v2-shift4.cso', dict(version=2, shift=4, kind=lambda b: 'lz4' if b % 2 else 'deflate'), 'ciso2'),
            ('a.zso', dict(magic=b'ZISO', kind=lambda b: 'plain' if b % 5 == 4 else 'lz4'), 'ziso'),
            ('b.zso', dict(magic=b'ZISO', shift=1, kind=lambda b: 'lz4'), 'ziso'),
        ]
        for name, options, form in cases:
            with self.subTest(name):
                path = self.write(name, build(self.logical, **options))
                self.assertTrue(probe(path))
                self.check(path, self.logical, form)
        plain = self.write('plain.iso', self.logical)
        self.assertFalse(probe(plain))
        self.check(plain, self.logical, 'iso')
        odd = self.logical[:5000]
        self.check(self.write('short.zso', build(odd, magic=b'ZISO', kind=lambda b: 'lz4')), odd, 'ziso')
        self.check(self.write('short.cso', build(odd)), odd, 'ciso1')

    def test_decoders(self):
        self.assertEqual(lz4_decode_block(bytes([0x3B]) + b'abc\x03\x00' + bytes([0x50]) + b'xyzwv', 23),
                         b'abcabcabcabcabcabcxyzwv')
        rle = b'R' + b'Q' * 599
        packed = bytes([0x2F]) + b'RQ' + b'\x01\x00' + bytes([255, 255, 61]) + bytes([0x80]) + b'Q' * 8
        self.assertEqual(lz4_decode_block(packed, 600), rle)
        sector = self.logical[2048:4096]
        self.assertEqual(lz4_decode_block(lz4_encode(sector) + b'\0\0\0', 2048), sector)
        self.assertEqual(inflate_raw_block(deflate(sector) + b'\xee' * 4, 2048), sector)
        for bad, size in ((b'\x10a\x00\x00\x00', 23), (b'\x10a\x02\x00\x00', 23), (bytes([0x3B]) + b'abc\x03\x00', 23)):
            with self.assertRaises(ValueError):
                lz4_decode_block(bad, size)
        with self.assertRaises(ValueError):
            inflate_raw_block(deflate(sector), 2047)
        with self.assertRaises(ValueError):
            inflate_raw_block(deflate(sector), 4096)
        with self.assertRaises(ValueError):
            inflate_raw_block(deflate(sector)[:-5], 2048)

    def test_malformed(self):
        good = build(self.logical)

        def rejected(data, at_open=True):
            path = self.write('bad.cso', data)
            with self.assertRaises(ValueError):
                image = IsoImage(path)
                try:
                    if not at_open:
                        image.read(0, image.size)
                finally:
                    image.close()
        rejected(b'CISO' + good[4:20])
        rejected(good[:20] + b'\x03' + good[21:])
        rejected(good[:4] + b'\0\0\0\0' + good[8:20] + b'\x02' + good[21:])
        rejected(good[:16] + struct.pack('<I', 1536) + good[20:])
        rejected(good[:21] + b'\x20' + good[22:])
        rejected(good[:8] + bytes(8) + good[16:])
        rejected(good[:0x18] + good[0x1C:0x20] + good[0x18:0x1C] + good[0x20:])
        rejected(good[:-3])
        rejected(good[:0x18 + 8])
        rejected(build(self.logical[:5000], version=2))
        short = build(self.logical, kind=lambda b: 'plain')
        first = struct.unpack_from('<I', short, 0x1C)[0] & 0x7fffffff
        broken = bytearray(short)
        struct.pack_into('<I', broken, 0x1C, (first - 1) | 0x80000000)
        rejected(bytes(broken), at_open=False)
        bad_lz4 = bytearray(build(self.logical, magic=b'ZISO', kind=lambda b: 'lz4'))
        start = struct.unpack_from('<I', bad_lz4, 0x18)[0]
        bad_lz4[start:start + 5] = b'\x10a\x09\x00\x00'
        rejected(bytes(bad_lz4), at_open=False)


class CisoRoutingTest(unittest.TestCase):
    """PSP CISO and GameCube sparse CISO share a magic; bytes 4-7 decide."""

    def test_routing(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            logical = volume(8)
            for header_size in (0x18, 0):
                path = root / ('psp-%d.cso' % header_size)
                path.write_bytes(build(logical, header_size=header_size))
                self.assertTrue(probe(path))
                with open_image(path) as image:
                    self.assertEqual(image.format, 'ciso1')
                    self.assertEqual(image.read(0, len(logical)), logical)
            gamecube = bytearray(0x8000)
            gamecube[:4] = b'CISO'
            struct.pack_into('<I', gamecube, 4, 0x200000)
            gamecube[8] = 1
            path = root / 'game.ciso'
            path.write_bytes(bytes(gamecube) + bytes(0x200000))
            self.assertFalse(probe(path))
            with self.assertRaisesRegex(ValueError, 'GameCube CISO'):
                IsoImage(path)


if __name__ == '__main__':
    unittest.main()
