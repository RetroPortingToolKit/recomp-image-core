# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Matthew Stanley
"""Synthetic read-only STFS package checks. No game content is used."""
import hashlib
import unittest

from recomp_image.stfs import FormatError, Stfs, version


def put(data, offset, value, size=4, endian='big'):
    data[offset:offset + size] = value.to_bytes(size, endian)


def rehash(data, blocks):
    for block in range(blocks):
        source = data[0xB000 + block * 4096:0xC000 + block * 4096]
        data[0xA000 + block * 24:0xA014 + block * 24] = hashlib.sha1(source).digest()


def package(payload=b'payload-bytes' * 40):
    """LIVE package: directory block 0 with `media/` and `media/default.xex`;
    file data in block 1. Hash table at 0xA000, logical blocks from 0xB000."""
    data = bytearray(0xD000)
    data[:4] = b'LIVE'
    put(data, 0x340, 0xA000)
    put(data, 0x344, 0xD0000)
    put(data, 0x358, 0x20400000)
    put(data, 0x360, 0x584109ee)
    put(data, 0x379, 0x24, 1)
    put(data, 0x37b, 1, 1)
    put(data, 0x37c, 1, 2, 'little')
    put(data, 0x395, 2)
    at = 0xB000
    data[at:at + 5] = b'media'
    put(data, at + 40, 5 | 128, 1)
    put(data, at + 50, 0xFFFF, 2)
    at += 64
    data[at:at + 11] = b'default.xex'
    put(data, at + 40, 11, 1)
    put(data, at + 47, 1, 3, 'little')
    put(data, at + 50, 0, 2)
    put(data, at + 52, len(payload))
    data[0xC000:0xC000 + len(payload)] = payload
    rehash(data, 2)
    for block in range(2):
        put(data, 0xA015 + block * 24, 0xFFFFFF, 3)
    return data


class StfsTests(unittest.TestCase):
    def test_metadata_and_nested_entries(self):
        reader = Stfs(package())
        self.assertEqual(reader.magic, 'LIVE')
        self.assertEqual(reader.title_id, 0x584109ee)
        self.assertEqual(version(reader.version), '2.0.16384.0')
        self.assertEqual(reader.content_type, 0xD0000)
        paths = {e['path']: e for e in reader.entries()}
        self.assertTrue(paths['media']['directory'])
        self.assertEqual(reader.read_file(paths['media/default.xex']), b'payload-bytes' * 40)

    def test_hash_failure(self):
        data = package(); data[0xC001] ^= 1
        reader = Stfs(data)
        entry = [e for e in reader.entries() if not e['directory']][0]
        with self.assertRaisesRegex(FormatError, 'SHA-1'):
            reader.read_file(entry)

    def test_invalid_parent(self):
        data = package(); put(data, 0xB000 + 64 + 50, 7, 2); rehash(data, 1)
        with self.assertRaisesRegex(FormatError, 'parent'):
            Stfs(data).entries()

    def test_duplicate_path_casefold(self):
        data = package(); data[0xB000 + 64:0xB000 + 64 + 5] = b'MEDIA'
        put(data, 0xB000 + 64 + 40, 5 | 128, 1); put(data, 0xB000 + 64 + 50, 0xFFFF, 2)
        rehash(data, 1)
        with self.assertRaisesRegex(FormatError, 'duplicate'):
            Stfs(data).entries()

    def test_rejected_layouts(self):
        for offset, value, size, message in [(0x37b, 0, 1, 'resilient'), (0x3a9, 1, 4, 'SVOD'),
                                             (0x379, 0x25, 1, 'descriptor'), (0x395, 0, 4, 'block count')]:
            data = package(); put(data, offset, value, size)
            with self.subTest(message=message), self.assertRaisesRegex(FormatError, message):
                Stfs(data)
        with self.assertRaisesRegex(FormatError, 'content package'):
            Stfs(b'XEX2' + bytes(0x9800))
        with self.assertRaises(FormatError):
            Stfs(bytes(16))

    def test_block_table_boundaries(self):
        data = package(); put(data, 0x395, 30000)
        reader = Stfs(data)
        for index, actual in [(0, 1), (169, 170), (170, 173), (28900, 29074)]:
            self.assertEqual(reader.block_offset(index), 0xA000 + actual * 4096)
        with self.assertRaises(FormatError):
            reader.block_offset(30000)

    def test_source_unchanged(self):
        data = package(); original = bytes(data)
        reader = Stfs(data)
        for entry in reader.entries():
            if not entry['directory']:
                reader.read_file(entry)
        self.assertEqual(bytes(data), original)


if __name__ == '__main__':
    unittest.main()
