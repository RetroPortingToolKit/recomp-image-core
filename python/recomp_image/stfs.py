# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Matthew Stanley. See PROVENANCE.md.
"""Read-only Xbox 360 STFS (CON/LIVE/PIRS) package reader, including block hashes.

Single-backing-table (read-only format) packages only. Writable/resilient STFS
and SVOD are rejected rather than guessing active backing tables. Package paths
are never used as host filesystem paths. Package signatures and hash-tree
authenticity are not verified; per-block SHA-1 of every block read is checked.
"""
import hashlib

BLOCK = 4096
HEADER_MINIMUM = 0x971A
MAGICS = ('LIVE', 'PIRS', 'CON ')


class FormatError(ValueError):
    pass


def take(data, offset, size):
    if offset < 0 or size < 0 or offset + size > len(data):
        raise FormatError(f'truncated/out-of-range data at 0x{offset:x}, size 0x{size:x}')
    return data[offset:offset + size]


def number(data, offset, size=4, endian='big'):
    return int.from_bytes(take(data, offset, size), endian)


def version(raw):
    return f'{raw >> 28}.{(raw >> 24) & 15}.{(raw >> 8) & 65535}.{raw & 255}'


class Stfs:
    """Borrowed byte-like package view. `data` may be bytes, bytearray or mmap."""
    def __init__(self, data):
        self.data = data
        take(data, 0, HEADER_MINIMUM)
        self.magic = take(data, 0, 4).decode('ascii', errors='replace')
        if self.magic not in MAGICS:
            raise FormatError('not an Xbox content package')
        self.header_size = number(data, 0x340)
        if not HEADER_MINIMUM <= self.header_size <= len(data):
            raise FormatError('invalid STFS header size')
        self.base = (self.header_size + BLOCK - 1) & ~(BLOCK - 1)
        if number(data, 0x3A9) != 0:
            raise FormatError('SVOD is not supported')
        if number(data, 0x379, 1) != 0x24:
            raise FormatError('invalid STFS descriptor')
        if not number(data, 0x37B, 1) & 1:
            raise FormatError('resilient/writable STFS tables are not supported yet')
        self.blocks = number(data, 0x395)
        if not 0 < self.blocks <= 170 ** 3:
            raise FormatError('invalid STFS block count')

    @property
    def title_id(self):
        return number(self.data, 0x360)

    @property
    def version(self):
        return number(self.data, 0x358)

    @property
    def content_type(self):
        return number(self.data, 0x344)

    def block_offset(self, index):
        if not 0 <= index < self.blocks:
            raise FormatError('STFS block outside allocation')
        actual, level = index, 170
        for _ in range(3):
            actual += (index + level) // level
            if index < level:
                break
            level *= 170
        return self.base + actual * BLOCK

    def block(self, index):
        return take(self.data, self.block_offset(index), BLOCK)

    def hash_entry(self, index):
        self.block_offset(index)  # bounds check before hash arithmetic
        table = 0
        if index >= 170:
            table = (index // 170) * 171 + index // 28900 + 1
            if index >= 28900:
                table += 1
        return take(self.data, self.base + table * BLOCK + (index % 170) * 24, 24)

    def checked_block(self, index):
        block, entry = self.block(index), self.hash_entry(index)
        if hashlib.sha1(block).digest() != entry[:20]:
            raise FormatError(f'STFS block SHA-1 mismatch at {index}')
        return block, number(entry, 21, 3)

    def entries(self):
        count = number(self.data, 0x37C, 2, 'little')
        index = number(self.data, 0x37E, 3, 'little')
        if not 0 < count <= min(self.blocks, 4096):
            raise FormatError('invalid or excessive directory size')
        entries, seen = {}, set()
        for table in range(count):
            if index in seen:
                raise FormatError('directory chain cycle')
            seen.add(index)
            block, index = self.checked_block(index)
            for slot in range(64):
                raw = block[slot * 64:(slot + 1) * 64]
                if raw[0] == 0:
                    continue
                length = raw[40] & 63
                if not 1 <= length <= 40:
                    raise FormatError('invalid STFS name length')
                name = bytes(raw[:length]).decode('ascii', errors='strict')
                if name in ('.', '..') or any(c in name for c in '/\\:\0'):
                    raise FormatError('invalid STFS path component')
                entries[table * 64 + slot] = {
                    'name': name, 'directory': bool(raw[40] & 128),
                    'parent': number(raw, 50, 2), 'size': number(raw, 52),
                    'start_block': number(raw, 47, 3, 'little')}
            if table < count - 1 and index == 0xFFFFFF:
                raise FormatError('short directory chain')

        def path(entry, parents):
            parent = entry['parent']
            if parent == 0xFFFF:
                return entry['name']
            if parent in parents or parent not in entries or not entries[parent]['directory']:
                raise FormatError('invalid directory parent/cycle')
            return path(entries[parent], parents | {parent}) + '/' + entry['name']
        result, paths = [], set()
        for ordinal, entry in entries.items():
            entry = {**entry, 'path': path(entry, {ordinal})}
            if entry['path'].casefold() in paths:
                raise FormatError('duplicate STFS path')
            paths.add(entry['path'].casefold())
            result.append(entry)
        return result

    def read_file(self, entry, limit=64 * 1024 * 1024):
        if entry['directory'] or entry['size'] > limit:
            raise FormatError('entry is directory or exceeds inspection size limit')
        left, index, seen, chunks = entry['size'], entry['start_block'], set(), []
        while left:
            if index in seen:
                raise FormatError('file block chain cycle')
            seen.add(index)
            block, index = self.checked_block(index)
            chunks.append(bytes(block[:min(left, BLOCK)]))
            left -= min(left, BLOCK)
        return b''.join(chunks)
