# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Matthew Stanley. See PROVENANCE.md.
"""Read-only logical ISO bytes from a plain ISO or a CISO v1/v2 / ZISO image.

The container is chosen by its magic, never by file name. Reads are logical
(decompressed) bytes; the source file is opened read-only and never written.
Matches the C++ ``recomp_image::CompressedIso``/``IsoImage`` contract.
"""
import hashlib
import os
from pathlib import Path
import stat
import struct
import zlib

SECTOR = 2048
HEADER = 0x18
MIN_BLOCK = 2048
MAX_BLOCK = 16 * 1024 * 1024
INDEX_BUDGET = 256 * 1024 * 1024
READ_BUDGET = 256 * 1024 * 1024


def lz4_decode_block(data, size):
    """Decode one raw LZ4 block to exactly ``size`` bytes; trailing padding is ignored."""
    out = bytearray()
    i, n = 0, len(data)

    def length(value):
        nonlocal i
        if value != 15:
            return value
        while True:
            if i >= n:
                raise ValueError('Compressed ISO LZ4 length is truncated')
            more = data[i]
            i += 1
            value += more
            if more != 255:
                return value

    while len(out) < size:
        if i >= n:
            raise ValueError('Compressed ISO LZ4 block is truncated')
        token = data[i]
        i += 1
        literals = length(token >> 4)
        if literals > n - i:
            raise ValueError('Compressed ISO LZ4 literals are truncated')
        if literals > size - len(out):
            raise ValueError('Compressed ISO block decodes past its logical size')
        out += data[i:i + literals]
        i += literals
        if len(out) == size:
            break
        if n - i < 2:
            raise ValueError('Compressed ISO LZ4 offset is truncated')
        back = data[i] | data[i + 1] << 8
        i += 2
        if back == 0 or back > len(out):
            raise ValueError('Compressed ISO LZ4 offset precedes its block')
        match = length(token & 15) + 4
        if match > size - len(out):
            raise ValueError('Compressed ISO block decodes past its logical size')
        start = len(out) - back
        if back >= match:
            out += out[start:start + match]
        else:
            out += (out[start:] * (match // back + 1))[:match]
    return bytes(out)


def inflate_raw_block(data, size):
    """Decode one raw deflate stream to exactly ``size`` bytes."""
    decoder = zlib.decompressobj(-15)
    try:
        out = decoder.decompress(data, size)
    except zlib.error as error:
        raise ValueError('Compressed ISO deflate block is corrupt') from error
    if not decoder.eof:
        if len(out) == size:
            raise ValueError('Compressed ISO block decodes past its logical size')
        raise ValueError('Compressed ISO deflate block is truncated')
    if len(out) != size:
        raise ValueError('Compressed ISO block is shorter than its logical size')
    return out


def is_gamecube_ciso(header):
    """True for a GameCube sparse CISO header (needs 8 bytes).

    PSP CISO and GameCube CISO share the magic. Bytes 4-7 hold the PSP header
    size (0x18, or 0 from early writers) or the GameCube block size, which is
    never 0 or 0x18.
    """
    if len(header) < 8 or header[:4] != b'CISO':
        return False
    return struct.unpack_from('<I', header, 4)[0] not in (0, HEADER)


def probe(path):
    """True for a ZISO magic, or a CISO magic that is not a GameCube CISO."""
    try:
        with open(path, 'rb') as stream:
            header = stream.read(8)
    except OSError:
        return False
    return header[:4] == b'ZISO' or (header[:4] == b'CISO' and not is_gamecube_ciso(header))


class IsoImage:
    """Logical cooked image: ``format`` is 'iso', 'ciso1', 'ciso2' or 'ziso'."""

    def __init__(self, path):
        self.path = Path(path)
        self.file = self.path.open('rb')
        try:
            info = os.fstat(self.file.fileno())
            if not stat.S_ISREG(info.st_mode):
                raise ValueError('Choose a disc image file')
            self.source_size = info.st_size
            header = self.file.read(8)
            magic = header[:4]
            if is_gamecube_ciso(header):
                raise ValueError('GameCube CISO is not a PSP compressed ISO; open it as a Nintendo disc')
            if magic in (b'CISO', b'ZISO'):
                self._open_container(magic)
            else:
                self.format = 'iso'
                self.size = self.source_size
                self.block_size = SECTOR
        except BaseException:
            self.file.close()
            raise
        self._cached = None
        self._decoded = b''

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.close()

    def close(self):
        self.file.close()

    @property
    def compressed(self):
        return self.format != 'iso'

    @property
    def sector_count(self):
        return self.size // SECTOR

    def _source(self, offset, length):
        if offset < 0 or length < 0 or offset + length > self.source_size:
            raise ValueError('Image extent is truncated or invalid')
        self.file.seek(offset)
        data = self.file.read(length)
        if len(data) != length:
            raise ValueError('Image is truncated')
        return data

    def _open_container(self, magic):
        if self.source_size < HEADER:
            raise ValueError('Compressed ISO header is truncated')
        header = self._source(0, HEADER)
        header_size, self.size, self.block_size, version, self.shift = struct.unpack_from('<IQIBB', header, 4)
        if magic == b'ZISO':
            if version > 1:
                raise ValueError('Unsupported ZISO version')
            self.format = 'ziso'
        elif version <= 1:
            self.format = 'ciso1'
        elif version == 2:
            self.format = 'ciso2'
        else:
            raise ValueError('Unsupported CISO version')
        if header_size != HEADER and (self.format == 'ciso2' or header_size != 0):
            raise ValueError('Compressed ISO header size is invalid')
        if not MIN_BLOCK <= self.block_size <= MAX_BLOCK or self.block_size & (self.block_size - 1):
            raise ValueError('Compressed ISO block size is invalid')
        if self.shift > 31:
            raise ValueError('Compressed ISO index shift is invalid')
        if not self.size:
            raise ValueError('Compressed ISO is empty')
        if self.format == 'ciso2' and self.size % self.block_size:
            raise ValueError('CISO v2 image size is not a whole number of blocks')
        blocks = -(-self.size // self.block_size)
        if blocks >= INDEX_BUDGET // 4:
            raise ValueError('Compressed ISO index exceeds its resource bound')
        index_bytes = (blocks + 1) * 4
        if index_bytes > self.source_size - HEADER:
            raise ValueError('Compressed ISO index is truncated')
        self.index = struct.unpack('<%dI' % (blocks + 1), self._source(HEADER, index_bytes))
        previous = HEADER + index_bytes
        for entry in self.index:
            position = (entry & 0x7fffffff) << self.shift
            if position < previous:
                raise ValueError('Compressed ISO index is not ordered')
            previous = position
        if previous > self.source_size:
            raise ValueError('Compressed ISO blocks exceed the source file')

    def _block(self, number):
        if self._cached == number:
            return self._decoded
        entry, following = self.index[number], self.index[number + 1]
        begin = (entry & 0x7fffffff) << self.shift
        stored = ((following & 0x7fffffff) << self.shift) - begin
        logical = min(self.block_size, self.size - number * self.block_size)
        flag = bool(entry & 0x80000000)
        if self.format == 'ciso2':
            kind = 'plain' if stored >= self.block_size else 'lz4' if flag else 'deflate'
        elif flag:
            kind = 'plain'
        else:
            kind = 'lz4' if self.format == 'ziso' else 'deflate'
        if kind == 'plain':
            if stored < logical:
                raise ValueError('Compressed ISO plain block is truncated')
            data = self._source(begin, logical)
        else:
            packed = self._source(begin, min(stored, self.block_size * 2 + 64))
            data = (inflate_raw_block if kind == 'deflate' else lz4_decode_block)(packed, logical)
        self._cached, self._decoded = number, data
        return data

    def read(self, offset, length, budget=READ_BUDGET):
        if offset < 0 or length < 0 or offset > self.size or length > self.size - offset or length > budget:
            raise ValueError('Image extent is truncated or invalid')
        if self.format == 'iso':
            return self._source(offset, length)
        parts = []
        while length:
            number, inner = divmod(offset, self.block_size)
            data = self._block(number)
            take = min(length, len(data) - inner)
            parts.append(data[inner:inner + take])
            offset += take
            length -= take
        return b''.join(parts)

    def chunks(self, size=1024 * 1024):
        """Yield the complete logical image in order."""
        offset = 0
        while offset < self.size:
            take = min(size, self.size - offset)
            yield self.read(offset, take)
            offset += take

    def sha256(self):
        """SHA-256 of the logical (decompressed) bytes; equals the plain ISO file digest."""
        digest = hashlib.sha256()
        if self.format == 'iso':
            self.file.seek(0)
            return hashlib.file_digest(self.file, 'sha256').hexdigest() if hasattr(hashlib, 'file_digest') \
                else _stream_digest(self.file, digest)
        for data in self.chunks():
            digest.update(data)
        return digest.hexdigest()


def _stream_digest(stream, digest):
    for block in iter(lambda: stream.read(1024 * 1024), b''):
        digest.update(block)
    return digest.hexdigest()


def open_image(path):
    return IsoImage(path)
