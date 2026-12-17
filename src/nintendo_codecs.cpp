// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Matthew Stanley
// Codec adapters for the Nintendo disc containers. Decoding itself is done by
// the libraries libchdr already pins (miniz inflate, LZMA SDK LzmaDec,
// Zstandard) and by libbzip2. The LZMA2 chunk layer, SHA-1, CRC32 and
// Adler-32 are written here from their public specifications.
#include "recomp_image/nintendo_disc.hpp"
#if defined(_WIN32)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#endif
#include <bzlib.h>
#include <miniz.h>
#include <zstd.h>
extern "C" {
#include <LzmaDec.h>
// Defined (non-static) in the LZMA SDK's LzmaDec.c but not declared in its
// header; LZMA2 needs it to reset dictionary/state between chunks.
void LzmaDec_InitDicAndState(CLzmaDec *p, BoolInt initDic, BoolInt initState);
}
#include <array>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <stdexcept>

namespace recomp_image {
namespace {
[[noreturn]] void fail(const char *what) { throw std::runtime_error(what); }

void *lzma_alloc(ISzAllocPtr, size_t size) { return std::malloc(size); }
void lzma_free(ISzAllocPtr, void *address) { std::free(address); }
const ISzAlloc kLzmaAlloc = {lzma_alloc, lzma_free};

struct LzmaState {
    CLzmaDec dec;
    LzmaState() { LzmaDec_CONSTRUCT(&dec); }
    ~LzmaState() { LzmaDec_FreeProbs(&dec, &kLzmaAlloc); }
};

std::array<uint32_t, 256> make_crc_table() {
    std::array<uint32_t, 256> table{};
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t c = i;
        for (int k = 0; k < 8; ++k) c = (c & 1) ? 0xEDB88320u ^ (c >> 1) : c >> 1;
        table[i] = c;
    }
    return table;
}
} // namespace

uint32_t nintendo_crc32(uint32_t crc, const unsigned char *data, size_t size) {
    static const std::array<uint32_t, 256> table = make_crc_table();
    crc = ~crc;
    for (size_t i = 0; i < size; ++i) crc = table[(crc ^ data[i]) & 0xFFu] ^ (crc >> 8);
    return ~crc;
}

// FIPS 180-4 SHA-1.
void nintendo_sha1(const unsigned char *data, size_t size, unsigned char out[20]) {
    uint32_t h[5] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};
    auto rol = [](uint32_t v, int n) { return (v << n) | (v >> (32 - n)); };
    auto block = [&](const unsigned char *p) {
        uint32_t w[80];
        for (int i = 0; i < 16; ++i)
            w[i] = uint32_t(p[4 * i]) << 24 | uint32_t(p[4 * i + 1]) << 16 | uint32_t(p[4 * i + 2]) << 8 | p[4 * i + 3];
        for (int i = 16; i < 80; ++i) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; ++i) {
            uint32_t f, k;
            if (i < 20) { f = (b & c) | (~b & d); k = 0x5A827999u; }
            else if (i < 40) { f = b ^ c ^ d; k = 0x6ED9EBA1u; }
            else if (i < 60) { f = (b & c) | (b & d) | (c & d); k = 0x8F1BBCDCu; }
            else { f = b ^ c ^ d; k = 0xCA62C1D6u; }
            const uint32_t t = rol(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rol(b, 30); b = a; a = t;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
    };
    size_t whole = size / 64;
    for (size_t i = 0; i < whole; ++i) block(data + 64 * i);
    unsigned char tail[128] = {};
    const size_t rest = size % 64;
    if (rest) std::memcpy(tail, data + 64 * whole, rest);
    tail[rest] = 0x80;
    const size_t tail_size = rest < 56 ? 64 : 128;
    const uint64_t bits = uint64_t(size) * 8;
    for (int i = 0; i < 8; ++i) tail[tail_size - 1 - i] = static_cast<unsigned char>(bits >> (8 * i));
    block(tail);
    if (tail_size == 128) block(tail + 64);
    for (int i = 0; i < 5; ++i)
        for (int j = 0; j < 4; ++j) out[4 * i + j] = static_cast<unsigned char>(h[i] >> (24 - 8 * j));
}

size_t nintendo_decode_zlib(const unsigned char *in, size_t in_size, unsigned char *out, size_t capacity) {
    if ((!in && in_size) || (!out && capacity)) fail("zlib decoder buffer is invalid");
    auto state = std::make_unique<tinfl_decompressor>();
    tinfl_init(state.get());
    size_t consumed = in_size, produced = capacity;
    const tinfl_status status = tinfl_decompress(
        state.get(), in, &consumed, out, out, &produced,
        TINFL_FLAG_PARSE_ZLIB_HEADER | TINFL_FLAG_USING_NON_WRAPPING_OUTPUT_BUF);
    if (status == TINFL_STATUS_ADLER32_MISMATCH) fail("zlib block checksum does not match its data");
    if (status == TINFL_STATUS_HAS_MORE_OUTPUT) fail("zlib block decodes past its logical size");
    if (status == TINFL_STATUS_NEEDS_MORE_INPUT) fail("zlib block is truncated");
    if (status != TINFL_STATUS_DONE) fail("zlib block is corrupt");
    return produced;
}

size_t nintendo_decode_bzip2_upto(const unsigned char *in, size_t in_size, unsigned char *out, size_t capacity) {
    if (in_size > 0xFFFFFFFFu || capacity > 0xFFFFFFFFu) fail("bzip2 block exceeds its resource bound");
    // BZ_OUTBUFF_FULL reports a stream that decodes past the capacity.
    unsigned int produced = static_cast<unsigned int>(capacity);
    const int status = BZ2_bzBuffToBuffDecompress(
        reinterpret_cast<char *>(out), &produced, reinterpret_cast<char *>(const_cast<unsigned char *>(in)),
        static_cast<unsigned int>(in_size), 0, 0);
    if (status == BZ_OUTBUFF_FULL) fail("bzip2 block decodes past its logical size");
    if (status != BZ_OK) fail(status == BZ_UNEXPECTED_EOF ? "bzip2 block is truncated" : "bzip2 block is corrupt");
    return produced;
}

void nintendo_decode_bzip2(const unsigned char *in, size_t in_size, unsigned char *out, size_t size) {
    if (nintendo_decode_bzip2_upto(in, in_size, out, size) != size)
        fail("bzip2 block does not decode to its logical size");
}

size_t nintendo_decode_zstd_upto(const unsigned char *in, size_t in_size, unsigned char *out, size_t capacity) {
    struct Context {
        ZSTD_DCtx *ctx = ZSTD_createDCtx();
        ~Context() { ZSTD_freeDCtx(ctx); }
    };
    thread_local Context context;
    if (!context.ctx) fail("Zstandard decoder is unavailable");
    const size_t produced = ZSTD_decompressDCtx(context.ctx, out, capacity, in, in_size);
    if (ZSTD_isError(produced)) {
        if (ZSTD_getErrorCode(produced) == ZSTD_error_dstSize_tooSmall)
            fail("Zstandard block decodes past its logical size");
        fail("Zstandard block is corrupt");
    }
    return produced;
}

void nintendo_decode_zstd(const unsigned char *in, size_t in_size, unsigned char *out, size_t size) {
    if (nintendo_decode_zstd_upto(in, in_size, out, size) != size)
        fail("Zstandard block does not decode to its logical size");
}

// LZMA1 raw stream with 7-Zip SDK properties; the output buffer is the
// dictionary, so no separate window is allocated.
size_t nintendo_decode_lzma_upto(const unsigned char *props, size_t props_size, const unsigned char *in,
                                 size_t in_size, unsigned char *out, size_t capacity) {
    if (props_size != LZMA_PROPS_SIZE) fail("LZMA properties are invalid");
    LzmaState state;
    if (LzmaDec_AllocateProbs(&state.dec, props, LZMA_PROPS_SIZE, &kLzmaAlloc) != SZ_OK)
        fail("LZMA properties are unsupported");
    state.dec.dic = out;
    state.dec.dicBufSize = capacity;
    state.dec.dicPos = 0;
    LzmaDec_Init(&state.dec);
    SizeT consumed = in_size;
    ELzmaStatus status = LZMA_STATUS_NOT_SPECIFIED;
    if (LzmaDec_DecodeToDic(&state.dec, capacity, in, &consumed, LZMA_FINISH_ANY, &status) != SZ_OK)
        fail("LZMA block is corrupt");
    return state.dec.dicPos;
}

void nintendo_decode_lzma(const unsigned char *props, size_t props_size, const unsigned char *in,
                          size_t in_size, unsigned char *out, size_t size) {
    if (nintendo_decode_lzma_upto(props, props_size, in, in_size, out, size) != size)
        fail("LZMA block is shorter than its logical size");
}

// LZMA2 = LZMA chunks with explicit sizes, property and reset control.
size_t nintendo_decode_lzma2_upto(unsigned char dictionary_prop, const unsigned char *in, size_t in_size,
                                  unsigned char *out, size_t size) {
    if (dictionary_prop > 40) fail("LZMA2 dictionary property is invalid");
    const uint32_t dictionary = dictionary_prop == 40 ? 0xFFFFFFFFu
        : (uint32_t(2) | (dictionary_prop & 1u)) << (dictionary_prop / 2 + 11);
    LzmaState state;
    // Probabilities sized for the LZMA2 maximum lc + lp = 4 (lc=4, lp=0, pb=0).
    const unsigned char max_props[5] = {4, 0, 0, 0, 0x10};
    if (LzmaDec_AllocateProbs(&state.dec, max_props, 5, &kLzmaAlloc) != SZ_OK)
        fail("LZMA2 decoder is unavailable");
    state.dec.prop.dicSize = dictionary;
    state.dec.dic = out;
    state.dec.dicBufSize = size;
    state.dec.dicPos = 0;
    size_t pos = 0;
    bool need_dictionary = true, need_props = true;
    for (;;) {
        if (pos >= in_size) fail("LZMA2 stream is truncated");
        const unsigned control = in[pos++];
        if (control == 0) break;
        if (control == 1 || control == 2) {
            if (in_size - pos < 2) fail("LZMA2 chunk header is truncated");
            const size_t length = (size_t(in[pos]) << 8 | in[pos + 1]) + 1;
            pos += 2;
            if (control == 2 && need_dictionary) fail("LZMA2 stream does not reset its dictionary");
            if (length > in_size - pos) fail("LZMA2 stored chunk is truncated");
            if (length > size - state.dec.dicPos) fail("LZMA2 block decodes past its logical size");
            LzmaDec_InitDicAndState(&state.dec, control == 1, False);
            std::memcpy(out + state.dec.dicPos, in + pos, length);
            if (state.dec.checkDicSize == 0 && state.dec.prop.dicSize - state.dec.processedPos <= length)
                state.dec.checkDicSize = state.dec.prop.dicSize;
            state.dec.processedPos += static_cast<UInt32>(length);
            state.dec.dicPos += length;
            pos += length;
            need_dictionary = false;
            continue;
        }
        if (control < 0x80) fail("LZMA2 control byte is invalid");
        if (in_size - pos < 4) fail("LZMA2 chunk header is truncated");
        const size_t unpacked = ((size_t(control & 0x1Fu) << 16) | size_t(in[pos]) << 8 | in[pos + 1]) + 1;
        const size_t packed = (size_t(in[pos + 2]) << 8 | in[pos + 3]) + 1;
        pos += 4;
        const unsigned mode = (control >> 5) & 3u;
        if (mode == 3) need_dictionary = false;
        else if (need_dictionary) fail("LZMA2 stream does not reset its dictionary");
        if (mode >= 2) {
            if (pos >= in_size) fail("LZMA2 properties are truncated");
            unsigned d = in[pos++];
            if (d >= 9 * 5 * 5) fail("LZMA2 properties are invalid");
            const unsigned lc = d % 9;
            d /= 9;
            const unsigned lp = d % 5, pb = d / 5;
            if (lc + lp > 4) fail("LZMA2 properties are invalid");
            state.dec.prop.lc = static_cast<Byte>(lc);
            state.dec.prop.lp = static_cast<Byte>(lp);
            state.dec.prop.pb = static_cast<Byte>(pb);
            need_props = false;
        } else if (need_props) fail("LZMA2 stream has no properties");
        if (packed > in_size - pos) fail("LZMA2 chunk is truncated");
        if (unpacked > size - state.dec.dicPos) fail("LZMA2 block decodes past its logical size");
        LzmaDec_InitDicAndState(&state.dec, mode == 3, mode > 0);
        SizeT consumed = packed;
        ELzmaStatus status = LZMA_STATUS_NOT_SPECIFIED;
        const SizeT limit = state.dec.dicPos + unpacked;
        if (LzmaDec_DecodeToDic(&state.dec, limit, in + pos, &consumed, LZMA_FINISH_END, &status) != SZ_OK ||
            state.dec.dicPos != limit || consumed != packed || status == LZMA_STATUS_FINISHED_WITH_MARK)
            fail("LZMA2 chunk is corrupt");
        pos += packed;
    }
    return state.dec.dicPos;
}

void nintendo_decode_lzma2(unsigned char dictionary_prop, const unsigned char *in, size_t in_size,
                           unsigned char *out, size_t size) {
    if (nintendo_decode_lzma2_upto(dictionary_prop, in, in_size, out, size) != size)
        fail("LZMA2 block is shorter than its logical size");
}

} // namespace recomp_image
