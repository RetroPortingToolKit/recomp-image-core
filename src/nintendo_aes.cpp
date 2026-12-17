// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Matthew Stanley
// AES-128 (FIPS-197) in CBC mode (NIST SP 800-38A), written from the
// specifications. The portable path uses 32-bit round tables generated at
// first use from the GF(2^8) definition of the S-box. On x86/x86-64 builds
// whose compiler can target AES-NI, an AES-NI path is selected at run time
// only when CPUID reports AES and SSE2; otherwise the portable path runs.
// Both paths share the key schedule and produce identical results (tested).
// AES-NI assumptions: unaligned 16-byte loads/stores (_mm_loadu/_mm_storeu),
// no state beyond the caller's buffers and this object's round keys, and no
// callee-saved register clobbers beyond what the compiler manages for
// intrinsics. Round keys are wiped when the object is destroyed.
#include "recomp_image/nintendo_disc.hpp"
#include <array>
#include <cstring>
#include <stdexcept>

#if (defined(__x86_64__) || defined(__i386__) || defined(_M_X64) || defined(_M_IX86)) && \
    (defined(__GNUC__) || defined(__clang__) || defined(_MSC_VER))
#define RECOMP_IMAGE_AESNI 1
#include <wmmintrin.h>
#include <emmintrin.h>
#if defined(_MSC_VER) && !defined(__clang__)
#include <intrin.h>
#define RECOMP_AESNI_TARGET
#else
#include <cpuid.h>
#define RECOMP_AESNI_TARGET __attribute__((target("aes,sse2")))
#endif
#else
#define RECOMP_IMAGE_AESNI 0
#endif

namespace recomp_image {
namespace {

struct Tables {
    unsigned char sbox[256], inv[256];
    uint32_t te[4][256], td[4][256];
};

unsigned char gmul(unsigned char a, unsigned char b) {
    unsigned char p = 0;
    while (b) {
        if (b & 1) p ^= a;
        const bool hi = (a & 0x80) != 0;
        a = static_cast<unsigned char>(a << 1);
        if (hi) a ^= 0x1B;
        b >>= 1;
    }
    return p;
}

Tables make_tables() {
    Tables t{};
    for (int x = 0; x < 256; ++x) {
        // Multiplicative inverse in GF(2^8) (0 maps to 0), then the affine map.
        unsigned char inverse = 0;
        if (x) {
            for (int y = 1; y < 256; ++y)
                if (gmul(static_cast<unsigned char>(x), static_cast<unsigned char>(y)) == 1) {
                    inverse = static_cast<unsigned char>(y);
                    break;
                }
        }
        unsigned char s = inverse;
        for (int r = 1; r <= 4; ++r)
            s ^= static_cast<unsigned char>((inverse << r) | (inverse >> (8 - r)));
        s ^= 0x63;
        t.sbox[x] = s;
        t.inv[s] = static_cast<unsigned char>(x);
    }
    for (int x = 0; x < 256; ++x) {
        const unsigned char s = t.sbox[x];
        const uint32_t e = uint32_t(gmul(s, 2)) << 24 | uint32_t(s) << 16 | uint32_t(s) << 8 | gmul(s, 3);
        const unsigned char v = t.inv[x];
        const uint32_t d = uint32_t(gmul(v, 14)) << 24 | uint32_t(gmul(v, 9)) << 16 |
                           uint32_t(gmul(v, 13)) << 8 | gmul(v, 11);
        auto ror = [](uint32_t v, int n) { return n ? (v >> n) | (v << (32 - n)) : v; };
        for (int r = 0; r < 4; ++r) {
            t.te[r][x] = ror(e, 8 * r);
            t.td[r][x] = ror(d, 8 * r);
        }
    }
    return t;
}

const Tables &tables() {
    static const Tables t = make_tables();
    return t;
}

uint32_t load_be(const unsigned char *p) {
    return uint32_t(p[0]) << 24 | uint32_t(p[1]) << 16 | uint32_t(p[2]) << 8 | p[3];
}
void store_be(unsigned char *p, uint32_t v) {
    p[0] = static_cast<unsigned char>(v >> 24); p[1] = static_cast<unsigned char>(v >> 16);
    p[2] = static_cast<unsigned char>(v >> 8); p[3] = static_cast<unsigned char>(v);
}

#if RECOMP_IMAGE_AESNI
bool cpu_has_aesni() {
#if defined(_MSC_VER) && !defined(__clang__)
    int info[4] = {};
    __cpuid(info, 1);
    return (info[2] & (1 << 25)) && (info[3] & (1 << 26));
#else
    unsigned a = 0, b = 0, c = 0, d = 0;
    if (!__get_cpuid(1, &a, &b, &c, &d)) return false;
    return (c & (1u << 25)) && (d & (1u << 26));
#endif
}

RECOMP_AESNI_TARGET void aesni_cbc_encrypt(const unsigned char *round_keys, const unsigned char iv[16],
                                           const unsigned char *in, unsigned char *out, size_t size) {
    __m128i k[11];
    for (int i = 0; i < 11; ++i) k[i] = _mm_loadu_si128(reinterpret_cast<const __m128i *>(round_keys + 16 * i));
    __m128i chain = _mm_loadu_si128(reinterpret_cast<const __m128i *>(iv));
    for (size_t at = 0; at < size; at += 16) {
        __m128i b = _mm_xor_si128(_mm_loadu_si128(reinterpret_cast<const __m128i *>(in + at)), chain);
        b = _mm_xor_si128(b, k[0]);
        for (int r = 1; r < 10; ++r) b = _mm_aesenc_si128(b, k[r]);
        chain = _mm_aesenclast_si128(b, k[10]);
        _mm_storeu_si128(reinterpret_cast<__m128i *>(out + at), chain);
    }
}

RECOMP_AESNI_TARGET void aesni_decrypt_keys(const unsigned char *round_keys, unsigned char *out) {
    // Equivalent inverse cipher: reversed keys, InvMixColumns on rounds 1-9.
    for (int i = 0; i < 11; ++i) {
        __m128i k = _mm_loadu_si128(reinterpret_cast<const __m128i *>(round_keys + 16 * (10 - i)));
        if (i > 0 && i < 10) k = _mm_aesimc_si128(k);
        _mm_storeu_si128(reinterpret_cast<__m128i *>(out + 16 * i), k);
    }
}

RECOMP_AESNI_TARGET void aesni_cbc_decrypt(const unsigned char *inverse_keys, const unsigned char iv[16],
                                           const unsigned char *in, unsigned char *out, size_t size) {
    __m128i k[11];
    for (int i = 0; i < 11; ++i) k[i] = _mm_loadu_si128(reinterpret_cast<const __m128i *>(inverse_keys + 16 * i));
    __m128i chain = _mm_loadu_si128(reinterpret_cast<const __m128i *>(iv));
    size_t at = 0;
    // Decryption is parallel across blocks; four at a time hides latency.
    for (; at + 64 <= size; at += 64) {
        const __m128i c0 = _mm_loadu_si128(reinterpret_cast<const __m128i *>(in + at));
        const __m128i c1 = _mm_loadu_si128(reinterpret_cast<const __m128i *>(in + at + 16));
        const __m128i c2 = _mm_loadu_si128(reinterpret_cast<const __m128i *>(in + at + 32));
        const __m128i c3 = _mm_loadu_si128(reinterpret_cast<const __m128i *>(in + at + 48));
        __m128i b0 = _mm_xor_si128(c0, k[0]), b1 = _mm_xor_si128(c1, k[0]);
        __m128i b2 = _mm_xor_si128(c2, k[0]), b3 = _mm_xor_si128(c3, k[0]);
        for (int r = 1; r < 10; ++r) {
            b0 = _mm_aesdec_si128(b0, k[r]); b1 = _mm_aesdec_si128(b1, k[r]);
            b2 = _mm_aesdec_si128(b2, k[r]); b3 = _mm_aesdec_si128(b3, k[r]);
        }
        b0 = _mm_xor_si128(_mm_aesdeclast_si128(b0, k[10]), chain);
        b1 = _mm_xor_si128(_mm_aesdeclast_si128(b1, k[10]), c0);
        b2 = _mm_xor_si128(_mm_aesdeclast_si128(b2, k[10]), c1);
        b3 = _mm_xor_si128(_mm_aesdeclast_si128(b3, k[10]), c2);
        _mm_storeu_si128(reinterpret_cast<__m128i *>(out + at), b0);
        _mm_storeu_si128(reinterpret_cast<__m128i *>(out + at + 16), b1);
        _mm_storeu_si128(reinterpret_cast<__m128i *>(out + at + 32), b2);
        _mm_storeu_si128(reinterpret_cast<__m128i *>(out + at + 48), b3);
        chain = c3;
    }
    for (; at < size; at += 16) {
        const __m128i c = _mm_loadu_si128(reinterpret_cast<const __m128i *>(in + at));
        __m128i b = _mm_xor_si128(c, k[0]);
        for (int r = 1; r < 10; ++r) b = _mm_aesdec_si128(b, k[r]);
        b = _mm_xor_si128(_mm_aesdeclast_si128(b, k[10]), chain);
        _mm_storeu_si128(reinterpret_cast<__m128i *>(out + at), b);
        chain = c;
    }
}
#endif

void wipe(void *p, size_t n) {
    volatile unsigned char *v = static_cast<volatile unsigned char *>(p);
    while (n--) *v++ = 0;
}

} // namespace

bool NintendoAes128::hardware_available() noexcept {
#if RECOMP_IMAGE_AESNI
    static const bool available = cpu_has_aesni();
    return available;
#else
    return false;
#endif
}

NintendoAes128::NintendoAes128(const unsigned char key[16], Implementation implementation) {
    const Tables &t = tables();
    uint32_t w[44];
    for (int i = 0; i < 4; ++i) w[i] = load_be(key + 4 * i);
    uint32_t rcon = 0x01;
    for (int i = 4; i < 44; ++i) {
        uint32_t x = w[i - 1];
        if (i % 4 == 0) {
            x = (x << 8) | (x >> 24);
            x = uint32_t(t.sbox[x >> 24]) << 24 | uint32_t(t.sbox[(x >> 16) & 0xFF]) << 16 |
                uint32_t(t.sbox[(x >> 8) & 0xFF]) << 8 | t.sbox[x & 0xFF];
            x ^= rcon << 24;
            rcon = gmul(static_cast<unsigned char>(rcon), 2);
        }
        w[i] = w[i - 4] ^ x;
    }
    for (int i = 0; i < 44; ++i) {
        encrypt_[i] = w[i];
        store_be(round_bytes_ + 4 * i, w[i]);
    }
    // Equivalent inverse cipher key schedule for the table path.
    for (int r = 0; r <= 10; ++r)
        for (int c = 0; c < 4; ++c) {
            uint32_t k = w[4 * (10 - r) + c];
            if (r > 0 && r < 10) {
                k = t.td[0][t.sbox[k >> 24]] ^ t.td[1][t.sbox[(k >> 16) & 0xFF]] ^
                    t.td[2][t.sbox[(k >> 8) & 0xFF]] ^ t.td[3][t.sbox[k & 0xFF]];
            }
            decrypt_[4 * r + c] = k;
        }
    wipe(w, sizeof(w));
#if RECOMP_IMAGE_AESNI
    hardware_ = implementation == Implementation::Automatic && hardware_available();
    if (hardware_) aesni_decrypt_keys(round_bytes_, inverse_bytes_);
#else
    (void)implementation;
    hardware_ = false;
#endif
}

NintendoAes128::~NintendoAes128() {
    wipe(encrypt_, sizeof(encrypt_));
    wipe(decrypt_, sizeof(decrypt_));
    wipe(round_bytes_, sizeof(round_bytes_));
    wipe(inverse_bytes_, sizeof(inverse_bytes_));
}

bool NintendoAes128::hardware() const noexcept { return hardware_; }

void NintendoAes128::encrypt_block(const unsigned char in[16], unsigned char out[16]) const {
    const Tables &t = tables();
    uint32_t s0 = load_be(in) ^ encrypt_[0], s1 = load_be(in + 4) ^ encrypt_[1];
    uint32_t s2 = load_be(in + 8) ^ encrypt_[2], s3 = load_be(in + 12) ^ encrypt_[3];
    for (int r = 1; r < 10; ++r) {
        const uint32_t *k = encrypt_ + 4 * r;
        const uint32_t t0 = t.te[0][s0 >> 24] ^ t.te[1][(s1 >> 16) & 0xFF] ^ t.te[2][(s2 >> 8) & 0xFF] ^ t.te[3][s3 & 0xFF] ^ k[0];
        const uint32_t t1 = t.te[0][s1 >> 24] ^ t.te[1][(s2 >> 16) & 0xFF] ^ t.te[2][(s3 >> 8) & 0xFF] ^ t.te[3][s0 & 0xFF] ^ k[1];
        const uint32_t t2 = t.te[0][s2 >> 24] ^ t.te[1][(s3 >> 16) & 0xFF] ^ t.te[2][(s0 >> 8) & 0xFF] ^ t.te[3][s1 & 0xFF] ^ k[2];
        const uint32_t t3 = t.te[0][s3 >> 24] ^ t.te[1][(s0 >> 16) & 0xFF] ^ t.te[2][(s1 >> 8) & 0xFF] ^ t.te[3][s2 & 0xFF] ^ k[3];
        s0 = t0; s1 = t1; s2 = t2; s3 = t3;
    }
    const uint32_t *k = encrypt_ + 40;
    auto last = [&](uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t key) {
        return (uint32_t(t.sbox[a >> 24]) << 24 | uint32_t(t.sbox[(b >> 16) & 0xFF]) << 16 |
                uint32_t(t.sbox[(c >> 8) & 0xFF]) << 8 | t.sbox[d & 0xFF]) ^ key;
    };
    store_be(out, last(s0, s1, s2, s3, k[0]));
    store_be(out + 4, last(s1, s2, s3, s0, k[1]));
    store_be(out + 8, last(s2, s3, s0, s1, k[2]));
    store_be(out + 12, last(s3, s0, s1, s2, k[3]));
}

void NintendoAes128::decrypt_block(const unsigned char in[16], unsigned char out[16]) const {
    const Tables &t = tables();
    uint32_t s0 = load_be(in) ^ decrypt_[0], s1 = load_be(in + 4) ^ decrypt_[1];
    uint32_t s2 = load_be(in + 8) ^ decrypt_[2], s3 = load_be(in + 12) ^ decrypt_[3];
    for (int r = 1; r < 10; ++r) {
        const uint32_t *k = decrypt_ + 4 * r;
        const uint32_t t0 = t.td[0][s0 >> 24] ^ t.td[1][(s3 >> 16) & 0xFF] ^ t.td[2][(s2 >> 8) & 0xFF] ^ t.td[3][s1 & 0xFF] ^ k[0];
        const uint32_t t1 = t.td[0][s1 >> 24] ^ t.td[1][(s0 >> 16) & 0xFF] ^ t.td[2][(s3 >> 8) & 0xFF] ^ t.td[3][s2 & 0xFF] ^ k[1];
        const uint32_t t2 = t.td[0][s2 >> 24] ^ t.td[1][(s1 >> 16) & 0xFF] ^ t.td[2][(s0 >> 8) & 0xFF] ^ t.td[3][s3 & 0xFF] ^ k[2];
        const uint32_t t3 = t.td[0][s3 >> 24] ^ t.td[1][(s2 >> 16) & 0xFF] ^ t.td[2][(s1 >> 8) & 0xFF] ^ t.td[3][s0 & 0xFF] ^ k[3];
        s0 = t0; s1 = t1; s2 = t2; s3 = t3;
    }
    const uint32_t *k = decrypt_ + 40;
    auto last = [&](uint32_t a, uint32_t b, uint32_t c, uint32_t d, uint32_t key) {
        return (uint32_t(t.inv[a >> 24]) << 24 | uint32_t(t.inv[(b >> 16) & 0xFF]) << 16 |
                uint32_t(t.inv[(c >> 8) & 0xFF]) << 8 | t.inv[d & 0xFF]) ^ key;
    };
    store_be(out, last(s0, s3, s2, s1, k[0]));
    store_be(out + 4, last(s1, s0, s3, s2, k[1]));
    store_be(out + 8, last(s2, s1, s0, s3, k[2]));
    store_be(out + 12, last(s3, s2, s1, s0, k[3]));
}

void NintendoAes128::cbc_encrypt(const unsigned char iv[16], const unsigned char *in, unsigned char *out,
                                 size_t size) const {
    if (size % 16) throw std::runtime_error("AES-CBC data is not a whole number of blocks");
    if (!size) return;
#if RECOMP_IMAGE_AESNI
    if (hardware_) { aesni_cbc_encrypt(round_bytes_, iv, in, out, size); return; }
#endif
    unsigned char chain[16];
    std::memcpy(chain, iv, 16);
    for (size_t at = 0; at < size; at += 16) {
        unsigned char block[16];
        for (int i = 0; i < 16; ++i) block[i] = static_cast<unsigned char>(in[at + i] ^ chain[i]);
        encrypt_block(block, chain);
        std::memcpy(out + at, chain, 16);
    }
}

void NintendoAes128::cbc_decrypt(const unsigned char iv[16], const unsigned char *in, unsigned char *out,
                                 size_t size) const {
    if (size % 16) throw std::runtime_error("AES-CBC data is not a whole number of blocks");
    if (!size) return;
#if RECOMP_IMAGE_AESNI
    if (hardware_) { aesni_cbc_decrypt(inverse_bytes_, iv, in, out, size); return; }
#endif
    unsigned char chain[16], next[16], plain[16];
    std::memcpy(chain, iv, 16);
    for (size_t at = 0; at < size; at += 16) {
        std::memcpy(next, in + at, 16);  // in-place safe
        decrypt_block(next, plain);
        for (int i = 0; i < 16; ++i) out[at + i] = static_cast<unsigned char>(plain[i] ^ chain[i]);
        std::memcpy(chain, next, 16);
    }
}

} // namespace recomp_image
