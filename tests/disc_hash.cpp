// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Matthew Stanley
// Hashes the complete logical image that recomp_image_open presents:
//   recomp_image_disc_hash <image> [verification-cache-dir] [--verify] [--partitions]
// --verify runs recomp_image_verify before hashing and reports verify_ms.
// --partitions also hashes the decrypted user data of every Wii partition
// that can be decrypted without supplied keys (WIA/RVZ keep it), one
// "partition=<n> type=<t> title=<id> size=<bytes> sha1=<hex>" line each.
// prints "container=<name> size=<bytes> crc32=<hex> sha1=<hex>". Used by the
// Python fixture test and for real-image container comparisons.
#include "recomp_image/image.h"
#include "recomp_image/nintendo_disc.hpp"
#include <chrono>
#include <cinttypes>
#include <cstdio>
#include <cstring>
#include <vector>

namespace {
// Streaming FIPS 180-4 SHA-1, kept separate from the core's one-shot helper.
struct Sha1 {
    uint32_t h[5] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};
    unsigned char pending[64];
    size_t used = 0;
    uint64_t total = 0;
    static uint32_t rol(uint32_t v, int n) { return (v << n) | (v >> (32 - n)); }
    void block(const unsigned char *p) {
        uint32_t w[80];
        for (int i = 0; i < 16; ++i)
            w[i] = uint32_t(p[4 * i]) << 24 | uint32_t(p[4 * i + 1]) << 16 | uint32_t(p[4 * i + 2]) << 8 | p[4 * i + 3];
        for (int i = 16; i < 80; ++i) w[i] = rol(w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16], 1);
        uint32_t a = h[0], b = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; ++i) {
            const uint32_t f = i < 20 ? (b & c) | (~b & d) : i < 40 ? b ^ c ^ d : i < 60 ? (b & c) | (b & d) | (c & d) : b ^ c ^ d;
            const uint32_t k = i < 20 ? 0x5A827999u : i < 40 ? 0x6ED9EBA1u : i < 60 ? 0x8F1BBCDCu : 0xCA62C1D6u;
            const uint32_t t = rol(a, 5) + f + e + k + w[i];
            e = d; d = c; c = rol(b, 30); b = a; a = t;
        }
        h[0] += a; h[1] += b; h[2] += c; h[3] += d; h[4] += e;
    }
    void update(const unsigned char *p, size_t n) {
        total += n;
        while (n) {
            if (!used && n >= 64) { block(p); p += 64; n -= 64; continue; }
            const size_t take = n < 64 - used ? n : 64 - used;
            std::memcpy(pending + used, p, take);
            used += take; p += take; n -= take;
            if (used == 64) { block(pending); used = 0; }
        }
    }
    void finish(char out[41]) {
        const uint64_t bits = total * 8;
        const unsigned char one = 0x80, zero = 0;
        update(&one, 1);
        while (used != 56) update(&zero, 1);
        unsigned char length[8];
        for (int i = 0; i < 8; ++i) length[i] = static_cast<unsigned char>(bits >> (56 - 8 * i));
        update(length, 8);
        for (int i = 0; i < 5; ++i) std::snprintf(out + 8 * i, 9, "%08x", unsigned(h[i]));
    }
};
}

int main(int argc, char **argv) {
    const char *path = nullptr, *cache = nullptr;
    bool verify_first = false, partitions = false;
    for (int i = 1; i < argc; ++i) {
        if (!std::strcmp(argv[i], "--verify")) verify_first = true;
        else if (!std::strcmp(argv[i], "--partitions")) partitions = true;
        else if (!path) path = argv[i];
        else if (!cache) cache = argv[i];
        else path = nullptr, i = argc;
    }
    if (!path) {
        std::fprintf(stderr, "usage: recomp_image_disc_hash <image> [verification-cache-dir] [--verify] [--partitions]\n");
        return 2;
    }
    char error[256] = {};
    const auto started = std::chrono::steady_clock::now();
    recomp_image_handle *image = recomp_image_open_cached(path, cache, error, sizeof(error));
    auto opened = std::chrono::steady_clock::now();
    const double open_ms = std::chrono::duration<double, std::milli>(opened - started).count();
    double verify_ms = 0;
    if (image && verify_first) {
        if (!recomp_image_verify(image, error, sizeof(error))) {
            std::printf("error=%s\n", error);
            recomp_image_close(image);
            return 1;
        }
        const auto verified = std::chrono::steady_clock::now();
        verify_ms = std::chrono::duration<double, std::milli>(verified - opened).count();
        opened = verified;
    }
    if (!image) {
        std::printf("error=%s\n", error);
        return 1;
    }
    const uint64_t size = recomp_image_byte_size(image);
    std::vector<uint8_t> buffer(4u * 1024 * 1024);
    Sha1 sha;
    uint32_t crc = 0;
    for (uint64_t at = 0; at < size;) {
        const size_t take = static_cast<size_t>(size - at < buffer.size() ? size - at : buffer.size());
        if (!recomp_image_read_bytes(image, at, buffer.data(), take)) {
            std::printf("error=read failed at %" PRIu64 "\n", at);
            recomp_image_close(image);
            return 1;
        }
        sha.update(buffer.data(), take);
        crc = recomp_image::nintendo_crc32(crc, buffer.data(), take);
        at += take;
    }
    char digest[41];
    sha.finish(digest);
    const double hash_ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - opened).count();
    std::printf("container=%s size=%" PRIu64 " crc32=%08x sha1=%s open_ms=%.0f verify_ms=%.0f hash_ms=%.0f verified=%d\n",
                recomp_image_container(image), size, unsigned(crc), digest, open_ms, verify_ms, hash_ms,
                recomp_image_restore_verified(image));
    if (partitions) {
        const int count = recomp_image_wii_partition_count(image);
        for (int p = 0; p < count; ++p) {
            uint32_t type = 0;
            uint64_t user = 0;
            char title[17] = {};
            int decryptable = 0;
            recomp_image_wii_partition_info(image, p, &type, &user, title, &decryptable);
            if (!decryptable) {
                std::printf("partition=%d type=%u title=%s size=%" PRIu64 " sha1=needs-key\n", p, unsigned(type), title, user);
                continue;
            }
            Sha1 part;
            const auto begun = std::chrono::steady_clock::now();
            for (uint64_t at = 0; at < user;) {
                const size_t take = static_cast<size_t>(user - at < buffer.size() ? user - at : buffer.size());
                if (!recomp_image_wii_partition_read(image, p, at, buffer.data(), take, error, sizeof(error))) {
                    std::printf("error=partition %d read failed at %" PRIu64 ": %s\n", p, at, error);
                    recomp_image_close(image);
                    return 1;
                }
                part.update(buffer.data(), take);
                at += take;
            }
            part.finish(digest);
            const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - begun).count();
            std::printf("partition=%d type=%u title=%s size=%" PRIu64 " sha1=%s ms=%.0f\n", p, unsigned(type), title, user, digest, ms);
        }
    }
    recomp_image_close(image);
    return 0;
}
