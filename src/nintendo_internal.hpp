// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Matthew Stanley
// Private helpers shared by the Nintendo disc readers (not installed).
#pragma once
#include "recomp_image/byte_source.hpp"
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <string>
#include <vector>

namespace recomp_image {
namespace nintendo_detail {

[[noreturn]] inline void fail(const std::string &what) { throw std::runtime_error(what); }

inline uint32_t be32(const unsigned char *p) {
    return uint32_t(p[0]) << 24 | uint32_t(p[1]) << 16 | uint32_t(p[2]) << 8 | p[3];
}
inline uint16_t be16(const unsigned char *p) { return uint16_t(p[0] << 8 | p[1]); }
inline uint64_t be64(const unsigned char *p) { return uint64_t(be32(p)) << 32 | be32(p + 4); }
inline uint32_t le32(const unsigned char *p) {
    return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
}
inline uint64_t le64(const unsigned char *p) { return uint64_t(le32(p)) | uint64_t(le32(p + 4)) << 32; }
inline void put_be32(unsigned char *p, uint32_t v) {
    p[0] = static_cast<unsigned char>(v >> 24); p[1] = static_cast<unsigned char>(v >> 16);
    p[2] = static_cast<unsigned char>(v >> 8); p[3] = static_cast<unsigned char>(v);
}
inline uint64_t align4(uint64_t v) { return (v + 3) & ~uint64_t(3); }

// Overwrites memory that held key material; the volatile stores are not
// elided by the optimiser.
inline void wipe(void *p, size_t n) {
    volatile unsigned char *v = static_cast<volatile unsigned char *>(p);
    while (n--) *v++ = 0;
}

// A file split into numbered parts read as one byte range (WBFS .wbfs +
// .wbf1, .wbf2, ...). Every part except the last must have the first part's
// size, which is the split size.
struct SplitSource {
    explicit SplitSource(const std::vector<std::filesystem::path> &paths) {
        for (const auto &path : paths) {
            parts.push_back(std::make_unique<ByteSource>(path));
            starts.push_back(total);
            total += parts.back()->size();
        }
        for (size_t i = 0; i + 1 < parts.size(); ++i)
            if (parts[i]->size() != parts[0]->size() || parts[i]->size() == 0)
                fail("Split image parts have inconsistent sizes");
    }
    uint64_t size() const { return total; }
    void read_into(uint64_t at, unsigned char *out, uint64_t bytes) {
        if (at > total || bytes > total - at) fail("Image extent is truncated or invalid");
        while (bytes) {
            const size_t i = size_t(std::upper_bound(starts.begin(), starts.end(), at) - starts.begin() - 1);
            const uint64_t offset = at - starts[i];
            const uint64_t take = std::min(bytes, parts[i]->size() - offset);
            parts[i]->read_into(offset, out, take);
            out += take; at += take; bytes -= take;
        }
    }
    std::vector<std::unique_ptr<ByteSource>> parts;
    std::vector<uint64_t> starts;
    uint64_t total = 0;
};

} // namespace nintendo_detail
} // namespace recomp_image
