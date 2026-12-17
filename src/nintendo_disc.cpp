// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Matthew Stanley
// Independently written from public format descriptions: the WIA/RVZ format
// description in Dolphin's docs/WiaAndRvz.md (CC0), the GameCube disc header
// and FST layout, the GCZ and GameCube CISO container layouts, and the legacy
// NKit v1 GameCube layout as documented by its reader's behaviour (see
// PROVENANCE.md). Every restored NKit image is checked against the CRC32 that
// NKit recorded from the original disc. No decoder source is copied.
#include "recomp_image/nintendo_disc.hpp"
#include "recomp_image/byte_source.hpp"
#include "recomp_image/compressed_iso.hpp"
#include <algorithm>
#include <cstdio>
#include <cstring>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include <string>
#include <system_error>

namespace recomp_image {
namespace {

[[noreturn]] void fail(const std::string &what) { throw std::runtime_error(what); }

uint32_t be32(const unsigned char *p) {
    return uint32_t(p[0]) << 24 | uint32_t(p[1]) << 16 | uint32_t(p[2]) << 8 | p[3];
}
uint64_t be64(const unsigned char *p) { return uint64_t(be32(p)) << 32 | be32(p + 4); }
uint32_t le32(const unsigned char *p) {
    return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
}
uint64_t le64(const unsigned char *p) { return uint64_t(le32(p)) | uint64_t(le32(p + 4)) << 32; }
void put_be32(unsigned char *p, uint32_t v) {
    p[0] = static_cast<unsigned char>(v >> 24); p[1] = static_cast<unsigned char>(v >> 16);
    p[2] = static_cast<unsigned char>(v >> 8); p[3] = static_cast<unsigned char>(v);
}
uint64_t align4(uint64_t v) { return (v + 3) & ~uint64_t(3); }

constexpr uint32_t kGameCubeMagic = 0xC2339F3Du;   // at 0x1C
constexpr uint32_t kWiiMagic = 0x5D1C9EA3u;        // at 0x18
constexpr uint32_t kGczMagic = 0xB10BC001u;        // little-endian at 0
constexpr uint32_t kCisoHeader = 0x8000;
constexpr uint64_t kTableBudget = 256u * 1024 * 1024;
constexpr uint64_t kMaxDiscSize = 16ull * 1024 * 1024 * 1024;

bool gamecube_header(const unsigned char *h) { return be32(h + 0x1C) == kGameCubeMagic; }
bool wii_header(const unsigned char *h) { return be32(h + 0x18) == kWiiMagic; }

[[noreturn]] void wii_unsupported() {
    fail("Wii disc images are not supported by this reader yet");
}

uint32_t adler32(const unsigned char *data, size_t size) {
    uint32_t a = 1, b = 0;
    while (size) {
        const size_t run = std::min<size_t>(size, 5552);
        for (size_t i = 0; i < run; ++i) { a += data[i]; b += a; }
        a %= 65521u; b %= 65521u;
        data += run; size -= run;
    }
    return b << 16 | a;
}

} // namespace

// ---- Padding generator -----------------------------------------------------
void NintendoJunk::forward() {
    for (size_t i = 0; i < 32; ++i) words_[i] ^= words_[i + 521 - 32];
    for (size_t i = 32; i < 521; ++i) words_[i] ^= words_[i - 32];
}

void NintendoJunk::render() {
    // Output bytes are taken from bits 31-24, 25-18 (sic), 15-8 and 7-0.
    for (size_t i = 0; i < 521; ++i) {
        const uint32_t w = words_[i];
        bytes_[4 * i] = static_cast<unsigned char>(w >> 24);
        bytes_[4 * i + 1] = static_cast<unsigned char>(w >> 18);
        bytes_[4 * i + 2] = static_cast<unsigned char>(w >> 8);
        bytes_[4 * i + 3] = static_cast<unsigned char>(w);
    }
}

void NintendoJunk::initialise() {
    for (size_t i = kSeedWords; i < 521; ++i)
        words_[i] = (words_[i - 17] << 23) ^ (words_[i - 16] >> 9) ^ words_[i - 1];
    for (int i = 0; i < 4; ++i) forward();
    render();
    position_ = 0;
}

void NintendoJunk::seed(const uint32_t words[kSeedWords]) {
    std::memcpy(words_, words, kSeedWords * sizeof(uint32_t));
    initialise();
}

void NintendoJunk::seed_disc(const unsigned char id[4], unsigned disc_number, uint64_t offset) {
    const uint32_t base = (uint32_t(id[2]) << 24 | uint32_t(id[1]) << 16 |
                           uint32_t((id[3] + id[2]) & 0xFF) << 8 | uint32_t((id[0] + id[1]) & 0xFF)) ^
                          (disc_number & 0xFFu);
    const uint32_t sector = static_cast<uint32_t>(offset / kSectorBytes);
    uint32_t n = (base * 0x260BCD5u) ^ (sector * 0x1EF29123u);
    for (size_t i = 0; i < kSeedWords; ++i) {
        uint32_t v = 0;
        for (int bit = 0; bit < 32; ++bit) {
            n = n * 0x5D588B65u + 1u;
            v = (v >> 1) | (n & 0x80000000u);
        }
        words_[i] = v;
    }
    words_[16] ^= (words_[0] >> 9) ^ (words_[16] << 23);
    initialise();
    skip(offset % kSectorBytes);
}

void NintendoJunk::skip(uint64_t bytes) {
    bytes += position_;
    const uint64_t period = sizeof(bytes_);
    const uint64_t steps = bytes / period;
    for (uint64_t i = 0; i < steps; ++i) forward();
    if (steps) render();
    position_ = static_cast<size_t>(bytes % period);
}

void NintendoJunk::fill(unsigned char *out, size_t bytes) {
    while (bytes) {
        const size_t take = std::min(bytes, sizeof(bytes_) - position_);
        std::memcpy(out, bytes_ + position_, take);
        out += take;
        bytes -= take;
        position_ += take;
        if (position_ == sizeof(bytes_)) {
            forward();
            render();
            position_ = 0;
        }
    }
}

void NintendoJunk::disc_junk(const unsigned char id[4], unsigned disc_number, uint64_t offset,
                             unsigned char *out, size_t bytes) {
    NintendoJunk junk;
    while (bytes) {
        junk.seed_disc(id, disc_number, offset);
        const size_t take = static_cast<size_t>(
            std::min<uint64_t>(bytes, kSectorBytes - offset % kSectorBytes));
        junk.fill(out, take);
        out += take;
        offset += take;
        bytes -= take;
    }
}

// ---- Container layers ------------------------------------------------------
struct NintendoDisc::Layer {
    virtual ~Layer() = default;
    virtual uint64_t size() const = 0;
    virtual uint64_t source_size() const = 0;
    // Callers guarantee [at, at + bytes) lies within size().
    virtual void read(uint64_t at, unsigned char *out, uint64_t bytes) = 0;
    virtual unsigned compression() const { return 0; }
    virtual uint32_t block_size() const { return 0; }
    void read_checked(uint64_t at, unsigned char *out, uint64_t bytes) {
        if (at > size() || bytes > size() - at || (bytes && !out))
            fail("Image extent is truncated or invalid");
        if (bytes) read(at, out, bytes);
    }
};

namespace {
using Layer = NintendoDisc::Layer;

struct PlainLayer final : Layer {
    explicit PlainLayer(const std::filesystem::path &path) : source(path) {}
    uint64_t size() const override { return source.size(); }
    uint64_t source_size() const override { return source.size(); }
    void read(uint64_t at, unsigned char *out, uint64_t bytes) override { source.read_into(at, out, bytes); }
    ByteSource source;
};

// "CISO" + u32le block size + 0x7FF8 one-byte presence flags; present
// blocks follow the 32 KiB header in order. Absent blocks read as zero.
struct GameCubeCisoLayer final : Layer {
    explicit GameCubeCisoLayer(const std::filesystem::path &path) : source(path) {
        if (source.size() < kCisoHeader) fail("GameCube CISO header is truncated");
        std::vector<unsigned char> header = source.read(0, kCisoHeader);
        if (!NintendoDisc::is_gamecube_ciso(header.data(), header.size())) fail("Not a GameCube CISO image");
        block = le32(header.data() + 4);
        if (block < 0x800 || block > 0x4000000u || (block & (block - 1)))
            fail("GameCube CISO block size is invalid");
        rank.assign(kCisoHeader - 8, UINT32_MAX);
        uint32_t present = 0;
        for (size_t i = 0; i < rank.size(); ++i) {
            const unsigned char flag = header[8 + i];
            if (flag > 1) fail("GameCube CISO block map is invalid");
            if (flag) rank[i] = present++;
        }
        if (rank[0] == UINT32_MAX) fail("GameCube CISO does not store the disc header block");
        unsigned char disc[0x440];
        if (source.size() - kCisoHeader < std::min<uint64_t>(block, sizeof(disc)))
            fail("GameCube CISO disc header is truncated");
        source.read_into(kCisoHeader, disc, std::min<uint64_t>(block, sizeof(disc)));
        if (gamecube_header(disc)) logical = NintendoDisc::kGameCubeDiscSize;
        else if (wii_header(disc)) wii_unsupported();
        else fail("GameCube CISO does not hold a GameCube disc");
        const uint64_t blocks = (logical + block - 1) / block;
        if (blocks > rank.size()) fail("GameCube CISO block map cannot cover the disc");
        for (size_t i = 0; i < rank.size(); ++i) {
            if (rank[i] == UINT32_MAX) continue;
            if (i >= blocks) fail("GameCube CISO stores a block past the end of the disc");
            // A writer may store the final block only up to the disc end.
            const uint64_t need = std::min<uint64_t>(block, logical - uint64_t(i) * block);
            const uint64_t at = kCisoHeader + uint64_t(rank[i]) * block;
            if (at > source.size() || need > source.size() - at) fail("GameCube CISO block data is truncated");
        }
    }
    uint64_t size() const override { return logical; }
    uint64_t source_size() const override { return source.size(); }
    uint32_t block_size() const override { return block; }
    void read(uint64_t at, unsigned char *out, uint64_t bytes) override {
        while (bytes) {
            const uint64_t number = at / block, offset = at % block;
            const uint64_t take = std::min<uint64_t>(bytes, block - offset);
            if (rank[size_t(number)] == UINT32_MAX) std::memset(out, 0, size_t(take));
            else source.read_into(kCisoHeader + uint64_t(rank[size_t(number)]) * block + offset, out, take);
            out += take; at += take; bytes -= take;
        }
    }
    ByteSource source;
    uint32_t block = 0;
    uint64_t logical = 0;
    std::vector<uint32_t> rank;
};

// GCZ: 32-byte little-endian header, u64 block pointers (bit 63 = stored),
// u32 Adler-32 of each stored block, then the zlib/stored blocks.
struct GczLayer final : Layer {
    explicit GczLayer(const std::filesystem::path &path) : source(path) {
        if (source.size() < 32) fail("GCZ header is truncated");
        unsigned char h[32];
        source.read_into(0, h, 32);
        if (le32(h) != kGczMagic) fail("Not a GCZ image");
        sub_type = le32(h + 4);
        compressed_size = le64(h + 8);
        logical = le64(h + 16);
        block = le32(h + 24);
        const uint32_t blocks = le32(h + 28);
        if (sub_type > 1) fail("GCZ disc type is invalid");
        if (block < 0x200 || block > 0x4000000u) fail("GCZ block size is invalid");
        if (logical == 0 || logical > kMaxDiscSize) fail("GCZ disc size is invalid");
        if (blocks != (logical + block - 1) / block) fail("GCZ block count does not match its disc size");
        const uint64_t table = uint64_t(blocks) * 12;
        if (table > kTableBudget) fail("GCZ block table exceeds its resource bound");
        base = 32 + table;
        if (base > source.size() || compressed_size > source.size() - base) fail("GCZ data is truncated");
        std::vector<unsigned char> raw = source.read(32, table, kTableBudget);
        pointers.resize(blocks);
        hashes.resize(blocks);
        uint64_t previous = 0;
        for (uint32_t i = 0; i < blocks; ++i) {
            pointers[i] = le64(raw.data() + 8 * size_t(i));
            hashes[i] = le32(raw.data() + 8 * size_t(blocks) + 4 * size_t(i));
            const uint64_t at = pointers[i] & ~(uint64_t(1) << 63);
            if (at < previous || at > compressed_size) fail("GCZ block table is not ordered");
            previous = at;
        }
    }
    uint64_t size() const override { return logical; }
    uint64_t source_size() const override { return source.size(); }
    uint32_t block_size() const override { return block; }
    const std::vector<unsigned char> &load(uint64_t number) {
        if (cached == number) return decoded;
        cached = UINT64_MAX;
        const uint64_t mask = ~(uint64_t(1) << 63);
        const uint64_t begin = pointers[size_t(number)] & mask;
        const uint64_t end = number + 1 < pointers.size() ? pointers[size_t(number + 1)] & mask : compressed_size;
        const uint64_t stored_size = end - begin;
        const uint64_t want = std::min<uint64_t>(block, logical - number * block);
        if (stored_size > uint64_t(block) * 2 + 0x10000) fail("GCZ block exceeds its resource bound");
        stored.resize(size_t(stored_size));
        source.read_into(base + begin, stored.data(), stored_size);
        if (adler32(stored.data(), stored.size()) != hashes[size_t(number)])
            fail("GCZ block checksum does not match");
        decoded.resize(block);
        if (pointers[size_t(number)] >> 63) {
            if (stored_size < want) fail("GCZ stored block is truncated");
            std::memcpy(decoded.data(), stored.data(), size_t(want));
        } else {
            const size_t produced = nintendo_decode_zlib(stored.data(), stored.size(), decoded.data(), block);
            // The final block may be written padded to a whole block.
            if (produced != want && produced != block) fail("GCZ block does not decode to its logical size");
        }
        decoded.resize(size_t(want));
        cached = number;
        return decoded;
    }
    void read(uint64_t at, unsigned char *out, uint64_t bytes) override {
        while (bytes) {
            const uint64_t number = at / block, offset = at % block;
            const auto &data = load(number);
            const uint64_t take = std::min<uint64_t>(bytes, data.size() - offset);
            std::memcpy(out, data.data() + offset, size_t(take));
            out += take; at += take; bytes -= take;
        }
    }
    ByteSource source;
    uint32_t sub_type = 0, block = 0;
    uint64_t compressed_size = 0, logical = 0, base = 0;
    std::vector<uint64_t> pointers;
    std::vector<uint32_t> hashes;
    std::vector<unsigned char> stored, decoded;
    uint64_t cached = UINT64_MAX;
};

// WIA and RVZ (big-endian structures; see docs/WiaAndRvz.md).
struct WiaLayer final : Layer {
    enum Method : unsigned { None = 0, Purge = 1, Bzip2 = 2, Lzma = 3, Lzma2 = 4, Zstd = 5 };
    struct Raw { uint64_t start, end; uint32_t group, count; };
    struct Group { uint64_t offset; uint32_t size; bool compressed; uint32_t packed; };

    explicit WiaLayer(const std::filesystem::path &path) : source(path) {
        if (source.size() < 0x48) fail("WIA/RVZ header is truncated");
        unsigned char head[0x48];
        source.read_into(0, head, sizeof(head));
        if (!std::memcmp(head, "WIA\x01", 4)) rvz = false;
        else if (!std::memcmp(head, "RVZ\x01", 4)) rvz = true;
        else fail("Not a WIA/RVZ image");
        const char *kind = rvz ? "RVZ" : "WIA";
        const uint32_t version = be32(head + 4), compatible = be32(head + 8);
        if (compatible > 0x01000000u) fail(std::string(kind) + " version is newer than this reader");
        if (version < (rvz ? 0x00030000u : 0x00080000u)) fail(std::string(kind) + " version is too old to read");
        unsigned char digest[20];
        nintendo_sha1(head, 0x34, digest);
        if (std::memcmp(digest, head + 0x34, 20)) fail(std::string(kind) + " file header hash does not match");
        const uint32_t disc_size = be32(head + 0x0C);
        iso_size = be64(head + 0x24);
        if (be64(head + 0x2C) != source.size()) fail(std::string(kind) + " file size does not match its header");
        if (iso_size == 0 || iso_size > kMaxDiscSize) fail(std::string(kind) + " disc size is invalid");
        if (disc_size < 0xD5 || disc_size > 0x1000 || disc_size > source.size() - 0x48)
            fail(std::string(kind) + " disc structure size is invalid");
        std::vector<unsigned char> disc = source.read(0x48, disc_size);
        nintendo_sha1(disc.data(), disc.size(), digest);
        if (std::memcmp(digest, head + 0x10, 20)) fail(std::string(kind) + " disc structure hash does not match");
        disc.resize(std::max<size_t>(disc.size(), 0xDC), 0);
        const uint32_t disc_type = be32(disc.data());
        method = be32(disc.data() + 4);
        chunk = be32(disc.data() + 0x0C);
        std::memcpy(dhead, disc.data() + 0x10, sizeof(dhead));
        const uint32_t parts = be32(disc.data() + 0x90);
        const uint32_t raw_count = be32(disc.data() + 0xB4);
        const uint64_t raw_offset = be64(disc.data() + 0xB8);
        const uint32_t raw_stored = be32(disc.data() + 0xC0);
        const uint32_t group_count = be32(disc.data() + 0xC4);
        const uint64_t group_offset = be64(disc.data() + 0xC8);
        const uint32_t group_stored = be32(disc.data() + 0xD0);
        props_size = disc[0xD4];
        if (props_size > 7 || 0xD5u + props_size > disc_size) fail(std::string(kind) + " compressor data is invalid");
        std::memcpy(props, disc.data() + 0xD5, props_size);
        if (disc_type == 2) wii_unsupported();
        if (disc_type != 1) fail(std::string(kind) + " image does not hold a GameCube disc");
        if (parts != 0) fail(std::string(kind) + " GameCube image declares Wii partitions");
        if (rvz ? (method == Purge || method > Zstd) : method > Lzma2)
            fail(std::string(kind) + " compression method is unsupported");
        if ((method == Lzma && props_size != 5) || (method == Lzma2 && props_size != 1))
            fail(std::string(kind) + " LZMA properties are invalid");
        const uint32_t two_mib = 0x200000;
        const bool small = rvz && chunk < two_mib && chunk >= 0x8000 && !(chunk & (chunk - 1));
        if (!small && (chunk == 0 || chunk % two_mib)) fail(std::string(kind) + " chunk size is invalid");
        if (chunk > 0x10000000u) fail(std::string(kind) + " chunk size exceeds its resource bound");

        const uint64_t raw_bytes = uint64_t(raw_count) * 0x18;
        const uint64_t group_entry = rvz ? 12 : 8;
        const uint64_t group_bytes = uint64_t(group_count) * group_entry;
        if (raw_bytes > kTableBudget || group_bytes > kTableBudget) fail(std::string(kind) + " tables exceed their resource bound");
        std::vector<unsigned char> raw_table = table(raw_offset, raw_stored, raw_bytes);
        std::vector<unsigned char> group_table = table(group_offset, group_stored, group_bytes);
        groups.resize(group_count);
        for (uint32_t i = 0; i < group_count; ++i) {
            const unsigned char *g = group_table.data() + i * group_entry;
            Group &out = groups[i];
            out.offset = uint64_t(be32(g)) * 4;
            const uint32_t size = be32(g + 4);
            out.size = rvz ? size & 0x7FFFFFFFu : size;
            out.compressed = rvz ? (size >> 31) != 0 : method != None;
            out.packed = rvz ? be32(g + 8) : 0;
            if (out.offset > source.size() || out.size > source.size() - out.offset)
                fail(std::string(kind) + " group data is truncated");
            if (out.size > uint64_t(chunk) * 2 + 0x100000) fail(std::string(kind) + " group exceeds its resource bound");
            if (out.packed > uint64_t(chunk) * 2 + 0x100000) fail(std::string(kind) + " packed group exceeds its resource bound");
        }
        raws.reserve(raw_count);
        for (uint32_t i = 0; i < raw_count; ++i) {
            const unsigned char *r = raw_table.data() + i * 0x18;
            const uint64_t offset = be64(r), size = be64(r + 8);
            if (offset > iso_size || size > iso_size - offset) fail(std::string(kind) + " raw data lies outside the disc");
            Raw entry;
            entry.start = offset & ~uint64_t(0x7FFF);
            entry.end = offset + size;
            entry.group = be32(r + 0x10);
            entry.count = be32(r + 0x14);
            const uint64_t need = size ? (entry.end - entry.start + chunk - 1) / chunk : 0;
            if (entry.count != need || entry.group > group_count || entry.count > group_count - entry.group)
                fail(std::string(kind) + " raw data group range is invalid");
            if (size) raws.push_back(entry);
        }
        std::sort(raws.begin(), raws.end(), [](const Raw &a, const Raw &b) { return a.start < b.start; });
        for (size_t i = 1; i < raws.size(); ++i)
            if (raws[i].start < raws[i - 1].end) fail(std::string(kind) + " raw data ranges overlap");
    }

    std::vector<unsigned char> table(uint64_t offset, uint64_t stored_size, uint64_t size) {
        std::vector<unsigned char> out(size_t(size), 0);
        if (!size) return out;
        if (offset > source.size() || stored_size > source.size() - offset || stored_size > kTableBudget)
            fail(rvz ? "RVZ table is truncated" : "WIA table is truncated");
        std::vector<unsigned char> raw = source.read(offset, stored_size, kTableBudget);
        decode(method, raw.data(), raw.size(), out.data(), out.size());
        return out;
    }

    void decode(unsigned how, const unsigned char *in, size_t in_size, unsigned char *out, size_t size) {
        switch (how) {
        case None:
            if (in_size < size) fail(rvz ? "RVZ stored data is truncated" : "WIA stored data is truncated");
            std::memcpy(out, in, size);
            return;
        case Purge: {
            if (in_size < 20) fail("WIA purge data is truncated");
            const size_t body = in_size - 20;
            unsigned char digest[20];
            nintendo_sha1(in, body, digest);
            if (std::memcmp(digest, in + body, 20)) fail("WIA purge data hash does not match");
            std::memset(out, 0, size);
            size_t pos = 0;
            uint64_t previous = 0;
            while (pos < body) {
                if (body - pos < 8) fail("WIA purge segment is truncated");
                const uint64_t at = be32(in + pos), length = be32(in + pos + 4);
                pos += 8;
                if (at < previous || at > size || length > size - at) fail("WIA purge segment is outside its chunk");
                if (length > body - pos) fail("WIA purge segment data is truncated");
                std::memcpy(out + at, in + pos, size_t(length));
                pos += size_t(length);
                previous = at + length;
            }
            return;
        }
        case Bzip2: nintendo_decode_bzip2(in, in_size, out, size); return;
        case Lzma: nintendo_decode_lzma(props, 5, in, in_size, out, size); return;
        case Lzma2: nintendo_decode_lzma2(props[0], in, in_size, out, size); return;
        case Zstd: nintendo_decode_zstd(in, in_size, out, size); return;
        default: fail("WIA/RVZ compression method is unsupported");
        }
    }

    void unpack(const unsigned char *in, size_t in_size, unsigned char *out, size_t size, uint64_t disc_at) {
        size_t pos = 0, done = 0;
        while (pos < in_size) {
            if (in_size - pos < 4) fail("RVZ packed run is truncated");
            uint32_t length = be32(in + pos);
            pos += 4;
            const bool junk_run = (length >> 31) != 0;
            length &= 0x7FFFFFFFu;
            if (length > size - done) fail("RVZ packed data exceeds its chunk");
            if (junk_run) {
                if (in_size - pos < 68) fail("RVZ junk seed is truncated");
                uint32_t seed[NintendoJunk::kSeedWords];
                for (size_t i = 0; i < NintendoJunk::kSeedWords; ++i) seed[i] = be32(in + pos + 4 * i);
                pos += 68;
                junk.seed(seed);
                junk.skip((disc_at + done) % NintendoJunk::kSectorBytes);
                junk.fill(out + done, length);
            } else {
                if (length > in_size - pos) fail("RVZ packed data is truncated");
                std::memcpy(out + done, in + pos, length);
                pos += length;
            }
            done += length;
        }
        if (done != size) fail("RVZ packed data is shorter than its chunk");
    }

    const std::vector<unsigned char> &load(uint32_t number, uint64_t disc_at, uint64_t length) {
        if (cached == number) return decoded;
        cached = UINT32_MAX;
        const Group &g = groups[number];
        decoded.assign(size_t(length), 0);
        if (g.size != 0) {
            stored.resize(g.size);
            source.read_into(g.offset, stored.data(), g.size);
            const unsigned how = g.compressed ? method : unsigned(None);
            if (rvz && g.packed) {
                packed.resize(g.packed);
                decode(how, stored.data(), stored.size(), packed.data(), packed.size());
                unpack(packed.data(), packed.size(), decoded.data(), decoded.size(), disc_at);
            } else {
                decode(how, stored.data(), stored.size(), decoded.data(), decoded.size());
            }
        }
        cached = number;
        return decoded;
    }

    uint64_t size() const override { return iso_size; }
    uint64_t source_size() const override { return source.size(); }
    unsigned compression() const override { return method; }
    uint32_t block_size() const override { return chunk; }
    void read(uint64_t at, unsigned char *out, uint64_t bytes) override {
        const uint64_t first = at, total = bytes;
        unsigned char *begin = out;
        while (bytes) {
            auto it = std::upper_bound(raws.begin(), raws.end(), at,
                                       [](uint64_t v, const Raw &r) { return v < r.start; });
            const Raw *raw = nullptr;
            if (it != raws.begin() && at < std::prev(it)->end) raw = &*std::prev(it);
            if (!raw) {
                const uint64_t next = it == raws.end() ? UINT64_MAX : it->start;
                const uint64_t take = std::min<uint64_t>(bytes, next - at);
                std::memset(out, 0, size_t(take));
                out += take; at += take; bytes -= take;
                continue;
            }
            const uint64_t index = (at - raw->start) / chunk;
            const uint64_t group_at = raw->start + index * chunk;
            const uint64_t length = std::min<uint64_t>(chunk, raw->end - group_at);
            const auto &data = load(raw->group + static_cast<uint32_t>(index), group_at, length);
            const uint64_t offset = at - group_at;
            const uint64_t take = std::min<uint64_t>(bytes, length - offset);
            std::memcpy(out, data.data() + offset, size_t(take));
            out += take; at += take; bytes -= take;
        }
        // The first 0x80 disc bytes are authoritative in wia_disc_t.
        if (first < sizeof(dhead)) {
            const uint64_t take = std::min<uint64_t>(total, sizeof(dhead) - first);
            std::memcpy(begin, dhead + first, size_t(take));
        }
    }

    ByteSource source;
    bool rvz = false;
    unsigned method = 0;
    uint32_t chunk = 0;
    uint64_t iso_size = 0;
    unsigned char dhead[0x80] = {};
    unsigned char props[7] = {};
    unsigned props_size = 0;
    std::vector<Raw> raws;
    std::vector<Group> groups;
    std::vector<unsigned char> stored, packed, decoded;
    uint32_t cached = UINT32_MAX;
    NintendoJunk junk;
};

// Legacy NKit v1 GameCube image restored to the original disc. The compact
// image keeps the disc header, system area and FST at their original places
// (FST file offsets point into the compact image). Each file is followed by
// a gap record describing the original bytes that came after it.
struct NkitLayer final : Layer {
    enum Kind : unsigned char { Head, Source, Zero, Fill, Junk };
    struct Segment { uint64_t at, length, source; Kind kind; unsigned char fill; };
    struct File { uint64_t offset, size; size_t entry; size_t order; };
    static constexpr uint64_t kNulls = 0x1C;   // zero bytes that precede padding after data

    explicit NkitLayer(std::unique_ptr<Layer> compact) : inner(std::move(compact)) {
        src_len = inner->size();
        if (src_len < 0x440) fail("NKit image header is truncated");
        unsigned char h[0x440];
        inner->read_checked(0, h, sizeof(h));
        if (std::memcmp(h + 0x200, "NKIT v01", 8)) fail("NKit header version is unsupported");
        if (!gamecube_header(h)) {
            if (wii_header(h)) fail("Wii NKit images are not supported by this reader yet");
            fail("NKit image does not hold a GameCube disc");
        }
        crc = be32(h + 0x208);
        logical = be32(h + 0x210);
        if (logical < 0x440 || logical > NintendoDisc::kGameCubeDiscSize * 2)
            fail("NKit recorded disc size is invalid");
        std::memcpy(id, h + 0x214, 4);
        if (!id[0] && !id[1] && !id[2] && !id[3]) std::memcpy(id, h, 4);
        disc = h[6];
        const uint64_t fst = be32(h + 0x424), fst_size = be32(h + 0x428);
        if (fst < 0x440 || fst_size < 12 || fst > src_len || align4(fst_size) > src_len - fst ||
            fst + align4(fst_size) > 64u * 1024 * 1024)
            fail("NKit FST location is invalid");
        head.resize(size_t(fst + align4(fst_size)));
        inner->read_checked(0, head.data(), head.size());
        std::memset(head.data() + 0x200, 0, 0x20);
        build(fst, fst_size);
    }

    void emit(Kind kind, uint64_t length, uint64_t source_at = 0, unsigned char fill = 0) {
        if (!length) return;
        segments.push_back(Segment{dst, length, source_at, kind, fill});
        dst += length;
    }
    uint32_t src32() {
        unsigned char b[4];
        inner->read_checked(src, b, 4);
        src += 4;
        return be32(b);
    }
    uint64_t room() const { return dst < logical ? logical - dst : 0; }

    void build(uint64_t fst, uint64_t fst_size) {
        const uint64_t entries = be32(head.data() + fst + 8);
        if (entries == 0 || entries * 12 > fst_size) fail("NKit FST entry count is invalid");
        // FST entries are stored depth-first; directory sizes must nest.
        std::vector<uint64_t> ends{entries};
        for (uint64_t i = 1; i < entries; ++i) {
            while (ends.size() > 1 && i >= ends.back()) ends.pop_back();
            const unsigned char *e = head.data() + fst + i * 12;
            const unsigned type = e[0];
            if (type & 1) {
                const uint64_t end = be32(e + 8);
                if (end <= i || end > ends.back()) fail("NKit FST directory is malformed");
                ends.push_back(end);
                continue;
            }
            const uint64_t offset = be32(e + 4);
            if ((type & 0x80) || offset == 0) continue;
            files.push_back(File{offset, be32(e + 8), size_t(fst + i * 12), files.size()});
        }
        if (files.empty()) fail("NKit FST lists no files");
        std::stable_sort(files.begin(), files.end(), [](const File &a, const File &b) {
            return a.offset != b.offset ? a.offset < b.offset : a.size < b.size;
        });

        src = head.size();
        emit(Head, head.size());
        nulls_end = dst + kNulls;
        dol = be32(head.data() + 0x420);
        dol_restored = false;

        // The record before the first file is parsed with that file in hand.
        if (files[0].offset > src && dst < logical) {
            gap(&files[0], true, files[0].offset - src);
            relocated_dol(files[0].offset);
        }
        for (size_t i = 0; i < files.size(); ++i) {
            File &f = files[i];
            const bool last = i + 1 == files.size();
            if (src < f.offset) src = f.offset;
            if (f.offset == dol) put_be32(head.data() + 0x420, static_cast<uint32_t>(dst));
            put_be32(head.data() + f.entry + 4, static_cast<uint32_t>(dst));
            if (f.size) {
                const uint64_t aligned = std::min(align4(f.size), room());
                const uint64_t take = std::min(aligned, src < src_len ? src_len - src : 0);
                emit(Source, take, src);
                src += take;
                nulls_end = dst + kNulls;
            }
            const uint64_t next = last ? src_len : files[i + 1].offset;
            if (next > src && dst < logical) gap(&f, last, next - src);
            else if (!f.size) nulls_end = dst + kNulls;
        }
        if (src_len > src && dst < logical) gap(nullptr, true, src_len - src);
        if (dst < logical) emit(Zero, logical - dst);
    }

    // A main DOL outside the FST that NKit moved after the FST area.
    void relocated_dol(uint64_t next_file) {
        if (dol_restored || src != dol || src + 0xD8 > src_len) return;
        for (const File &f : files)
            if (f.offset == dol) return;
        unsigned char h[0xD8];
        inner->read_checked(src, h, sizeof(h));
        uint64_t dol_size = 0;
        for (int i = 0; i < 18; ++i) {
            const uint64_t offset = be32(h + 4 * i), size = be32(h + 0x90 + 4 * i);
            if (offset && size) dol_size = std::max(dol_size, offset + size);
        }
        if (!dol_size) return;
        const uint64_t aligned = std::min(align4(dol_size), room());
        const uint64_t take = std::min(aligned, src_len - src);
        emit(Source, take, src);
        src += take;
        nulls_end = dst + kNulls;
        put_be32(head.data() + 0x420, static_cast<uint32_t>(dst - aligned));
        dol_restored = true;
        if (next_file > src && dst < logical) gap(nullptr, false, next_file - src);
    }

    // Leading zero bytes before regenerated padding: data is followed by up to
    // 0x1C zero bytes, except that a large interior gap starts with padding.
    uint64_t leading_nulls(uint64_t span, uint64_t bytes, bool edge) const {
        const uint64_t max_nulls = nulls_end > dst ? nulls_end - dst : 0;
        if (span < max_nulls) return bytes;
        return bytes >= 0x40000 && !edge ? 0 : std::min(max_nulls, bytes);
    }

    void gap(File *file, bool edge, uint64_t available) {
        if (src + 4 > src_len) return;
        uint64_t word = src32();
        unsigned type = unsigned(word & 3);
        uint64_t size = word & ~uint64_t(3);
        if (size == 0xFFFFFFFCull) size += src32();
        if (type == 3) {
            // A zero-length FST file whose original contents were padding.
            nulls_end = std::min(nulls_end, dst);
            const uint64_t nulls = (size & 0xFC) >> 2;
            const uint64_t length = src32();
            if (file) put_be32(head.data() + file->entry + 8, static_cast<uint32_t>(length));
            const uint64_t aligned = align4(length);
            if (aligned) {
                emit(Zero, nulls);
                if (aligned > nulls) emit(Junk, aligned - nulls);
            }
            if (available <= 8) return;
            word = src32();
            type = unsigned(word & 3);
            size = word & ~uint64_t(3);
        } else if (file && !file->size) {
            nulls_end = dst + kNulls;
        }
        if (!size) return;
        if (type == 0) {
            const uint64_t nulls = leading_nulls(size, size, edge);
            emit(Zero, nulls);
            emit(Junk, size - nulls);
        } else if (type == 1) {
            emit(Zero, size);
        } else {
            uint64_t left = size;
            unsigned block_type = 0;
            unsigned char fill = 0;
            while (left) {
                if (src + 4 > src_len) break;
                const uint64_t record = src32();
                const unsigned record_type = unsigned(record >> 30);
                const bool repeat = record_type == 3;
                if (!repeat) block_type = record_type;
                uint64_t count = record & 0x3FFFFFFFu;
                uint64_t bytes;
                if (block_type == 1) {
                    bytes = std::min(count * 0x100, left);
                    const uint64_t take = std::min(bytes, src < src_len ? src_len - src : 0);
                    emit(Source, take, src);
                    src += take;
                    emit(Zero, bytes - take);
                } else if (block_type == 2) {
                    if (!repeat) { fill = static_cast<unsigned char>(count & 0xFF); count >>= 8; }
                    bytes = std::min(count * 0x100, left);
                    emit(fill ? Fill : Zero, bytes, 0, fill);
                } else {
                    bytes = std::min(count * 0x100, left);
                    const uint64_t nulls = leading_nulls(left, bytes, edge);
                    emit(Zero, nulls);
                    emit(Junk, bytes - nulls);
                }
                left -= bytes;
            }
        }
    }

    uint64_t size() const override { return logical; }
    uint64_t source_size() const override { return inner->source_size(); }
    unsigned compression() const override { return inner->compression(); }
    uint32_t block_size() const override { return inner->block_size(); }
    void read(uint64_t at, unsigned char *out, uint64_t bytes) override {
        auto it = std::upper_bound(segments.begin(), segments.end(), at,
                                   [](uint64_t v, const Segment &s) { return v < s.at; });
        if (it == segments.begin()) fail("NKit segment map is incomplete");
        --it;
        const uint64_t junk_end = logical & ~uint64_t(NintendoJunk::kSectorBytes - 1);
        while (bytes) {
            if (it == segments.end() || at < it->at || at - it->at >= it->length)
                fail("NKit segment map is incomplete");
            const uint64_t offset = at - it->at;
            const uint64_t take = std::min(bytes, it->length - offset);
            switch (it->kind) {
            case Head: std::memcpy(out, head.data() + at, size_t(take)); break;
            case Source: inner->read_checked(it->source + offset, out, take); break;
            case Zero: std::memset(out, 0, size_t(take)); break;
            case Fill: std::memset(out, it->fill, size_t(take)); break;
            case Junk: {
                const uint64_t junk_take = at < junk_end ? std::min(take, junk_end - at) : 0;
                if (junk_take) NintendoJunk::disc_junk(id, disc, at, out, size_t(junk_take));
                if (take > junk_take) std::memset(out + junk_take, 0, size_t(take - junk_take));
                break;
            }
            }
            out += take; at += take; bytes -= take;
            ++it;
        }
    }

    std::unique_ptr<Layer> inner;
    uint64_t src_len = 0, logical = 0, src = 0, dst = 0, nulls_end = 0, dol = 0;
    bool dol_restored = false;
    uint32_t crc = 0;
    unsigned char id[4] = {};
    unsigned disc = 0;
    std::vector<unsigned char> head;
    std::vector<File> files;
    std::vector<Segment> segments;
};

} // namespace

// ---- Public interface ------------------------------------------------------
bool NintendoDisc::is_gamecube_ciso(const unsigned char *header, size_t size) noexcept {
    return is_gamecube_ciso_header(header, size);
}

bool NintendoDisc::probe(const std::filesystem::path &path) noexcept {
    try {
        ByteSource source(path);
        unsigned char h[0x20] = {};
        const uint64_t have = std::min<uint64_t>(source.size(), sizeof(h));
        if (have < 8) return false;
        source.read_into(0, h, have);
        if (is_gamecube_ciso(h, size_t(have))) return true;
        if (le32(h) == kGczMagic) return true;
        if (!std::memcmp(h, "WIA\x01", 4) || !std::memcmp(h, "RVZ\x01", 4)) return true;
        return have >= 0x20 && gamecube_header(h);
    } catch (...) {
        return false;
    }
}

namespace {
// Verification stamp for a restored NKit image: one small text file per
// image in the caller's cache directory, keyed by absolute path, file size,
// modification time and the recorded CRC32. Any change re-verifies.
std::string nkit_stamp_key(const std::filesystem::path &path, uint32_t crc, uint64_t restored) {
    std::error_code error;
    const std::filesystem::path absolute = std::filesystem::absolute(path, error);
    const uintmax_t size = std::filesystem::file_size(path, error);
    if (error) return {};
    const auto mtime = std::filesystem::last_write_time(path, error);
    if (error) return {};
    std::ostringstream key;
    key << "recomp-image-nkit-verified-v1\n"
        << (absolute.empty() ? path : absolute).generic_u8string() << "\n"
        << size << "\n" << mtime.time_since_epoch().count() << "\n";
    char tail[32];
    std::snprintf(tail, sizeof(tail), "%08X\n%llu\n", unsigned(crc), static_cast<unsigned long long>(restored));
    key << tail;
    return key.str();
}

std::filesystem::path nkit_stamp_path(const std::filesystem::path &cache, const std::string &key) {
    unsigned char digest[20];
    nintendo_sha1(reinterpret_cast<const unsigned char *>(key.data()), key.size(), digest);
    char name[64] = "nkit-";
    for (int i = 0; i < 20; ++i) std::snprintf(name + 5 + 2 * i, 3, "%02x", digest[i]);
    return cache / (std::string(name) + ".verified");
}

bool nkit_stamp_matches(const std::filesystem::path &stamp, const std::string &key) {
    std::ifstream in(stamp, std::ios::binary);
    if (!in) return false;
    std::string text((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    return text == key;
}

void nkit_stamp_write(const std::filesystem::path &cache, const std::filesystem::path &stamp,
                      const std::string &key) {
    // Best effort: a stamp that cannot be written only means the next open
    // verifies again.
    std::error_code error;
    std::filesystem::create_directories(cache, error);
    std::filesystem::path partial = stamp;
    partial += ".partial";
    {
        std::ofstream out(partial, std::ios::binary | std::ios::trunc);
        if (!out) return;
        out << key;
        if (!out) return;
    }
    std::filesystem::rename(partial, stamp, error);
    if (error) std::filesystem::remove(partial, error);
}
} // namespace

NintendoDisc::NintendoDisc(const std::filesystem::path &path) : NintendoDisc(path, Options{}) {}

NintendoDisc::NintendoDisc(const std::filesystem::path &path, const Options &options) {
    unsigned char magic[8] = {};
    {
        ByteSource source(path);
        if (source.size() < 8) fail("Disc image is truncated");
        source.read_into(0, magic, 8);
    }
    bool container_declares_gamecube = false;
    if (is_gamecube_ciso(magic, sizeof(magic))) {
        container_ = Container::GameCubeCiso;
        layer_ = std::make_unique<GameCubeCisoLayer>(path);
    } else if (le32(magic) == kGczMagic) {
        container_ = Container::Gcz;
        auto gcz = std::make_unique<GczLayer>(path);
        container_declares_gamecube = gcz->sub_type == 0;
        layer_ = std::move(gcz);
    } else if (!std::memcmp(magic, "WIA\x01", 4) || !std::memcmp(magic, "RVZ\x01", 4)) {
        container_ = magic[0] == 'R' ? Container::Rvz : Container::Wia;
        layer_ = std::make_unique<WiaLayer>(path);
        container_declares_gamecube = true;  // disc_type 1 is required above
    } else {
        container_ = Container::Plain;
        layer_ = std::make_unique<PlainLayer>(path);
    }
    if (layer_->size() < sizeof(header_)) fail("Disc header is truncated");
    layer_->read_checked(0, header_, sizeof(header_));
    if (!std::memcmp(header_ + 0x200, "NKIT", 4)) {
        if (container_ == Container::GameCubeCiso)
            fail("NKit inside a GameCube CISO has no recorded compact size");
        auto restored = std::make_unique<NkitLayer>(std::move(layer_));
        nkit_ = true;
        nkit_crc_ = restored->crc;
        verification_ = Verification::Pending;
        if (!options.verification_cache.empty()) {
            stamp_key_ = nkit_stamp_key(path, restored->crc, restored->logical);
            if (!stamp_key_.empty()) {
                stamp_cache_ = options.verification_cache;
                stamp_path_ = nkit_stamp_path(stamp_cache_, stamp_key_);
                if (nkit_stamp_matches(stamp_path_, stamp_key_)) {
                    verification_ = Verification::Verified;
                    nkit_verified_by_stamp_ = true;
                }
            }
        }
        layer_ = std::move(restored);
        layer_->read_checked(0, header_, sizeof(header_));
    }
    if (!gamecube_header(header_)) {
        if (wii_header(header_)) wii_unsupported();
        if (!container_declares_gamecube) fail("Not a GameCube disc image");
    }
}

NintendoDisc::~NintendoDisc() = default;

NintendoDisc::Container NintendoDisc::container() const { return container_; }
bool NintendoDisc::nkit() const { return nkit_; }
const char *NintendoDisc::container_name() const {
    switch (container_) {
    case Container::Plain: return nkit_ ? "nkit-iso" : "gcm";
    case Container::GameCubeCiso: return "gamecube-ciso";
    case Container::Gcz: return nkit_ ? "nkit-gcz" : "gcz";
    case Container::Wia: return nkit_ ? "nkit-wia" : "wia";
    case Container::Rvz: return nkit_ ? "nkit-rvz" : "rvz";
    }
    return "unknown";
}
uint64_t NintendoDisc::size() const { return layer_->size(); }
uint64_t NintendoDisc::source_size() const { return layer_->source_size(); }
std::string NintendoDisc::game_id() const {
    std::string id(reinterpret_cast<const char *>(header_), 6);
    return id;
}
unsigned NintendoDisc::disc_number() const { return header_[6]; }
unsigned NintendoDisc::disc_version() const { return header_[7]; }
uint32_t NintendoDisc::nkit_crc32() const { return nkit_crc_; }
bool NintendoDisc::nkit_verified_by_stamp() const { return nkit_verified_by_stamp_; }
unsigned NintendoDisc::compression() const { return layer_->compression(); }
uint32_t NintendoDisc::block_size() const { return layer_->block_size(); }

void NintendoDisc::read_into(uint64_t at, void *destination, uint64_t bytes) {
    if (verification_ == Verification::Failed) fail(failure_);
    auto *out = static_cast<unsigned char *>(destination);
    layer_->read_checked(at, out, bytes);
    if (verification_ != Verification::Pending) return;
    // Reads that extend the contiguous span already read from offset 0 feed
    // the CRC32; reaching the end of the disc verifies it. Re-reads and reads
    // past the span (e.g. a volume-descriptor probe) are served normally and
    // do not disturb the span.
    const uint64_t end = at + bytes;
    if (end <= sequential_at_ || at > sequential_at_) return;
    const uint64_t skip = sequential_at_ - at;
    sequential_crc_ = nintendo_crc32(sequential_crc_, out + skip, size_t(end - sequential_at_));
    sequential_at_ = end;
    if (sequential_at_ == size()) finish_verification(sequential_crc_);
}

std::vector<unsigned char> NintendoDisc::read(uint64_t at, uint64_t bytes, uint64_t budget) {
    if (at > size() || bytes > size() - at || bytes > budget || bytes > SIZE_MAX)
        fail("Image extent is truncated or invalid");
    std::vector<unsigned char> out(static_cast<size_t>(bytes));
    read_into(at, out.data(), bytes);
    return out;
}

void NintendoDisc::finish_verification(uint32_t value) {
    if (value != nkit_crc_) {
        verification_ = Verification::Failed;
        char message[128];
        std::snprintf(message, sizeof(message),
                      "NKit restore does not match the original disc (CRC32 %08X, recorded %08X)",
                      unsigned(value), unsigned(nkit_crc_));
        failure_ = message;
        fail(failure_);
    }
    verification_ = Verification::Verified;
    if (!stamp_key_.empty()) nkit_stamp_write(stamp_cache_, stamp_path_, stamp_key_);
}

void NintendoDisc::verify_restore() {
    if (verification_ == Verification::Failed) fail(failure_);
    if (verification_ != Verification::Pending) return;
    std::vector<unsigned char> buffer(4u * 1024 * 1024);
    uint32_t value = 0;
    for (uint64_t at = 0; at < size();) {
        const uint64_t take = std::min<uint64_t>(buffer.size(), size() - at);
        layer_->read_checked(at, buffer.data(), take);
        value = nintendo_crc32(value, buffer.data(), size_t(take));
        at += take;
    }
    finish_verification(value);
}

bool NintendoDisc::restore_verified() const { return verification_ != Verification::Pending; }

uint32_t NintendoDisc::crc32() {
    std::vector<unsigned char> buffer(4u * 1024 * 1024);
    uint32_t value = 0;
    for (uint64_t at = 0; at < size();) {
        const uint64_t take = std::min<uint64_t>(buffer.size(), size() - at);
        read_into(at, buffer.data(), take);
        value = nintendo_crc32(value, buffer.data(), size_t(take));
        at += take;
    }
    return value;
}

}
