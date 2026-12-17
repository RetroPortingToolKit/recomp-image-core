// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Matthew Stanley
// CISO v1/v2 and ZISO containers, raw deflate and LZ4 block decoding, and
// ImageReader/IsoImage mounting. Every fixture is synthetic.
#include "recomp_image/compressed_iso.hpp"
#include "recomp_image/image_reader.hpp"
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <stdexcept>
#include <string>
#include <vector>

#include "compressed_iso_deflate.inc"

namespace fs = std::filesystem;
using Bytes = std::vector<unsigned char>;
using recomp_image::CompressedIso;

static int g_failures = 0;
#define CHECK(cond)                                                        \
    do {                                                                   \
        if (!(cond)) {                                                     \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            ++g_failures;                                                  \
        }                                                                  \
    } while (0)

static bool throws(const std::function<void()> &f) {
    try { f(); } catch (const std::runtime_error &) { return true; }
    return false;
}

// Same synthetic patterns as tests/compressed_iso_deflate.inc's generator.
static Bytes pattern_fixed() {
    const std::string s = "PSP CSO fixture block ";
    Bytes out;
    while (out.size() < 2048) out.insert(out.end(), s.begin(), s.end());
    out.resize(2048);
    return out;
}
static Bytes pattern_dynamic() {
    static const char *words[] = {"alpha", "bravo", "charlie", "delta", "echo", "foxtrot", "golf", "hotel"};
    Bytes out;
    for (unsigned i = 0; out.size() < 2048; ++i) {
        const char *w = words[(i * i + 3 * i) % 8];
        out.insert(out.end(), w, w + std::strlen(w));
        out.push_back(static_cast<unsigned char>(0x20 + i % 7));
    }
    out.resize(2048);
    return out;
}

// Raw deflate made of stored blocks (any content, BTYPE 00).
static Bytes stored_deflate(const Bytes &data) {
    Bytes out;
    size_t at = 0;
    do {
        const size_t n = std::min<size_t>(data.size() - at, 1000);
        const bool last = at + n == data.size();
        out.push_back(last ? 1 : 0);
        out.push_back(uint8_t(n)); out.push_back(uint8_t(n >> 8));
        out.push_back(uint8_t(~n)); out.push_back(uint8_t(~n >> 8));
        out.insert(out.end(), data.begin() + long(at), data.begin() + long(at + n));
        at += n;
    } while (at < data.size());
    return out;
}

// Greedy LZ4 block writer for fixtures: overlapping matches, 255-chains.
static void lz4_length(Bytes &out, size_t value) {
    while (value >= 255) { out.push_back(255); value -= 255; }
    out.push_back(uint8_t(value));
}
static void lz4_sequence(Bytes &out, const unsigned char *lit, size_t literals, size_t offset, size_t match) {
    const size_t ml = match ? match - 4 : 0;
    out.push_back(uint8_t((std::min<size_t>(literals, 15) << 4) | (match ? std::min<size_t>(ml, 15) : 0)));
    if (literals >= 15) lz4_length(out, literals - 15);
    out.insert(out.end(), lit, lit + literals);
    if (!match) return;
    out.push_back(uint8_t(offset)); out.push_back(uint8_t(offset >> 8));
    if (ml >= 15) lz4_length(out, ml - 15);
}
static Bytes lz4_encode(const Bytes &in) {
    Bytes out;
    size_t anchor = 0, i = 0;
    while (i + 12 <= in.size()) {
        size_t best = 0, offset = 0;
        for (size_t back = 1; back <= std::min<size_t>(i, 4096); ++back) {
            size_t n = 0;
            while (i + n + 5 < in.size() && in[i + n] == in[i + n - back]) ++n;
            if (n > best) { best = n; offset = back; }
        }
        if (best >= 4) {
            lz4_sequence(out, in.data() + anchor, i - anchor, offset, best);
            i += best;
            anchor = i;
        } else ++i;
    }
    lz4_sequence(out, in.data() + anchor, in.size() - anchor, 0, 0);
    return out;
}

static void put32(Bytes &b, uint32_t v) { for (int i = 0; i < 4; ++i) b.push_back(uint8_t(v >> (8 * i))); }
static void write_file(const fs::path &path, const Bytes &bytes) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char *>(bytes.data()), std::streamsize(bytes.size()));
}

enum class Kind { Plain, Deflate, Lz4 };
struct Container {
    const char *magic = "CISO";
    unsigned version = 1;
    uint32_t header_size = 0x18;
    uint32_t block_size = 2048;
    unsigned shift = 0;
};

// Encode `logical` with per-block kinds chosen by `kind(block)`.
static Bytes build(const Container &c, const Bytes &logical, const std::function<Kind(size_t)> &kind,
                   const std::function<Bytes(size_t, const Bytes &, Kind)> &packer = nullptr) {
    const size_t blocks = (logical.size() + c.block_size - 1) / c.block_size;
    Bytes header(c.magic, c.magic + 4);
    put32(header, c.header_size);
    const uint64_t size = logical.size();
    put32(header, uint32_t(size)); put32(header, uint32_t(size >> 32));
    put32(header, c.block_size);
    header.push_back(uint8_t(c.version)); header.push_back(uint8_t(c.shift));
    header.push_back(0); header.push_back(0);
    const uint32_t align = 1u << c.shift;
    Bytes body;
    std::vector<uint32_t> index;
    uint64_t position = 0x18 + (blocks + 1) * 4;
    auto pad = [&]() { while ((position + body.size()) % align) body.push_back(0xA5); };
    pad();
    for (size_t b = 0; b < blocks; ++b) {
        const size_t begin = b * c.block_size, end = std::min<size_t>(logical.size(), begin + c.block_size);
        const Bytes data(logical.begin() + long(begin), logical.begin() + long(end));
        Kind k = kind(b);
        Bytes packed = packer ? packer(b, data, k) : Bytes{};
        if (packed.empty()) packed = k == Kind::Plain ? data : k == Kind::Deflate ? stored_deflate(data) : lz4_encode(data);
        uint32_t entry = uint32_t((position + body.size()) >> c.shift);
        const bool v2 = !std::strcmp(c.magic, "CISO") && c.version == 2;
        // A v2 writer stores a block plain when its aligned packed size would
        // reach the block size; the reader infers that from the stored size.
        if (v2 && k != Kind::Plain && (packed.size() + align - 1) / align * align >= c.block_size) {
            k = Kind::Plain;
            packed = data;
        }
        if (v2 ? k == Kind::Lz4 : k == Kind::Plain) entry |= 0x80000000u;
        index.push_back(entry);
        body.insert(body.end(), packed.begin(), packed.end());
        pad();
    }
    index.push_back(uint32_t((position + body.size()) >> c.shift));
    for (uint32_t e : index) put32(header, e);
    header.insert(header.end(), body.begin(), body.end());
    return header;
}

static void decoders() {
    using recomp_image::inflate_raw_block;
    using recomp_image::lz4_decode_block;
    Bytes out(2048);
    inflate_raw_block(kFixedDeflate, sizeof(kFixedDeflate), out.data(), out.size());
    CHECK(out == pattern_fixed());
    inflate_raw_block(kDynamicDeflate, sizeof(kDynamicDeflate), out.data(), out.size());
    CHECK(out == pattern_dynamic());
    std::fill(out.begin(), out.end(), 0);
    inflate_raw_block(kMultiDeflate, sizeof(kMultiDeflate), out.data(), out.size());
    CHECK(out == pattern_dynamic());
    // Trailing alignment bytes after the final block are ignored.
    Bytes padded(kDynamicDeflate, kDynamicDeflate + sizeof(kDynamicDeflate));
    padded.insert(padded.end(), 7, 0xEE);
    inflate_raw_block(padded.data(), padded.size(), out.data(), out.size());
    CHECK(out == pattern_dynamic());
    const Bytes stored = stored_deflate(pattern_dynamic());
    inflate_raw_block(stored.data(), stored.size(), out.data(), out.size());
    CHECK(out == pattern_dynamic());
    CHECK(throws([&] { inflate_raw_block(kDynamicDeflate, sizeof(kDynamicDeflate) - 9, out.data(), out.size()); }));
    CHECK(throws([&] { inflate_raw_block(kDynamicDeflate, sizeof(kDynamicDeflate), out.data(), 2047); }));
    Bytes larger(4096);
    CHECK(throws([&] { inflate_raw_block(kDynamicDeflate, sizeof(kDynamicDeflate), larger.data(), larger.size()); }));
    const unsigned char reserved[] = {0x07};
    CHECK(throws([&] { inflate_raw_block(reserved, 1, out.data(), out.size()); }));
    Bytes corrupt = stored;
    corrupt[3] ^= 1;  // NLEN no longer complements LEN.
    CHECK(throws([&] { inflate_raw_block(corrupt.data(), corrupt.size(), out.data(), out.size()); }));

    // Literal "abc", match offset 3 length 15, then five final literals.
    const unsigned char spec[] = {0x3B, 'a', 'b', 'c', 0x03, 0x00, 0x50, 'x', 'y', 'z', 'w', 'v'};
    Bytes small(23);
    lz4_decode_block(spec, sizeof(spec), small.data(), small.size());
    CHECK(std::string(small.begin(), small.end()) == "abcabcabcabcabcabcxyzwv");
    Bytes rle(600, 'Q');
    rle[0] = 'R';
    Bytes packed;
    lz4_sequence(packed, rle.data(), 2, 1, 590);  // Offset-1 overlap, 255-chain match length.
    lz4_sequence(packed, rle.data() + 592, 8, 0, 0);
    Bytes got(600);
    lz4_decode_block(packed.data(), packed.size(), got.data(), got.size());
    CHECK(got == rle);
    const Bytes dyn = pattern_dynamic(), enc = lz4_encode(dyn);
    lz4_decode_block(enc.data(), enc.size(), out.data(), out.size());
    CHECK(out == dyn);
    Bytes literal_only;
    lz4_sequence(literal_only, dyn.data(), dyn.size(), 0, 0);  // 2048 literals.
    lz4_decode_block(literal_only.data(), literal_only.size(), out.data(), out.size());
    CHECK(out == dyn);
    const unsigned char zero_offset[] = {0x10, 'a', 0x00, 0x00, 0x00};
    CHECK(throws([&] { lz4_decode_block(zero_offset, sizeof(zero_offset), small.data(), small.size()); }));
    const unsigned char far_offset[] = {0x10, 'a', 0x02, 0x00, 0x00};
    CHECK(throws([&] { lz4_decode_block(far_offset, sizeof(far_offset), small.data(), small.size()); }));
    CHECK(throws([&] { lz4_decode_block(spec, sizeof(spec) - 1, small.data(), small.size()); }));
    CHECK(throws([&] { lz4_decode_block(spec, sizeof(spec), small.data(), 20); }));
}

// A minimal ISO9660 volume: PVD at 16, terminator at 17, root at 18, one file.
static Bytes iso_volume() {
    Bytes iso(21 * 2048, 0);
    const Bytes fixed = pattern_fixed(), dyn = pattern_dynamic();
    std::copy(fixed.begin(), fixed.end(), iso.begin() + 2048);
    std::copy(dyn.begin(), dyn.end(), iso.begin() + 2 * 2048);
    for (size_t i = 0; i < 2048; ++i) iso[3 * 2048 + i] = uint8_t(i * 131 + (i >> 3));
    auto both32 = [&](size_t at, uint32_t v) {
        for (int i = 0; i < 4; ++i) { iso[at + i] = uint8_t(v >> (8 * i)); iso[at + 7 - i] = uint8_t(v >> (8 * i)); }
    };
    auto record = [&](size_t at, uint32_t lba, uint32_t size, bool dir, const std::string &name) {
        const size_t len = 33 + name.size() + (name.size() % 2 == 0);
        iso[at] = uint8_t(len);
        both32(at + 2, lba);
        both32(at + 10, size);
        iso[at + 25] = dir ? 2 : 0;
        iso[at + 32] = uint8_t(name.size());
        std::memcpy(&iso[at + 33], name.data(), name.size());
        return len;
    };
    size_t pvd = 16 * 2048;
    iso[pvd] = 1;
    std::memcpy(&iso[pvd + 1], "CD001\x01", 6);
    std::memcpy(&iso[pvd + 40], "UMD_FIXTURE", 11);
    both32(pvd + 80, 21);
    record(pvd + 156, 18, 2048, true, std::string(1, '\0'));
    iso[17 * 2048] = 255;
    std::memcpy(&iso[17 * 2048 + 1], "CD001\x01", 6);
    size_t at = 18 * 2048;
    at += record(at, 18, 2048, true, std::string(1, '\0'));
    at += record(at, 18, 2048, true, std::string(1, '\1'));
    at += record(at, 19, 3000, false, "HELLO.TXT;1");
    for (size_t i = 0; i < 3000; ++i) iso[19 * 2048 + i] = uint8_t('A' + i % 26);
    return iso;
}

static void check_reads(const fs::path &path, const Bytes &logical) {
    CompressedIso cso(path);
    CHECK(cso.size() == logical.size());
    Bytes all = cso.read(0, logical.size());
    CHECK(all == logical);
    // Unaligned and block-spanning reads, out of order to exercise the cache.
    for (uint64_t at : {uint64_t(5000), uint64_t(100), uint64_t(2047), uint64_t(logical.size() - 7)}) {
        const uint64_t n = std::min<uint64_t>(4100, logical.size() - at);
        Bytes part(n);
        cso.read_into(at, part.data(), n);
        CHECK(std::equal(part.begin(), part.end(), logical.begin() + long(at)));
    }
    CHECK(throws([&] { cso.read(logical.size() - 1, 2); }));
    CHECK(throws([&] { cso.read(0, logical.size(), logical.size() - 1); }));
    cso.read_into(logical.size(), nullptr, 0);
}

static void containers(const fs::path &root) {
    const Bytes iso = iso_volume();
    const Bytes fixed = pattern_fixed(), dyn = pattern_dynamic();
    auto fixture = [&](size_t, const Bytes &data, Kind k) -> Bytes {
        if (k != Kind::Deflate) return {};
        if (data == fixed) return Bytes(kFixedDeflate, kFixedDeflate + sizeof(kFixedDeflate));
        if (data == dyn) return Bytes(kDynamicDeflate, kDynamicDeflate + sizeof(kDynamicDeflate));
        return {};
    };
    const fs::path plain = root / "volume.iso";
    write_file(plain, iso);

    struct Case { const char *name; Container c; std::function<Kind(size_t)> kind; };
    const Case cases[] = {
        {"v1.cso", {"CISO", 1, 0x18, 2048, 0}, [](size_t b) { return b % 3 == 0 ? Kind::Plain : Kind::Deflate; }},
        {"v1-header0-shift2.cso", {"CISO", 0, 0, 2048, 2}, [](size_t b) { return b % 2 ? Kind::Plain : Kind::Deflate; }},
        {"v1-4k.cso", {"CISO", 1, 0x18, 4096, 3}, [](size_t) { return Kind::Deflate; }},
        {"v2.cso", {"CISO", 2, 0x18, 2048, 0}, [](size_t b) { return b % 3 == 0 ? Kind::Lz4 : b % 3 == 1 ? Kind::Deflate : Kind::Plain; }},
        {"v2-shift4.cso", {"CISO", 2, 0x18, 2048, 4}, [](size_t b) { return b % 2 ? Kind::Lz4 : Kind::Deflate; }},
        {"plain.zso", {"ZISO", 1, 0x18, 2048, 0}, [](size_t b) { return b % 4 == 2 ? Kind::Plain : Kind::Lz4; }},
        {"shift1.zso", {"ZISO", 1, 0x18, 2048, 1}, [](size_t) { return Kind::Lz4; }},
    };
    recomp_image::ImageReader plain_reader;
    CHECK(plain_reader.Open(plain.string()));
    uint8_t plain_identity[32] = {};
    CHECK(plain_reader.Identity(plain_identity));
    for (const Case &k : cases) {
        const fs::path path = root / k.name;
        write_file(path, build(k.c, iso, k.kind, fixture));
        CHECK(CompressedIso::probe(path));
        check_reads(path, iso);
        CompressedIso cso(path);
        const auto expected = !std::strcmp(k.c.magic, "ZISO") ? CompressedIso::Format::Ziso
                              : k.c.version == 2 ? CompressedIso::Format::Ciso2 : CompressedIso::Format::Ciso1;
        CHECK(cso.format() == expected);
        CHECK(cso.block_size() == k.c.block_size && cso.index_shift() == k.c.shift);

        recomp_image::IsoImage image(path);
        CHECK(image.compressed() && image.sector_count() == 21);
        Bytes sectors(2 * 2048);
        image.read_sectors(16, 2, sectors.data());
        CHECK(std::equal(sectors.begin(), sectors.end(), iso.begin() + 16 * 2048));
        CHECK(throws([&] { image.read_sectors(20, 2, sectors.data()); }));

        recomp_image::ImageReader reader;
        CHECK(reader.Open(path.string()));
        CHECK(reader.GetSectorCount() == 21 && reader.TrackCount() == 1);
        CHECK(reader.GetVolumeID() == "UMD_FIXTURE");
        recomp_image::ISOFileEntry entry{};
        CHECK(reader.FindFile("HELLO.TXT", entry) && entry.size == 3000 && entry.lba == 19);
        Bytes file(3000);
        CHECK(reader.ReadFile("HELLO.TXT", file.data(), file.size()) == 3000);
        CHECK(std::equal(file.begin(), file.end(), iso.begin() + 19 * 2048));
        uint8_t raw[2352];
        CHECK(!reader.ReadRawSector(0, raw));
        CHECK(!reader.ReadView(0, RECOMP_IMAGE_RAW_2352, raw, sizeof(raw)));
        uint8_t identity[32] = {};
        CHECK(reader.Identity(identity));
        CHECK(!std::memcmp(identity, plain_identity, 32));  // Same mounted media.
        recomp_image_handle *handle = recomp_image_open(path.string().c_str());
        CHECK(handle && recomp_image_sector_count(handle) == 21);
        CHECK(handle && recomp_image_read(handle, 16, RECOMP_IMAGE_USER_2048, raw, 2048) && !std::memcmp(raw, &iso[16 * 2048], 2048));
        recomp_image_close(handle);
    }
    recomp_image::IsoImage plain_image(plain);
    CHECK(!plain_image.compressed() && plain_image.sector_count() == 21 && plain_image.size() == iso.size());
    CHECK(!CompressedIso::probe(plain) && !CompressedIso::probe(root / "missing.cso"));

    // A short final block is valid for v1/ZISO.
    Bytes odd(iso.begin(), iso.begin() + 5000);
    const fs::path short_path = root / "short.zso";
    write_file(short_path, build({"ZISO", 1, 0x18, 2048, 0}, odd, [](size_t b) { return b == 2 ? Kind::Plain : Kind::Lz4; }));
    check_reads(short_path, odd);
}

static void malformed(const fs::path &root) {
    const Bytes iso = iso_volume();
    const Bytes good = build({"CISO", 1, 0x18, 2048, 0}, iso, [](size_t) { return Kind::Deflate; });
    auto rejected = [&](const char *name, Bytes bytes, bool at_open = true) {
        const fs::path path = root / name;
        write_file(path, bytes);
        if (at_open) return throws([&] { CompressedIso cso(path); });
        CompressedIso cso(path);
        return throws([&] { cso.read(0, cso.size()); });
    };
    Bytes b = good; b[0] = 'X';
    CHECK(rejected("magic.cso", b));
    CHECK(rejected("short-header.cso", Bytes(good.begin(), good.begin() + 20)));
    b = good; b[20] = 2; b[4] = 0;  // v2 requires its real header size.
    CHECK(rejected("v2-header.cso", b));
    b = good; b[20] = 3;
    CHECK(rejected("version.cso", b));
    b = good; b[16] = 0; b[17] = 0x06;  // 1536-byte blocks.
    CHECK(rejected("block-size.cso", b));
    b = good; b[21] = 32;
    CHECK(rejected("shift.cso", b));
    b = good; for (int i = 8; i < 16; ++i) b[size_t(i)] = 0;
    CHECK(rejected("empty.cso", b));
    b = good; std::swap(b[0x18], b[0x1C]); std::swap(b[0x19], b[0x1D]);  // Reversed first entries.
    CHECK(rejected("order.cso", b));
    CHECK(rejected("truncated.cso", Bytes(good.begin(), good.end() - 3)));
    CHECK(rejected("index.cso", Bytes(good.begin(), good.begin() + 0x18 + 8)));
    Bytes odd(iso.begin(), iso.begin() + 5000);
    CHECK(rejected("v2-partial.cso", build({"CISO", 2, 0x18, 2048, 0}, odd, [](size_t) { return Kind::Deflate; })));
    // A plain-flagged block shorter than its logical size.
    Bytes plain = build({"CISO", 1, 0x18, 2048, 0}, iso, [](size_t b) { return b == 0 ? Kind::Plain : Kind::Deflate; },
                        [](size_t b, const Bytes &data, Kind) { return b == 0 ? Bytes(data.begin(), data.end() - 1) : Bytes{}; });
    CHECK(rejected("plain-short.cso", plain, false));
    // A deflate block that decodes to fewer bytes than its logical size.
    Bytes shortblock = build({"CISO", 1, 0x18, 2048, 0}, iso, [](size_t) { return Kind::Deflate; },
                             [](size_t b, const Bytes &data, Kind) {
                                 return b == 1 ? stored_deflate(Bytes(data.begin(), data.end() - 1)) : Bytes{};
                             });
    CHECK(rejected("deflate-short.cso", shortblock, false));
    Bytes badlz4 = build({"ZISO", 1, 0x18, 2048, 0}, iso, [](size_t) { return Kind::Lz4; },
                         [](size_t b, const Bytes &, Kind) {
                             return b == 2 ? Bytes{0x10, 'a', 0x09, 0x00, 0x00} : Bytes{};
                         });
    CHECK(rejected("lz4-offset.zso", badlz4, false));
    recomp_image::ImageReader reader;
    b = good; b[0x18] ^= 0x40;
    write_file(root / "reader.cso", b);
    CHECK(!reader.Open((root / "reader.cso").string()));
}

int main() {
    try {
        const fs::path root = fs::current_path();
        decoders();
        containers(root);
        malformed(root);
    } catch (const std::exception &error) {
        std::printf("FAIL unexpected exception: %s\n", error.what());
        return 1;
    }
    if (g_failures) return 1;
    std::printf("compressed ISO checks passed\n");
    return 0;
}
