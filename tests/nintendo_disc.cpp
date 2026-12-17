// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Matthew Stanley
// GameCube disc containers (GCM, GameCube CISO, GCZ, WIA, RVZ), the padding
// generator, NKit restoration, PSP/GameCube CISO routing and ImageReader/C
// API mounting. Every fixture is synthetic and generated here; LZMA1, real
// LZMA2 chunks and zlib compression are covered by nintendo_disc_test.py.
#include "recomp_image/compressed_iso.hpp"
#include "recomp_image/image.h"
#include "recomp_image/image_reader.hpp"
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
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <functional>
#include <stdexcept>
#include <string>
#include <vector>

namespace fs = std::filesystem;
using Bytes = std::vector<unsigned char>;
using recomp_image::NintendoDisc;
using recomp_image::NintendoJunk;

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
static std::string error_of(const std::function<void()> &f) {
    try { f(); } catch (const std::runtime_error &e) { return e.what(); }
    return "";
}

static void put_be32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = uint8_t(v >> (24 - 8 * i)); }
static void put_be64(unsigned char *p, uint64_t v) { put_be32(p, uint32_t(v >> 32)); put_be32(p + 4, uint32_t(v)); }
static void put_le32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = uint8_t(v >> (8 * i)); }
static void put_le64(unsigned char *p, uint64_t v) { put_le32(p, uint32_t(v)); put_le32(p + 4, uint32_t(v >> 32)); }
static void append_be32(Bytes &b, uint32_t v) { size_t n = b.size(); b.resize(n + 4); put_be32(b.data() + n, v); }
static void append(Bytes &b, const Bytes &x) { b.insert(b.end(), x.begin(), x.end()); }
static void write_file(const fs::path &path, const Bytes &bytes) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char *>(bytes.data()), std::streamsize(bytes.size()));
}
static uint32_t crc_of(const Bytes &b) { return recomp_image::nintendo_crc32(0, b.data(), b.size()); }

// Independent restatement of the documented disc seed derivation.
static void disc_seed_words(const unsigned char id[4], unsigned disc, uint32_t sector, uint32_t out[17]) {
    uint32_t base = (uint32_t(id[2]) << 24 | uint32_t(id[1]) << 16 | uint32_t(uint8_t(id[3] + id[2])) << 8 |
                     uint8_t(id[0] + id[1])) ^ disc;
    uint32_t n = base * 0x260BCD5u ^ sector * 0x1EF29123u;
    for (int i = 0; i < 17; ++i) {
        uint32_t v = 0;
        for (int b = 0; b < 32; ++b) { n = n * 0x5D588B65u + 1; v = (v >> 1) | (n & 0x80000000u); }
        out[i] = v;
    }
    out[16] ^= (out[0] >> 9) ^ (out[16] << 23);
}

static Bytes junk(const unsigned char id[4], unsigned disc, uint64_t at, size_t n) {
    Bytes out(n);
    NintendoJunk::disc_junk(id, disc, at, out.data(), n);
    return out;
}

// ---- Synthetic GameCube disc ---------------------------------------------
static const unsigned char kId[4] = {'G', 'T', 'S', 'E'};
static Bytes pattern(size_t n, unsigned seed) {
    Bytes b(n);
    uint32_t x = 0x12345678u ^ seed;
    for (auto &v : b) { x = x * 1103515245u + 12345u; v = uint8_t(x >> 16); }
    return b;
}

static void disc_header(Bytes &d, uint32_t fst, uint32_t fst_size) {
    std::memcpy(d.data(), "GTSE01", 6);
    put_be32(d.data() + 0x1C, 0xC2339F3Du);
    std::memcpy(d.data() + 0x20, "SYNTHETIC GAMECUBE DISC", 23);
    put_be32(d.data() + 0x420, 0x3000);
    put_be32(d.data() + 0x424, fst);
    put_be32(d.data() + 0x428, fst_size);
    put_be32(d.data() + 0x42C, fst_size);
}

struct SynthFile { const char *name; uint32_t offset, size; };
static Bytes fst_bytes(const std::vector<SynthFile> &files) {
    Bytes names;
    Bytes entries(12 * (files.size() + 1), 0);
    entries[0] = 1;
    put_be32(entries.data() + 8, uint32_t(files.size() + 1));
    for (size_t i = 0; i < files.size(); ++i) {
        unsigned char *e = entries.data() + 12 * (i + 1);
        put_be32(e, uint32_t(names.size()));
        put_be32(e + 4, files[i].offset);
        put_be32(e + 8, files[i].size);
        names.insert(names.end(), files[i].name, files[i].name + std::strlen(files[i].name) + 1);
    }
    append(entries, names);
    return entries;
}

// Original disc: 1 MiB. Layout (offsets):
//   0x0000 header, 0x2440 apploader bytes, 0x3000 DOL, 0x4000 FST
//   gap after FST: 0x1C zeros + padding to 0x8000
//   a.bin 0x8000+0x1234, then mixed gap (padding, 0xAB fill, data) to 0x20000
//   b.bin 0x20000+0x10000, pad.bin 0x30000+0x5000 (0x1C zeros + padding),
//   scrubbed zeros to 0xC0000, c.bin 0xC0000+0x3000, padding to the end.
struct Synth { Bytes original, nkit; };
static Synth synthetic_nkit() {
    const uint32_t size = 0x100000, fst = 0x4000;
    std::vector<SynthFile> files = {{"a.bin", 0x8000, 0x1234}, {"b.bin", 0x20000, 0x10000},
                                    {"pad.bin", 0x30000, 0x5000}, {"c.bin", 0xC0000, 0x3000}};
    Bytes fstb = fst_bytes(files);
    Bytes d(size, 0);
    disc_header(d, fst, uint32_t(fstb.size()));
    Bytes app = pattern(0x200, 1), dol = pattern(0x100, 2);
    std::copy(app.begin(), app.end(), d.begin() + 0x2440);
    std::copy(dol.begin(), dol.end(), d.begin() + 0x3000);
    std::copy(fstb.begin(), fstb.end(), d.begin() + fst);
    const uint32_t head_end = fst + uint32_t((fstb.size() + 3) & ~size_t(3));
    auto put_junk = [&](uint32_t at, uint32_t n) { Bytes j = junk(kId, 0, at, n); std::copy(j.begin(), j.end(), d.begin() + at); };
    put_junk(head_end + 0x1C, 0x8000 - head_end - 0x1C);
    Bytes a = pattern(0x1234, 3), b = pattern(0x10000, 4), c = pattern(0x3000, 5), mixed = pattern(0x400, 6);
    std::copy(a.begin(), a.end(), d.begin() + 0x8000);
    // Mixed gap after a.bin (aligned end 0x9234): junk 0x400 (first 0x1C
    // zero), fill 0xAB x 0x400, data 0x300, data 0x100, junk to 0x20000.
    uint32_t at = 0x9234;
    put_junk(at + 0x1C, 0x400 - 0x1C); at += 0x400;
    std::fill(d.begin() + at, d.begin() + at + 0x400, 0xAB); at += 0x400;
    std::copy(mixed.begin(), mixed.end(), d.begin() + at); at += 0x400;
    put_junk(at, 0x20000 - at);
    std::copy(b.begin(), b.end(), d.begin() + 0x20000);
    put_junk(0x30000 + 0x1C, 0x5000 - 0x1C);
    std::copy(c.begin(), c.end(), d.begin() + 0xC0000);
    put_junk(0xC3000 + 0x1C, size - 0xC3000 - 0x1C);

    // NKit compact image: head (FST offsets rewritten, pad.bin size 0),
    // then file data and gap records.
    Bytes n(d.begin(), d.begin() + head_end);
    std::memcpy(n.data() + 0x200, "NKIT v01", 8);
    put_be32(n.data() + 0x208, crc_of(d));
    put_be32(n.data() + 0x210, size);
    auto fst_entry = [&](size_t i) { return n.data() + fst + 12 * (i + 1); };
    append_be32(n, (0x8000 - head_end) | 0u);                    // AllJunk after the FST
    put_be32(fst_entry(0) + 4, uint32_t(n.size()));
    append(n, a);
    while (n.size() % 4) n.push_back(0);
    append_be32(n, (0x20000 - 0x9234) | 2u);                      // Mixed
    append_be32(n, (0u << 30) | 4);                               // junk 4 x 0x100
    append_be32(n, (2u << 30) | (4u << 8) | 0xAB);                // fill 0xAB x 4
    append_be32(n, (1u << 30) | 3);                               // data 3 x 0x100
    n.insert(n.end(), mixed.begin(), mixed.begin() + 0x300);
    append_be32(n, (3u << 30) | 1);                               // repeat data x 1
    n.insert(n.end(), mixed.begin() + 0x300, mixed.end());
    append_be32(n, (0u << 30) | 0x3FFFFFFFu);                     // junk to the end of the gap
    put_be32(fst_entry(1) + 4, uint32_t(n.size()));
    append(n, b);
    put_be32(fst_entry(2) + 4, uint32_t(n.size()));
    put_be32(fst_entry(2) + 8, 0);
    append_be32(n, (0x1Cu << 2) | 3u);                            // JunkFile: 0x1C nulls
    append_be32(n, 0x5000);
    append_be32(n, (0xC0000 - 0x35000) | 1u);                     // AllBlockFilled
    put_be32(fst_entry(3) + 4, uint32_t(n.size()));
    append(n, c);
    append_be32(n, (size - 0xC3000) | 0u);                        // AllJunk to the end
    return {d, n};
}

static void check_disc(const fs::path &path, const Bytes &logical, const char *container) {
    NintendoDisc disc(path);
    CHECK(disc.size() == logical.size());
    CHECK(std::string(disc.container_name()) == container);
    CHECK(disc.game_id() == std::string(reinterpret_cast<const char *>(logical.data()), 6));
    const uint64_t probes[] = {0, 0x7F, 0x80, 0x1C, 0x7FFF, 0x8000, logical.size() / 2, logical.size() - 1};
    for (uint64_t at : probes) {
        const uint64_t n = std::min<uint64_t>(0x9001, logical.size() - at);
        Bytes got = disc.read(at, n);
        CHECK(std::equal(got.begin(), got.end(), logical.begin() + std::ptrdiff_t(at)));
    }
    CHECK(disc.crc32() == crc_of(logical));
    CHECK(throws([&] { disc.read(logical.size() - 1, 2); }));
}

// ---- Codecs / primitives ---------------------------------------------------
static void primitives() {
    const char *check = "123456789";
    CHECK(recomp_image::nintendo_crc32(0, reinterpret_cast<const unsigned char *>(check), 9) == 0xCBF43926u);
    unsigned char sha[20];
    recomp_image::nintendo_sha1(reinterpret_cast<const unsigned char *>("abc"), 3, sha);
    const unsigned char abc[20] = {0xa9, 0x99, 0x3e, 0x36, 0x47, 0x06, 0x81, 0x6a, 0xba, 0x3e,
                                   0x25, 0x71, 0x78, 0x50, 0xc2, 0x6c, 0x9c, 0xd0, 0xd8, 0x9d};
    CHECK(!std::memcmp(sha, abc, 20));
    Bytes long_input(1000000, 'a');
    recomp_image::nintendo_sha1(long_input.data(), long_input.size(), sha);
    const unsigned char million[20] = {0x34, 0xaa, 0x97, 0x3c, 0xd4, 0xc4, 0xda, 0xa4, 0xf6, 0x1e,
                                       0xeb, 0x2b, 0xdb, 0xad, 0x27, 0x31, 0x65, 0x34, 0x01, 0x6f};
    CHECK(!std::memcmp(sha, million, 20));

    // Published cross-implementation vector: ID "GALE", disc 0, offset 0x600000.
    const unsigned char gale[4] = {'G', 'A', 'L', 'E'};
    Bytes j = junk(gale, 0, 0x600000, 16);
    const unsigned char expect[8] = {0xE9, 0x47, 0x67, 0xBD, 0x41, 0x50, 0x4D, 0x5D};
    CHECK(!std::memcmp(j.data(), expect, 8));
    // Mid-sector reads, re-seeding at sector boundaries, explicit seeds.
    Bytes whole = junk(kId, 1, 0x8000 * 3, 0x10000);
    Bytes part = junk(kId, 1, 0x8000 * 3 + 0x7FF0, 0x20);
    CHECK(std::equal(part.begin(), part.end(), whole.begin() + 0x7FF0));
    uint32_t words[17];
    disc_seed_words(kId, 1, 4, words);
    NintendoJunk gen;
    gen.seed(words);
    gen.skip(0x123);
    Bytes seeded(0x7000);
    gen.fill(seeded.data(), seeded.size());
    CHECK(std::equal(seeded.begin(), seeded.end(), whole.begin() + 0x8000 + 0x123));

    // bzip2 through libbzip2's own encoder.
    Bytes plain = pattern(70000, 9);
    Bytes packed(plain.size() * 2 + 600);
    unsigned packed_size = unsigned(packed.size());
    CHECK(BZ2_bzBuffToBuffCompress(reinterpret_cast<char *>(packed.data()), &packed_size,
                                   reinterpret_cast<char *>(plain.data()), unsigned(plain.size()), 9, 0, 0) == BZ_OK);
    Bytes out(plain.size());
    recomp_image::nintendo_decode_bzip2(packed.data(), packed_size, out.data(), out.size());
    CHECK(out == plain);
    CHECK(throws([&] { recomp_image::nintendo_decode_bzip2(packed.data(), packed_size, out.data(), out.size() - 1); }));
    CHECK(throws([&] { recomp_image::nintendo_decode_bzip2(packed.data(), packed_size / 2, out.data(), out.size()); }));

    // LZMA2 stored chunks (dictionary reset, then continuation) and the end byte.
    Bytes l2;
    l2.push_back(1); l2.push_back(0x00); l2.push_back(0xFF);
    l2.insert(l2.end(), plain.begin(), plain.begin() + 0x100);
    l2.push_back(2); l2.push_back(0x00); l2.push_back(0x7F);
    l2.insert(l2.end(), plain.begin() + 0x100, plain.begin() + 0x180);
    l2.push_back(0);
    Bytes l2out(0x180);
    recomp_image::nintendo_decode_lzma2(16, l2.data(), l2.size(), l2out.data(), l2out.size());
    CHECK(std::equal(l2out.begin(), l2out.end(), plain.begin()));
    Bytes bad = l2;
    bad[0] = 2;  // continuation without a dictionary reset
    CHECK(throws([&] { recomp_image::nintendo_decode_lzma2(16, bad.data(), bad.size(), l2out.data(), l2out.size()); }));
    CHECK(throws([&] { recomp_image::nintendo_decode_lzma2(41, l2.data(), l2.size(), l2out.data(), l2out.size()); }));
    CHECK(throws([&] { recomp_image::nintendo_decode_lzma2(16, l2.data(), l2.size() - 1, l2out.data(), l2out.size()); }));
}

// Zstandard frame made of raw blocks (RFC 8878 sections 3.1.1, 3.1.1.2).
static Bytes zstd_raw_frame(const Bytes &data) {
    Bytes f = {0x28, 0xB5, 0x2F, 0xFD, 0xA0};
    f.resize(9);
    put_le32(f.data() + 5, uint32_t(data.size()));
    size_t pos = 0;
    do {
        const size_t take = std::min<size_t>(data.size() - pos, 0x20000);
        const bool last = pos + take == data.size();
        const uint32_t header = uint32_t(last) | (0u << 1) | uint32_t(take) << 3;
        f.push_back(uint8_t(header)); f.push_back(uint8_t(header >> 8)); f.push_back(uint8_t(header >> 16));
        f.insert(f.end(), data.begin() + std::ptrdiff_t(pos), data.begin() + std::ptrdiff_t(pos + take));
        pos += take;
    } while (pos < data.size());
    return f;
}

// ---- WIA / RVZ builder -----------------------------------------------------
struct Encoded { Bytes stored; bool compressed; uint32_t packed; };
using GroupEncoder = std::function<Encoded(const Bytes &plain, uint64_t disc_at)>;

static Bytes encode_method(uint32_t method, const Bytes &plain) {
    switch (method) {
    case 0: return plain;
    case 1: {  // PURGE: one segment per 0x100-aligned non-zero run, then SHA-1
        Bytes out;
        for (size_t at = 0; at < plain.size();) {
            const size_t end = std::min(at + 0x100, plain.size());
            if (std::all_of(plain.begin() + at, plain.begin() + end, [](unsigned char v) { return !v; })) { at = end; continue; }
            size_t stop = end;
            while (stop < plain.size()) {
                const size_t next = std::min(stop + 0x100, plain.size());
                if (std::all_of(plain.begin() + stop, plain.begin() + next, [](unsigned char v) { return !v; })) break;
                stop = next;
            }
            append_be32(out, uint32_t(at));
            append_be32(out, uint32_t(stop - at));
            out.insert(out.end(), plain.begin() + at, plain.begin() + stop);
            at = stop;
        }
        unsigned char digest[20];
        recomp_image::nintendo_sha1(out.data(), out.size(), digest);
        out.insert(out.end(), digest, digest + 20);
        return out;
    }
    case 2: {
        Bytes out(plain.size() + plain.size() / 50 + 1024);
        unsigned size = unsigned(out.size());
        if (BZ2_bzBuffToBuffCompress(reinterpret_cast<char *>(out.data()), &size,
                                     reinterpret_cast<char *>(const_cast<unsigned char *>(plain.data())),
                                     unsigned(plain.size()), 9, 0, 0) != BZ_OK)
            throw std::runtime_error("bzip2 encode failed");
        out.resize(size);
        return out;
    }
    case 4: {  // LZMA2 stored chunks
        Bytes out;
        for (size_t at = 0; at < plain.size();) {
            const size_t take = std::min<size_t>(plain.size() - at, 0x10000);
            out.push_back(at == 0 ? 1 : 2);
            out.push_back(uint8_t((take - 1) >> 8));
            out.push_back(uint8_t(take - 1));
            out.insert(out.end(), plain.begin() + at, plain.begin() + at + take);
            at += take;
        }
        out.push_back(0);
        return out;
    }
    case 5: return zstd_raw_frame(plain);
    }
    throw std::runtime_error("no test encoder");
}

// RVZ packing of one group: plain bytes, with [junk_from, junk_to) replaced by
// junk runs (one per sector, seeded from the disc seed of that sector).
static Bytes rvz_pack(const Bytes &plain, uint64_t disc_at, size_t junk_from, size_t junk_to) {
    Bytes out;
    auto raw = [&](size_t a, size_t b) {
        if (a >= b) return;
        append_be32(out, uint32_t(b - a));
        out.insert(out.end(), plain.begin() + a, plain.begin() + b);
    };
    raw(0, junk_from);
    for (size_t at = junk_from; at < junk_to;) {
        const uint64_t disc = disc_at + at;
        const size_t take = std::min<size_t>(junk_to - at, 0x8000 - disc % 0x8000);
        append_be32(out, 0x80000000u | uint32_t(take));
        uint32_t words[17];
        disc_seed_words(kId, 0, uint32_t(disc / 0x8000), words);
        for (uint32_t w : words) append_be32(out, w);
        at += take;
    }
    raw(junk_to, plain.size());
    return out;
}

struct WiaOptions {
    bool rvz = false;
    uint32_t method = 0, chunk = 0x200000, disc_type = 1;
    unsigned char props[7] = {};
    unsigned props_size = 0;
    bool split_raw = false;   // two raw entries with an uncovered hole
};

static Bytes build_wia(const WiaOptions &o, const Bytes &disc, const GroupEncoder &encode,
                       uint64_t *data_end = nullptr) {
    struct RawEntry { uint64_t offset, size; uint32_t group, count; };
    std::vector<RawEntry> raws;
    std::vector<std::pair<uint64_t, uint64_t>> spans;  // group disc ranges
    auto add_raw = [&](uint64_t offset, uint64_t size) {
        const uint64_t start = offset & ~uint64_t(0x7FFF), end = offset + size;
        const uint32_t first = uint32_t(spans.size());
        for (uint64_t at = start; at < end; at += o.chunk) spans.push_back({at, std::min<uint64_t>(at + o.chunk, end)});
        raws.push_back({offset, size, first, uint32_t(spans.size()) - first});
    };
    if (o.split_raw) {
        add_raw(0x80, 0x10000 - 0x80);
        add_raw(0x20000, disc.size() - 0x20000);
    } else {
        add_raw(0x80, disc.size() - 0x80);
    }
    Bytes data;
    Bytes group_table;
    for (auto &span : spans) {
        Bytes plain(disc.begin() + std::ptrdiff_t(span.first), disc.begin() + std::ptrdiff_t(span.second));
        const bool zero = std::all_of(plain.begin(), plain.end(), [](unsigned char v) { return !v; });
        Encoded e = zero ? Encoded{{}, false, 0} : encode(plain, span.first);
        while (data.size() % 4) data.push_back(0);
        const uint64_t at = data.size();
        append(data, e.stored);
        Bytes g(o.rvz ? 12 : 8, 0);
        put_be32(g.data(), uint32_t(at));  // patched below
        put_be32(g.data() + 4, uint32_t(e.stored.size()) | (o.rvz && e.compressed ? 0x80000000u : 0));
        if (o.rvz) put_be32(g.data() + 8, e.packed);
        append(group_table, g);
    }
    Bytes raw_table;
    for (auto &r : raws) {
        Bytes e(0x18, 0);
        put_be64(e.data(), r.offset);
        put_be64(e.data() + 8, r.size);
        put_be32(e.data() + 0x10, r.group);
        put_be32(e.data() + 0x14, r.count);
        append(raw_table, e);
    }
    const Bytes raw_stored = encode_method(o.method, raw_table);
    // Layout: head, disc struct, raw table, group data, group table.
    const uint64_t disc_at = 0x48, raw_at = disc_at + 0xDC;
    const uint64_t data_at = (raw_at + raw_stored.size() + 3) & ~uint64_t(3);
    const size_t entry = o.rvz ? 12 : 8;
    for (size_t i = 0; i < spans.size(); ++i) {
        unsigned char *g = group_table.data() + i * entry;
        const uint64_t local = uint64_t(g[0]) << 24 | uint64_t(g[1]) << 16 | uint64_t(g[2]) << 8 | g[3];
        put_be32(g, uint32_t((data_at + local) / 4));
    }
    const Bytes group_stored = encode_method(o.method, group_table);
    Bytes file(data_at, 0);
    append(file, data);
    if (data_end) *data_end = file.size();
    while (file.size() % 4) file.push_back(0);
    const uint64_t group_at = file.size();
    append(file, group_stored);
    Bytes d(0xDC, 0);
    put_be32(d.data(), o.disc_type);
    put_be32(d.data() + 4, o.method);
    put_be32(d.data() + 8, 9);
    put_be32(d.data() + 0x0C, o.chunk);
    std::memcpy(d.data() + 0x10, disc.data(), 0x80);
    put_be32(d.data() + 0xB4, uint32_t(raws.size()));
    put_be64(d.data() + 0xB8, raw_at);
    put_be32(d.data() + 0xC0, uint32_t(raw_stored.size()));
    put_be32(d.data() + 0xC4, uint32_t(spans.size()));
    put_be64(d.data() + 0xC8, group_at);
    put_be32(d.data() + 0xD0, uint32_t(group_stored.size()));
    d[0xD4] = uint8_t(o.props_size);
    std::memcpy(d.data() + 0xD5, o.props, 7);
    std::copy(d.begin(), d.end(), file.begin() + std::ptrdiff_t(disc_at));
    std::copy(raw_stored.begin(), raw_stored.end(), file.begin() + std::ptrdiff_t(raw_at));
    unsigned char *h = file.data();
    std::memcpy(h, o.rvz ? "RVZ\x01" : "WIA\x01", 4);
    put_be32(h + 4, 0x01000000u);
    put_be32(h + 8, o.rvz ? 0x00030000u : 0x00090000u);
    put_be32(h + 0x0C, 0xDC);
    recomp_image::nintendo_sha1(d.data(), d.size(), h + 0x10);
    put_be64(h + 0x24, disc.size());
    put_be64(h + 0x2C, file.size());
    recomp_image::nintendo_sha1(h, 0x34, h + 0x34);
    return file;
}

static Bytes small_disc() {
    // 4.5 MiB plain GameCube-shaped image: header, data, zeros, padding.
    Bytes d(0x480000, 0);
    disc_header(d, 0x4000, 0x0C);
    d[0x4000] = 1;
    put_be32(d.data() + 0x4008, 1);
    Bytes p = pattern(0x100000, 11);
    std::copy(p.begin(), p.end(), d.begin() + 0x10000);
    Bytes j = junk(kId, 0, 0x210000, 0x1F0000);
    std::copy(j.begin(), j.end(), d.begin() + 0x210000);
    Bytes q = pattern(0x80000, 12);
    std::copy(q.begin(), q.end(), d.begin() + 0x400000);
    return d;
}

static void wia_rvz(const fs::path &root) {
    const Bytes disc = small_disc();
    write_file(root / "small.gcm", disc);
    check_disc(root / "small.gcm", disc, "gcm");
    auto plain = [](uint32_t method) {
        return [method](const Bytes &p, uint64_t) { return Encoded{encode_method(method, p), method != 0, 0}; };
    };
    for (uint32_t method : {0u, 1u, 2u, 4u}) {
        WiaOptions o;
        o.method = method;
        if (method == 4) { o.props[0] = 16; o.props_size = 1; }
        const fs::path path = root / ("wia-" + std::to_string(method) + ".wia");
        write_file(path, build_wia(o, disc, plain(method)));
        check_disc(path, disc, "wia");
        CHECK(NintendoDisc(path).compression() == method);
    }
    {  // Uncovered disc range between two raw entries reads as zero.
        Bytes holed = disc;
        std::fill(holed.begin() + 0x10000, holed.begin() + 0x20000, 0);
        WiaOptions o;
        o.split_raw = true;
        write_file(root / "split.wia", build_wia(o, holed, plain(0)));
        check_disc(root / "split.wia", holed, "wia");
    }
    // RVZ: none / zstd / bzip2 / LZMA2, packed junk in the padding region,
    // uncompressed groups (MSB clear) mixed with compressed ones, small chunks.
    for (uint32_t method : {0u, 5u, 2u, 4u}) {
        for (uint32_t chunk : {0x200000u, 0x20000u}) {
            WiaOptions o;
            o.rvz = true;
            o.method = method;
            o.chunk = chunk;
            if (method == 4) { o.props[0] = 16; o.props_size = 1; }
            unsigned counter = 0;
            auto encode = [&](const Bytes &p, uint64_t at) {
                const uint64_t lo = std::max<uint64_t>(at, 0x210000), hi = std::min<uint64_t>(at + p.size(), 0x400000);
                Bytes body = p;
                uint32_t packed = 0;
                if (lo < hi) {
                    body = rvz_pack(p, at, size_t(lo - at), size_t(hi - at));
                    packed = uint32_t(body.size());
                }
                const bool compress = method != 0 && (counter++ % 3) != 1;
                return Encoded{compress ? encode_method(method, body) : body, compress, packed};
            };
            const fs::path path = root / ("rvz-" + std::to_string(method) + "-" + std::to_string(chunk) + ".rvz");
            write_file(path, build_wia(o, disc, encode));
            check_disc(path, disc, "rvz");
        }
    }

    // Malformed WIA/RVZ inputs fail loudly.
    WiaOptions o;
    Bytes good = build_wia(o, disc, plain(0));
    auto expect_error = [&](Bytes bytes, const char *name, const char *needle) {
        write_file(root / name, bytes);
        const std::string message = error_of([&] { NintendoDisc d(root / name); d.crc32(); });
        if (message.find(needle) == std::string::npos) std::printf("  %s -> '%s'\n", name, message.c_str());
        CHECK(message.find(needle) != std::string::npos);
    };
    Bytes b = good; b[0x30] ^= 1;
    expect_error(b, "bad-head.wia", "file header hash");
    b = good; b[0x48 + 0x20] ^= 1;
    expect_error(b, "bad-disc.wia", "disc structure hash");
    b = good; b.push_back(0);
    expect_error(b, "bad-size.wia", "file size");
    WiaOptions wii = o;
    wii.disc_type = 2;
    expect_error(build_wia(wii, disc, plain(0)), "wii.wia", "Wii");
    WiaOptions purge = o;
    purge.method = 1;
    uint64_t data_end = 0;
    b = build_wia(purge, disc, plain(1), &data_end);
    b[data_end - 1] ^= 1;   // last group's purge hash
    expect_error(b, "bad-purge.wia", "purge data hash");
    WiaOptions rvz_purge = o;
    rvz_purge.rvz = true;
    rvz_purge.method = 1;
    expect_error(build_wia(rvz_purge, disc, plain(1)), "purge.rvz", "compression method");
    WiaOptions bad_chunk = o;
    bad_chunk.chunk = 0x100000;
    expect_error(build_wia(bad_chunk, disc, plain(0)), "chunk.wia", "chunk size");
}

// ---- GameCube CISO / PSP CISO routing --------------------------------------
static void ciso(const fs::path &root) {
    const uint32_t block = 0x10000;
    const uint64_t size = NintendoDisc::kGameCubeDiscSize;
    const uint64_t last = (size + block - 1) / block - 1;
    Bytes head(0x8000, 0);
    std::memcpy(head.data(), "CISO", 4);
    put_le32(head.data() + 4, block);
    head[8 + 0] = 1;
    head[8 + 5] = 1;
    head[8 + last] = 1;
    Bytes b0(block, 0);
    disc_header(b0, 0x4000, 0x0C);
    Bytes b5 = pattern(block, 21);
    Bytes bl = pattern(size_t(size - last * block), 22);
    Bytes file = head;
    append(file, b0); append(file, b5); append(file, bl);
    write_file(root / "disc.ciso", file);
    CHECK(NintendoDisc::probe(root / "disc.ciso"));
    CHECK(!recomp_image::CompressedIso::probe(root / "disc.ciso"));
    CHECK(throws([&] { recomp_image::IsoImage image(root / "disc.ciso"); }));
    NintendoDisc disc(root / "disc.ciso");
    CHECK(disc.size() == size);
    CHECK(std::string(disc.container_name()) == "gamecube-ciso");
    CHECK(disc.read(0, block) == b0);
    CHECK(disc.read(5ull * block, block) == b5);
    CHECK(disc.read(last * block, bl.size()) == bl);
    Bytes gap = disc.read(6ull * block - 16, 32);
    CHECK(std::equal(gap.begin(), gap.begin() + 16, b5.end() - 16));
    CHECK(std::all_of(gap.begin() + 16, gap.end(), [](unsigned char v) { return !v; }));
    CHECK(disc.read(1234567890, 64) == Bytes(64, 0));

    Bytes bad = file; bad[8 + 7] = 2;
    write_file(root / "badmap.ciso", bad);
    CHECK(error_of([&] { NintendoDisc d(root / "badmap.ciso"); }).find("block map") != std::string::npos);
    bad = file; bad.resize(file.size() - 1);
    write_file(root / "short.ciso", bad);
    CHECK(error_of([&] { NintendoDisc d(root / "short.ciso"); }).find("truncated") != std::string::npos);
    bad = file; put_le32(bad.data() + 4, 0x8000);  // map cannot cover the disc
    write_file(root / "tiny.ciso", bad);
    CHECK(throws([&] { NintendoDisc d(root / "tiny.ciso"); }));

    // PSP CISO v1 (header size 0x18 and legacy 0) still routes to CompressedIso.
    for (uint32_t header_size : {0x18u, 0u}) {
        Bytes psp(0x18 + 12, 0);
        std::memcpy(psp.data(), "CISO", 4);
        put_le32(psp.data() + 4, header_size);
        put_le64(psp.data() + 8, 4096);
        put_le32(psp.data() + 16, 2048);
        psp[20] = 1;
        put_le32(psp.data() + 0x18, 0x80000000u | 0x24);
        put_le32(psp.data() + 0x1C, 0x80000000u | (0x24 + 2048));
        put_le32(psp.data() + 0x20, 0x24 + 4096);
        Bytes logical = pattern(4096, 23);
        append(psp, logical);
        const fs::path path = root / ("psp-" + std::to_string(header_size) + ".cso");
        write_file(path, psp);
        CHECK(recomp_image::CompressedIso::probe(path));
        CHECK(!NintendoDisc::probe(path));
        recomp_image::IsoImage image(path);
        CHECK(image.compressed());
        Bytes got(4096);
        image.read_into(0, got.data(), got.size());
        CHECK(got == logical);
        recomp_image::ImageReader reader;
        CHECK(reader.Open(path.string()));
        CHECK(std::string(reader.GetContainerName()) == "ciso");
    }
}

// ---- GCZ -------------------------------------------------------------------
static uint32_t adler(const Bytes &b) {
    uint32_t a = 1, s = 0;
    for (unsigned char v : b) { a = (a + v) % 65521; s = (s + a) % 65521; }
    return s << 16 | a;
}
static Bytes zlib_stored(const Bytes &data) {
    Bytes out = {0x78, 0x01};
    size_t at = 0;
    do {
        const size_t take = std::min<size_t>(data.size() - at, 0xFFFF);
        out.push_back(at + take == data.size() ? 1 : 0);
        out.push_back(uint8_t(take)); out.push_back(uint8_t(take >> 8));
        out.push_back(uint8_t(~take)); out.push_back(uint8_t(~take >> 8));
        out.insert(out.end(), data.begin() + at, data.begin() + at + take);
        at += take;
    } while (at < data.size());
    const uint32_t a = adler(data);
    for (int i = 3; i >= 0; --i) out.push_back(uint8_t(a >> (8 * i)));
    return out;
}
static Bytes build_gcz(const Bytes &disc, uint32_t block, bool pad_last) {
    const uint32_t blocks = uint32_t((disc.size() + block - 1) / block);
    Bytes data, pointers, hashes;
    for (uint32_t i = 0; i < blocks; ++i) {
        const size_t at = size_t(i) * block, n = std::min<size_t>(block, disc.size() - at);
        Bytes plain(disc.begin() + at, disc.begin() + at + n);
        if (pad_last) plain.resize(block, 0);
        const bool stored = i % 2 == 1;
        Bytes s = stored ? plain : zlib_stored(plain);
        Bytes p(8);
        put_le64(p.data(), data.size() | (stored ? 1ull << 63 : 0));
        append(pointers, p);
        Bytes h(4);
        put_le32(h.data(), adler(s));
        append(hashes, h);
        append(data, s);
    }
    Bytes f(32, 0);
    put_le32(f.data(), 0xB10BC001u);
    put_le64(f.data() + 8, data.size());
    put_le64(f.data() + 16, disc.size());
    put_le32(f.data() + 24, block);
    put_le32(f.data() + 28, blocks);
    append(f, pointers); append(f, hashes); append(f, data);
    return f;
}

static void gcz(const fs::path &root) {
    Bytes disc = small_disc();
    disc.resize(disc.size() - 0x1234);  // short final block
    write_file(root / "disc.gcz", build_gcz(disc, 0x4000, false));
    check_disc(root / "disc.gcz", disc, "gcz");
    write_file(root / "padded.gcz", build_gcz(disc, 0x4000, true));
    check_disc(root / "padded.gcz", disc, "gcz");
    Bytes bad = build_gcz(disc, 0x4000, false);
    bad[bad.size() - 100] ^= 1;
    write_file(root / "bad.gcz", bad);
    CHECK(error_of([&] { NintendoDisc d(root / "bad.gcz"); d.crc32(); }).find("checksum") != std::string::npos);
    bad = build_gcz(disc, 0x4000, false);
    put_le32(bad.data() + 28, 3);
    write_file(root / "count.gcz", bad);
    CHECK(throws([&] { NintendoDisc d(root / "count.gcz"); }));
}

// ---- NKit ------------------------------------------------------------------
static void nkit(const fs::path &root) {
    Synth s = synthetic_nkit();
    write_file(root / "game.nkit.iso", s.nkit);
    {
        NintendoDisc disc(root / "game.nkit.iso");
        CHECK(disc.nkit());
        CHECK(!disc.restore_verified());   // opening does not read the whole disc
        CHECK(disc.nkit_crc32() == crc_of(s.original));
        CHECK(disc.size() == s.original.size());
        CHECK(disc.read(0, 0x440) == Bytes(s.original.begin(), s.original.begin() + 0x440));
        CHECK(!disc.restore_verified());
        // One sequential pass (overlapping the header read) verifies.
        Bytes all;
        for (uint64_t at = 0; at < disc.size(); at += 0x3000) {
            Bytes part = disc.read(at, std::min<uint64_t>(0x3000, disc.size() - at));
            append(all, part);
        }
        CHECK(disc.restore_verified());
        CHECK(all == s.original);
        if (all != s.original)
            for (size_t i = 0; i < all.size() && i < s.original.size(); ++i)
                if (all[i] != s.original[i]) { std::printf("  first NKit difference at 0x%zx\n", i); break; }
        CHECK(std::string(disc.container_name()) == "nkit-iso");
    }
    {   // Out-of-order reads neither count nor break the span from offset 0.
        NintendoDisc disc(root / "game.nkit.iso");
        disc.read(0x80000, 0x100);
        disc.read(0, 0x100);
        CHECK(!disc.restore_verified());
        disc.read(0xC0000, disc.size() - 0xC0000);
        CHECK(!disc.restore_verified());
        disc.read(0x100, 0xC0000 - 0x100);
        CHECK(!disc.restore_verified());   // span ends at 0xC0000
        disc.read(0xBFF00, disc.size() - 0xBFF00);
        CHECK(disc.restore_verified());
        NintendoDisc explicit_check(root / "game.nkit.iso");
        explicit_check.read(0x80000, 0x100);
        explicit_check.verify_restore();
        CHECK(explicit_check.restore_verified());
    }
    // Verification stamps: a verified restore is recorded, the next open of
    // the unchanged file starts verified, and a changed file verifies again.
    const fs::path cache = root / "verify-cache";
    fs::remove_all(cache);
    NintendoDisc::Options options;
    options.verification_cache = cache;
    {
        NintendoDisc first(root / "game.nkit.iso", options);
        CHECK(!first.nkit_verified_by_stamp() && !first.restore_verified());
        NintendoDisc not_yet(root / "game.nkit.iso", options);
        CHECK(!not_yet.restore_verified());  // nothing recorded before a check
        first.verify_restore();
        NintendoDisc second(root / "game.nkit.iso", options);
        CHECK(second.nkit_verified_by_stamp() && second.restore_verified());
        CHECK(second.read(0, second.size()) == s.original);
        NintendoDisc unstamped(root / "game.nkit.iso");
        CHECK(!unstamped.nkit_verified_by_stamp() && !unstamped.restore_verified());
    }
    {
        Bytes changed = s.nkit;
        changed[changed.size() - 8] ^= 0x40;  // inside c.bin
        write_file(root / "game.nkit.iso", changed);
        fs::last_write_time(root / "game.nkit.iso", fs::last_write_time(root / "game.nkit.iso") + std::chrono::seconds(5));
        NintendoDisc d(root / "game.nkit.iso", options);
        CHECK(!d.restore_verified());
        CHECK(error_of([&] { d.verify_restore(); }).find("does not match the original") != std::string::npos);
        CHECK(error_of([&] { d.read(0, 16); }).find("does not match the original") != std::string::npos);
        write_file(root / "game.nkit.iso", s.nkit);
        fs::last_write_time(root / "game.nkit.iso", fs::last_write_time(root / "game.nkit.iso") + std::chrono::seconds(10));
        NintendoDisc again(root / "game.nkit.iso", options);
        CHECK(!again.nkit_verified_by_stamp());
        CHECK(again.crc32() == crc_of(s.original));  // a full read also verifies
        recomp_image::ImageReader stamped;
        stamped.SetVerificationCache(cache.string());
        CHECK(stamped.Open((root / "game.nkit.iso").string()));
        CHECK(stamped.GetNintendoDisc() && stamped.GetNintendoDisc()->nkit_verified_by_stamp());
        // ImageReader probes sector 16 at Open; a later full read still verifies.
        recomp_image::ImageReader fresh;
        CHECK(fresh.Open((root / "game.nkit.iso").string()));
        CHECK(fresh.GetNintendoDisc() && !fresh.GetNintendoDisc()->restore_verified());
        Bytes whole(size_t(fresh.GetByteSize()));
        CHECK(fresh.ReadBytes(0, whole.data(), whole.size()));
        CHECK(whole == s.original && fresh.GetNintendoDisc()->restore_verified());
    }
    // NKit inside GCZ restores the same disc.
    write_file(root / "game.nkit.gcz", build_gcz(s.nkit, 0x8000, false));
    check_disc(root / "game.nkit.gcz", s.original, "nkit-gcz");
    // A wrong recorded CRC32 fails at the end of a sequential pass and in
    // verify_restore(); an unknown version or broken layout fails at open.
    Bytes bad = s.nkit;
    bad[0x20B] ^= 1;
    write_file(root / "badcrc.nkit.iso", bad);
    {
        NintendoDisc d(root / "badcrc.nkit.iso");
        CHECK(error_of([&] { d.verify_restore(); }).find("does not match the original") != std::string::npos);
        NintendoDisc e(root / "badcrc.nkit.iso");
        CHECK(error_of([&] { e.read(0, e.size()); }).find("does not match the original") != std::string::npos);
        CHECK(throws([&] { e.read(0, 1); }));
    }
    bad = s.nkit;
    bad[0x207] = '2';
    write_file(root / "v2.nkit.iso", bad);
    CHECK(error_of([&] { NintendoDisc d(root / "v2.nkit.iso"); }).find("version") != std::string::npos);
    bad = s.nkit;
    bad[bad.size() - 2] ^= 0x40;  // shorten the final padding record
    write_file(root / "badgap.nkit.iso", bad);
    CHECK(throws([&] { NintendoDisc d(root / "badgap.nkit.iso"); d.verify_restore(); }));
}

// ---- ImageReader / C API ---------------------------------------------------
static void reader(const fs::path &root) {
    const Bytes disc = small_disc();
    recomp_image::ImageReader plain, wia;
    CHECK(plain.Open((root / "small.gcm").string()));
    CHECK(wia.Open((root / "wia-2.wia").string()));
    CHECK(std::string(plain.GetContainerName()) == "gcm");
    CHECK(std::string(wia.GetContainerName()) == "wia");
    CHECK(wia.GetSectorCount() == disc.size() / 2048);
    CHECK(wia.GetByteSize() == disc.size());
    CHECK(wia.GetNintendoDisc() && wia.GetNintendoDisc()->game_id() == "GTSE01");
    uint8_t sector[2048];
    CHECK(wia.ReadSector(0x210, sector));
    CHECK(std::equal(sector, sector + 2048, disc.begin() + 0x210 * 2048));
    uint8_t raw[2352];
    CHECK(!wia.ReadRawSector(0, raw));
    Bytes bytes(5000);
    CHECK(wia.ReadBytes(0x20FFF0, bytes.data(), bytes.size()));
    CHECK(std::equal(bytes.begin(), bytes.end(), disc.begin() + 0x20FFF0));
    CHECK(!wia.ReadBytes(disc.size() - 10, bytes.data(), 11));
    uint8_t a[32], b[32];
    CHECK(plain.Identity(a) && wia.Identity(b) && !std::memcmp(a, b, 32));

    char error[200] = {};
    recomp_image_handle *h = recomp_image_open_ex((root / "rvz-5-131072.rvz").string().c_str(), error, sizeof(error));
    CHECK(h != nullptr);
    if (h) {
        CHECK(recomp_image_byte_size(h) == disc.size());
        CHECK(std::string(recomp_image_container(h)) == "rvz");
        CHECK(recomp_image_read_bytes(h, 0x3FFF00, bytes.data(), 0x200));
        CHECK(std::equal(bytes.begin(), bytes.begin() + 0x200, disc.begin() + 0x3FFF00));
        uint8_t user[2048];
        CHECK(recomp_image_read(h, 5, RECOMP_IMAGE_USER_2048, user, sizeof(user)));
        CHECK(std::equal(user, user + 2048, disc.begin() + 5 * 2048));
        recomp_image_close(h);
    }
    recomp_image_handle *nk = recomp_image_open_ex((root / "badcrc.nkit.iso").string().c_str(), error, sizeof(error));
    CHECK(nk != nullptr);
    CHECK(nk && !recomp_image_restore_verified(nk));
    CHECK(nk && !recomp_image_verify(nk, error, sizeof(error)));
    CHECK(std::string(error).find("does not match the original") != std::string::npos);
    recomp_image_close(nk);
    nk = recomp_image_open_ex((root / "game.nkit.iso").string().c_str(), error, sizeof(error));
    CHECK(nk && recomp_image_verify(nk, error, sizeof(error)) && recomp_image_restore_verified(nk));
    recomp_image_close(nk);
    CHECK(!recomp_image_open_ex((root / "v2.nkit.iso").string().c_str(), error, sizeof(error)));
    CHECK(std::string(error).find("version") != std::string::npos);
    CHECK(recomp_image_verify(nullptr, error, sizeof(error)) == 0);
    CHECK(!recomp_image_open_ex(nullptr, error, sizeof(error)));
    CHECK(std::string(recomp_image_container(nullptr)).empty());
    CHECK(recomp_image_byte_size(nullptr) == 0);
    CHECK(!recomp_image_read_bytes(nullptr, 0, bytes.data(), 1));

    // A cooked non-Nintendo ISO keeps its previous mount and gains byte reads.
    Bytes iso = pattern(2048 * 20, 31);
    write_file(root / "plain.iso", iso);
    recomp_image::ImageReader other;
    CHECK(other.Open((root / "plain.iso").string()));
    CHECK(!other.GetNintendoDisc());
    CHECK(std::string(other.GetContainerName()) == "iso");
    CHECK(other.GetByteSize() == iso.size());
    CHECK(other.ReadBytes(3000, bytes.data(), 4000));
    CHECK(std::equal(bytes.begin(), bytes.begin() + 4000, iso.begin() + 3000));
}

int main() {
    const fs::path root = fs::current_path();
    primitives();
    ciso(root);
    gcz(root);
    wia_rvz(root);
    nkit(root);
    reader(root);
    if (g_failures) {
        std::printf("%d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("nintendo_disc: all checks passed\n");
    return 0;
}
