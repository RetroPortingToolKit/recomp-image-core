// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Matthew Stanley
// Wii and Wii U disc formats: AES-128-CBC, Wii partition encryption and the
// WIA/RVZ bit-exact rebuild (hash exceptions included), Wii in plain/CISO/
// GCZ/WBFS containers, the runtime key contract, WUD/WUX containers and the
// Wii U decrypted view, and ImageReader/C API mounting. Every fixture is
// synthetic and generated here; every key is a synthetic test pattern, not a
// console key. The partition hash tree and encryption below are written
// independently of the library's so the rebuild is checked against a second
// implementation.
#include "recomp_image/image.h"
#include "../src/host_path.hpp"
#include "recomp_image/image_reader.hpp"
#include "recomp_image/nintendo_disc.hpp"
#include "recomp_image/wiiu_disc.hpp"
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
using recomp_image::NintendoAes128;
using recomp_image::NintendoDisc;
using recomp_image::NintendoKeys;
using recomp_image::WiiUDisc;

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
static bool contains(const std::string &s, const char *part) { return s.find(part) != std::string::npos; }

static void put_be16(unsigned char *p, uint32_t v) { p[0] = uint8_t(v >> 8); p[1] = uint8_t(v); }
static void put_be32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = uint8_t(v >> (24 - 8 * i)); }
static void put_be64(unsigned char *p, uint64_t v) { put_be32(p, uint32_t(v >> 32)); put_be32(p + 4, uint32_t(v)); }
static void put_le32(unsigned char *p, uint32_t v) { for (int i = 0; i < 4; ++i) p[i] = uint8_t(v >> (8 * i)); }
static void put_le64(unsigned char *p, uint64_t v) { put_le32(p, uint32_t(v)); put_le32(p + 4, uint32_t(v >> 32)); }
static void append_be16(Bytes &b, uint32_t v) { size_t n = b.size(); b.resize(n + 2); put_be16(b.data() + n, v); }
static void append_be32(Bytes &b, uint32_t v) { size_t n = b.size(); b.resize(n + 4); put_be32(b.data() + n, v); }
static void append(Bytes &b, const Bytes &x) { b.insert(b.end(), x.begin(), x.end()); }
static void write_file(const fs::path &path, const Bytes &bytes) {
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    out.write(reinterpret_cast<const char *>(bytes.data()), std::streamsize(bytes.size()));
}
static Bytes hex(const char *text) {
    Bytes out;
    for (size_t i = 0; text[i] && text[i + 1]; i += 2) out.push_back(uint8_t(std::stoul(std::string(text + i, 2), nullptr, 16)));
    return out;
}
static Bytes pattern(size_t n, unsigned seed) {
    Bytes b(n);
    uint32_t x = 0x9E3779B9u * (seed + 1);
    for (size_t i = 0; i < n; ++i) { x ^= x << 13; x ^= x >> 17; x ^= x << 5; b[i] = uint8_t(x); }
    return b;
}
static void sha1(const unsigned char *p, size_t n, unsigned char out[20]) { recomp_image::nintendo_sha1(p, n, out); }
// Synthetic key patterns for tests only.
static void synthetic_key(unsigned char out[16], unsigned seed) {
    for (int i = 0; i < 16; ++i) out[i] = uint8_t(seed * 0x3B + i * 0x11 + 0x5A);
}

// ---- AES ---------------------------------------------------------------------
static void aes() {
    // FIPS-197 appendix C.1 and SP 800-38A F.2.1/F.2.2 (CBC-AES128): public
    // standard test vectors.
    const Bytes k1 = hex("000102030405060708090a0b0c0d0e0f");
    const Bytes p1 = hex("00112233445566778899aabbccddeeff");
    const Bytes c1 = hex("69c4e0d86a7b0430d8cdb78070b4c55a");
    const Bytes k2 = hex("2b7e151628aed2a6abf7158809cf4f3c");
    const Bytes iv = hex("000102030405060708090a0b0c0d0e0f");
    const Bytes p2 = hex("6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e51"
                         "30c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710");
    const Bytes c2 = hex("7649abac8119b246cee98e9b12e9197d5086cb9b507219ee95db113a917678b2"
                         "73bed6b8e3c1743b7116e69e222295163ff1caa1681fac09120eca307586e1a7");
    for (auto impl : {NintendoAes128::Implementation::Portable, NintendoAes128::Implementation::Automatic}) {
        NintendoAes128 a(k1.data(), impl);
        unsigned char out[16];
        a.encrypt_block(p1.data(), out);
        CHECK(!std::memcmp(out, c1.data(), 16));
        a.decrypt_block(c1.data(), out);
        CHECK(!std::memcmp(out, p1.data(), 16));
        NintendoAes128 b(k2.data(), impl);
        Bytes enc(p2.size()), dec(p2.size());
        b.cbc_encrypt(iv.data(), p2.data(), enc.data(), enc.size());
        CHECK(enc == c2);
        b.cbc_decrypt(iv.data(), c2.data(), dec.data(), dec.size());
        CHECK(dec == p2);
        Bytes inplace = c2;
        b.cbc_decrypt(iv.data(), inplace.data(), inplace.data(), inplace.size());
        CHECK(inplace == p2);
        CHECK(throws([&] { b.cbc_encrypt(iv.data(), p2.data(), enc.data(), 15); }));
        if (impl == NintendoAes128::Implementation::Portable) CHECK(!a.hardware());
    }
    // Both paths agree on a large buffer (the decrypt path runs 4 blocks at a time).
    unsigned char key[16];
    synthetic_key(key, 1);
    const Bytes data = pattern(0x8000 + 48, 3);
    NintendoAes128 portable(key, NintendoAes128::Implementation::Portable), automatic(key);
    Bytes e1(data.size()), e2(data.size()), d1(data.size()), d2(data.size());
    portable.cbc_encrypt(iv.data(), data.data(), e1.data(), e1.size());
    automatic.cbc_encrypt(iv.data(), data.data(), e2.data(), e2.size());
    CHECK(e1 == e2);
    portable.cbc_decrypt(iv.data(), e1.data(), d1.data(), d1.size());
    automatic.cbc_decrypt(iv.data(), e1.data(), d2.data(), d2.size());
    CHECK(d1 == data && d2 == data);
    std::printf("aes: hardware path %s\n", NintendoAes128::hardware_available() ? "available and tested" : "not available");
}

// ---- Synthetic Wii disc ------------------------------------------------------
constexpr uint64_t kCluster = 0x8000, kData = 0x7C00;
constexpr uint64_t kPart = 0x50000, kDataStart = 0x70000, kClusters = 70;
constexpr uint64_t kWiiSize = 0x300000;
constexpr uint64_t kJunkFrom = 20, kJunkTo = 24;   // clusters of junk-like user data
static const unsigned char kTitleId[8] = {0x00, 0x01, 0x00, 0x00, 'R', 'T', 'S', 'E'};

struct Corruption { uint64_t cluster; uint32_t offset; unsigned char value; };
struct WiiSynth {
    Bytes image, user;
    unsigned char title_key[16], common[16];
    std::vector<Corruption> corruption;
};

static void junk_words(uint64_t window, uint32_t out[17]) {
    for (int i = 0; i < 17; ++i) out[i] = uint32_t(0x01234567u * (window + 3) + 0x89ABCDEFu * uint32_t(i + 1));
}
// User data that RVZ can store as junk runs: each 0x8000-byte window of the
// partition data offset space comes from its own seed.
static Bytes partition_junk(uint64_t from, uint64_t to) {
    Bytes out;
    recomp_image::NintendoJunk j;
    for (uint64_t at = from; at < to;) {
        const uint64_t window = at / 0x8000;
        uint32_t words[17];
        junk_words(window, words);
        j.seed(words);
        j.skip(at % 0x8000);
        const uint64_t take = std::min<uint64_t>(to - at, 0x8000 - at % 0x8000);
        const size_t n = out.size();
        out.resize(n + size_t(take));
        j.fill(out.data() + n, size_t(take));
        at += take;
    }
    return out;
}

// Independent hash tree + encryption of the whole partition.
static void encrypt_partition(const WiiSynth &s, Bytes &image) {
    NintendoAes128 aes(s.title_key);
    const uint64_t groups = (kClusters + 63) / 64;
    for (uint64_t g = 0; g < groups; ++g) {
        std::vector<Bytes> h0(64, Bytes(0x26C, 0));
        Bytes h1all(64 * 20), h2(8 * 20);
        for (uint64_t c = 0; c < 64; ++c) {
            const uint64_t cl = g * 64 + c;
            Bytes data(kData, 0);
            if (cl < kClusters) std::copy(s.user.begin() + std::ptrdiff_t(cl * kData), s.user.begin() + std::ptrdiff_t((cl + 1) * kData), data.begin());
            for (int b = 0; b < 31; ++b) sha1(data.data() + b * 0x400, 0x400, h0[c].data() + b * 20);
            sha1(h0[c].data(), 0x26C, h1all.data() + c * 20);
        }
        for (int sg = 0; sg < 8; ++sg) sha1(h1all.data() + sg * 160, 160, h2.data() + sg * 20);
        for (uint64_t c = 0; c < 64; ++c) {
            const uint64_t cl = g * 64 + c;
            if (cl >= kClusters) break;
            Bytes hb(0x400, 0);
            std::copy(h0[c].begin(), h0[c].end(), hb.begin());
            std::copy(h1all.begin() + std::ptrdiff_t((c / 8) * 160), h1all.begin() + std::ptrdiff_t((c / 8) * 160 + 160), hb.begin() + 0x280);
            std::copy(h2.begin(), h2.end(), hb.begin() + 0x340);
            for (const Corruption &k : s.corruption)
                if (k.cluster == cl) hb[k.offset] = k.value;
            unsigned char *out = image.data() + kDataStart + cl * kCluster;
            const unsigned char zero[16] = {};
            aes.cbc_encrypt(zero, hb.data(), out, 0x400);
            aes.cbc_encrypt(out + 0x3D0, s.user.data() + cl * kData, out + 0x400, kData);
        }
    }
}

static WiiSynth wii_synth(bool exceptions = false) {
    WiiSynth s;
    synthetic_key(s.common, 7);
    synthetic_key(s.title_key, 9);
    s.image.assign(kWiiSize, 0);
    Bytes &d = s.image;
    std::memcpy(d.data(), "RTSE01", 6);
    put_be32(d.data() + 0x18, 0x5D1C9EA3u);
    std::memcpy(d.data() + 0x20, "Synthetic Wii", 13);
    put_be32(d.data() + 0x40000, 1);
    put_be32(d.data() + 0x40004, 0x40020 >> 2);
    put_be32(d.data() + 0x40020, uint32_t(kPart >> 2));
    put_be32(d.data() + 0x40024, 0);
    // Ticket: title key encrypted with the synthetic common key.
    unsigned char *t = d.data() + kPart;
    put_be32(t, 0x00010001);
    std::memcpy(t + 0x1DC, kTitleId, 8);
    t[0x1F1] = 0;
    {
        NintendoAes128 common(s.common);
        unsigned char iv[16] = {};
        std::memcpy(iv, kTitleId, 8);
        common.cbc_encrypt(iv, s.title_key, t + 0x1BF, 16);
    }
    put_be32(t + 0x2A4, 0x208);
    put_be32(t + 0x2A8, 0x2C0 >> 2);
    put_be32(t + 0x2B4, 0x8000 >> 2);
    put_be32(t + 0x2B8, uint32_t((kDataStart - kPart) >> 2));
    put_be32(t + 0x2BC, uint32_t((kClusters * kCluster) >> 2));
    const Bytes h3 = pattern(0x18000, 4);
    std::copy(h3.begin(), h3.end(), d.begin() + std::ptrdiff_t(kPart + 0x8000));
    // User data: pattern, a zero run (clusters 10-11), junk (20-23).
    s.user = pattern(kClusters * kData, 5);
    std::fill(s.user.begin() + std::ptrdiff_t(10 * kData), s.user.begin() + std::ptrdiff_t(12 * kData), 0);
    const Bytes junk = partition_junk(kJunkFrom * kData, kJunkTo * kData);
    std::copy(junk.begin(), junk.end(), s.user.begin() + std::ptrdiff_t(kJunkFrom * kData));
    // Two hash errors the original disc "shipped" with: inside H0 of cluster
    // 5, and in the H2 padding of cluster 66 (the partial second group).
    if (exceptions) s.corruption = {{5, 3 * 20 + 7, 0xEE}, {66, 0x3F0, 0xAB}};
    encrypt_partition(s, d);
    const Bytes tail = pattern(kWiiSize - (kDataStart + kClusters * kCluster), 6);
    std::copy(tail.begin(), tail.end(), d.begin() + std::ptrdiff_t(kDataStart + kClusters * kCluster));
    return s;
}

// ---- WIA / RVZ builder for Wii -------------------------------------------------
static Bytes zstd_raw_frame(const Bytes &data) {
    Bytes f = {0x28, 0xB5, 0x2F, 0xFD, 0xA0};
    f.resize(9);
    put_le32(f.data() + 5, uint32_t(data.size()));
    size_t pos = 0;
    do {
        const size_t take = std::min<size_t>(data.size() - pos, 0x20000);
        const bool last = pos + take == data.size();
        const uint32_t header = uint32_t(last) | uint32_t(take) << 3;
        f.push_back(uint8_t(header)); f.push_back(uint8_t(header >> 8)); f.push_back(uint8_t(header >> 16));
        f.insert(f.end(), data.begin() + std::ptrdiff_t(pos), data.begin() + std::ptrdiff_t(pos + take));
        pos += take;
    } while (pos < data.size());
    return f;
}
static Bytes purge_segments(const Bytes &plain) {
    Bytes out;
    for (size_t at = 0; at < plain.size();) {
        const size_t end = std::min<size_t>(at + 0x100, plain.size());
        if (std::all_of(plain.begin() + std::ptrdiff_t(at), plain.begin() + std::ptrdiff_t(end), [](unsigned char v) { return !v; })) { at = end; continue; }
        size_t stop = end;
        while (stop < plain.size()) {
            const size_t next = std::min<size_t>(stop + 0x100, plain.size());
            if (std::all_of(plain.begin() + std::ptrdiff_t(stop), plain.begin() + std::ptrdiff_t(next), [](unsigned char v) { return !v; })) break;
            stop = next;
        }
        append_be32(out, uint32_t(at));
        append_be32(out, uint32_t(stop - at));
        out.insert(out.end(), plain.begin() + std::ptrdiff_t(at), plain.begin() + std::ptrdiff_t(stop));
        at = stop;
    }
    return out;
}
static Bytes compress(uint32_t method, const Bytes &plain) {
    switch (method) {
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
    case 4: {
        Bytes out;
        for (size_t at = 0; at < plain.size();) {
            const size_t take = std::min<size_t>(plain.size() - at, 0x10000);
            out.push_back(at == 0 ? 1 : 2);
            out.push_back(uint8_t((take - 1) >> 8));
            out.push_back(uint8_t(take - 1));
            out.insert(out.end(), plain.begin() + std::ptrdiff_t(at), plain.begin() + std::ptrdiff_t(at + take));
            at += take;
        }
        out.push_back(0);
        return out;
    }
    case 5: return zstd_raw_frame(plain);
    }
    throw std::runtime_error("no test encoder");
}

struct WiiWiaOptions {
    bool rvz = false;
    uint32_t method = 0, chunk = 0x200000;
    bool pack = false;              // RVZ: pack junk runs in partition data
    bool packed_counts_lists = false;
    bool exceptions = true;
    bool uncompressed_groups = false;  // RVZ: store groups uncompressed (MSB clear)
};

struct HashFix { uint64_t cluster; uint32_t offset; unsigned char hash[20]; };

// The exceptions a writer records: 20-byte windows of the original hash
// block that differ from the recomputed one.
static std::vector<HashFix> hash_fixes(const WiiSynth &s) {
    std::vector<HashFix> out;
    NintendoAes128 aes(s.title_key);
    for (const Corruption &k : s.corruption) {
        unsigned char hb[0x400];
        const unsigned char zero[16] = {};
        aes.cbc_decrypt(zero, s.image.data() + kDataStart + k.cluster * kCluster, hb, 0x400);
        HashFix f;
        f.cluster = k.cluster;
        f.offset = std::min<uint32_t>(k.offset / 20 * 20, 0x400 - 20);
        std::memcpy(f.hash, hb + f.offset, 20);
        out.push_back(f);
    }
    return out;
}

static Bytes rvz_pack_partition(const Bytes &plain, uint64_t data_at) {
    // Raw runs, plus junk runs over the clusters holding partition junk.
    Bytes out;
    const uint64_t jf = kJunkFrom * kData, jt = kJunkTo * kData;
    const uint64_t a = std::max(data_at, jf), b = std::min(data_at + plain.size(), jt);
    auto raw = [&](uint64_t from, uint64_t to) {
        if (from >= to) return;
        append_be32(out, uint32_t(to - from));
        out.insert(out.end(), plain.begin() + std::ptrdiff_t(from - data_at), plain.begin() + std::ptrdiff_t(to - data_at));
    };
    if (a >= b) { raw(data_at, data_at + plain.size()); return out; }
    raw(data_at, a);
    for (uint64_t at = a; at < b;) {
        const uint64_t take = std::min<uint64_t>(b - at, 0x8000 - at % 0x8000);
        append_be32(out, 0x80000000u | uint32_t(take));
        uint32_t words[17];
        junk_words(at / 0x8000, words);
        for (uint32_t w : words) append_be32(out, w);
        at += take;
    }
    raw(b, data_at + plain.size());
    return out;
}

static Bytes build_wii_wia(const WiiSynth &s, const WiiWiaOptions &o) {
    const std::vector<HashFix> fixes = o.exceptions ? hash_fixes(s) : std::vector<HashFix>{};
    struct G { Bytes stored; bool compressed; uint32_t packed; };
    std::vector<G> groups;
    auto encode = [&](const Bytes &lists, const Bytes &plain, bool partition, uint64_t junk_at) {
        G g{{}, false, 0};
        const bool zero = lists.empty() && std::all_of(plain.begin(), plain.end(), [](unsigned char v) { return !v; });
        if (zero) return g;
        Bytes body = plain;
        if (o.rvz && o.pack && partition) {
            body = rvz_pack_partition(plain, junk_at);
            g.packed = uint32_t(body.size() + (o.packed_counts_lists ? lists.size() : 0));
        }
        const uint32_t method = o.rvz && o.uncompressed_groups ? 0 : o.method;
        if (method == 0 || method == 1) {
            Bytes front = lists;
            if (!lists.empty()) while (front.size() % 4) front.push_back(0);
            if (method == 0) {
                g.stored = front;
                append(g.stored, body);
            } else {
                g.stored = front;
                append(g.stored, purge_segments(body));
                unsigned char digest[20];
                sha1(g.stored.data(), g.stored.size(), digest);
                g.stored.insert(g.stored.end(), digest, digest + 20);
                g.compressed = true;
            }
            if (o.rvz && o.packed_counts_lists && g.packed) g.packed = uint32_t(body.size() + front.size());
        } else {
            Bytes all = lists;
            append(all, body);
            g.stored = compress(method, all);
            g.compressed = true;
        }
        return g;
    };
    // Raw areas: everything outside the partition data.
    struct RawE { uint64_t offset, size; uint32_t group, count; };
    std::vector<RawE> raws;
    auto add_raw = [&](uint64_t offset, uint64_t size) {
        const uint64_t start = offset & ~uint64_t(0x7FFF), end = offset + size;
        RawE r{offset, size, uint32_t(groups.size()), 0};
        for (uint64_t at = start; at < end; at += o.chunk) {
            const Bytes plain(s.image.begin() + std::ptrdiff_t(at), s.image.begin() + std::ptrdiff_t(std::min<uint64_t>(at + o.chunk, end)));
            groups.push_back(encode({}, plain, false, at));
            ++r.count;
        }
        raws.push_back(r);
    };
    add_raw(0x80, kDataStart - 0x80);
    // Partition data: pd[0] = first 64 clusters, pd[1] = the rest.
    struct Pd { uint64_t first, count; uint32_t group, groups; };
    Pd pd[2] = {{0, 64, 0, 0}, {64, kClusters - 64, 0, 0}};
    const uint64_t per_group = o.chunk / kCluster;
    const uint64_t lists = o.chunk >= 0x200000 ? o.chunk / 0x200000 : 1;
    for (Pd &p : pd) {
        p.group = uint32_t(groups.size());
        for (uint64_t k = 0; k * per_group < p.count; ++k) {
            const uint64_t first = p.first + k * per_group;
            const uint64_t count = std::min(per_group, p.count - k * per_group);
            Bytes list_bytes;
            for (uint64_t j = 0; j < lists; ++j) {
                const uint64_t base = first + (o.chunk >= 0x200000 ? j * 64 : 0);
                const uint64_t span = o.chunk >= 0x200000 ? 64 : per_group;
                std::vector<const HashFix *> in;
                for (const HashFix &f : fixes)
                    if (f.cluster >= base && f.cluster < base + span && f.cluster < first + count) in.push_back(&f);
                append_be16(list_bytes, uint32_t(in.size()));
                for (const HashFix *f : in) {
                    append_be16(list_bytes, uint32_t((f->cluster - base) * 0x400 + f->offset));
                    list_bytes.insert(list_bytes.end(), f->hash, f->hash + 20);
                }
            }
            const Bytes plain(s.user.begin() + std::ptrdiff_t(first * kData), s.user.begin() + std::ptrdiff_t((first + count) * kData));
            const bool no_exceptions = std::all_of(list_bytes.begin(), list_bytes.end(), [](unsigned char v) { return !v; });
            const bool zero = std::all_of(plain.begin(), plain.end(), [](unsigned char v) { return !v; });
            groups.push_back(zero && no_exceptions ? G{{}, false, 0} : encode(list_bytes, plain, true, first * kData));
            ++p.groups;
        }
    }
    add_raw(kDataStart + kClusters * kCluster, kWiiSize - (kDataStart + kClusters * kCluster));

    Bytes raw_table;
    for (const RawE &r : raws) {
        Bytes e(0x18, 0);
        put_be64(e.data(), r.offset);
        put_be64(e.data() + 8, r.size);
        put_be32(e.data() + 0x10, r.group);
        put_be32(e.data() + 0x14, r.count);
        append(raw_table, e);
    }
    Bytes part(0x30, 0);
    std::memcpy(part.data(), s.title_key, 16);
    for (int k = 0; k < 2; ++k) {
        put_be32(part.data() + 16 + 16 * k, uint32_t(kDataStart / kCluster + pd[k].first));
        put_be32(part.data() + 20 + 16 * k, uint32_t(pd[k].count));
        put_be32(part.data() + 24 + 16 * k, pd[k].group);
        put_be32(part.data() + 28 + 16 * k, pd[k].groups);
    }
    // Tables use the file's compression method (PURGE: segments + SHA-1).
    auto encode_table = [&](const Bytes &t) {
        if (o.method == 0) return t;
        if (o.method == 1) {
            Bytes out = purge_segments(t);
            unsigned char digest[20];
            sha1(out.data(), out.size(), digest);
            out.insert(out.end(), digest, digest + 20);
            return out;
        }
        return compress(o.method, t);
    };
    const Bytes raw_stored = encode_table(raw_table);
    const uint64_t disc_at = 0x48, part_at = disc_at + 0xDC, raw_at = part_at + part.size();
    uint64_t at = (raw_at + raw_stored.size() + 3) & ~uint64_t(3);
    Bytes file(size_t(at), 0);
    const size_t entry = o.rvz ? 12 : 8;
    Bytes group_table;
    for (const G &g : groups) {
        while (file.size() % 4) file.push_back(0);
        Bytes e(entry, 0);
        put_be32(e.data(), uint32_t(file.size() / 4));
        put_be32(e.data() + 4, uint32_t(g.stored.size()) | (o.rvz && g.compressed ? 0x80000000u : 0));
        if (o.rvz) put_be32(e.data() + 8, g.packed);
        append(group_table, e);
        append(file, g.stored);
    }
    const Bytes group_stored = encode_table(group_table);
    while (file.size() % 4) file.push_back(0);
    const uint64_t group_at = file.size();
    append(file, group_stored);
    Bytes d(0xDC, 0);
    put_be32(d.data(), 2);
    put_be32(d.data() + 4, o.method);
    put_be32(d.data() + 0x0C, o.chunk);
    std::memcpy(d.data() + 0x10, s.image.data(), 0x80);
    put_be32(d.data() + 0x90, 1);
    put_be32(d.data() + 0x94, 0x30);
    put_be64(d.data() + 0x98, part_at);
    sha1(part.data(), part.size(), d.data() + 0xA0);
    put_be32(d.data() + 0xB4, uint32_t(raws.size()));
    put_be64(d.data() + 0xB8, raw_at);
    put_be32(d.data() + 0xC0, uint32_t(raw_stored.size()));
    put_be32(d.data() + 0xC4, uint32_t(groups.size()));
    put_be64(d.data() + 0xC8, group_at);
    put_be32(d.data() + 0xD0, uint32_t(group_stored.size()));
    if (o.method == 4) { d[0xD4] = 1; d[0xD5] = 16; }
    std::copy(d.begin(), d.end(), file.begin() + std::ptrdiff_t(disc_at));
    std::copy(part.begin(), part.end(), file.begin() + std::ptrdiff_t(part_at));
    std::copy(raw_stored.begin(), raw_stored.end(), file.begin() + std::ptrdiff_t(raw_at));
    unsigned char *h = file.data();
    std::memcpy(h, o.rvz ? "RVZ\x01" : "WIA\x01", 4);
    put_be32(h + 4, 0x01000000u);
    put_be32(h + 8, o.rvz ? 0x00030000u : 0x00090000u);
    put_be32(h + 0x0C, 0xDC);
    sha1(d.data(), d.size(), h + 0x10);
    put_be64(h + 0x24, kWiiSize);
    put_be64(h + 0x2C, file.size());
    sha1(h, 0x34, h + 0x34);
    return file;
}

// ---- Other Wii containers -----------------------------------------------------
static Bytes build_ciso(const Bytes &disc, uint32_t block) {
    Bytes file(0x8000, 0);
    std::memcpy(file.data(), "CISO", 4);
    put_le32(file.data() + 4, block);
    for (uint64_t i = 0; i * block < disc.size(); ++i) {
        const auto b = disc.begin() + std::ptrdiff_t(i * block);
        const auto e = disc.begin() + std::ptrdiff_t(std::min<uint64_t>((i + 1) * block, disc.size()));
        if (i && std::all_of(b, e, [](unsigned char v) { return !v; })) continue;
        file[8 + i] = 1;
        file.insert(file.end(), b, e);
        file.resize(0x8000 + ((file.size() - 0x8000 + block - 1) / block) * block, 0);
    }
    return file;
}
static uint32_t adler(const Bytes &b) {
    uint32_t a = 1, s = 0;
    for (unsigned char v : b) { a = (a + v) % 65521u; s = (s + a) % 65521u; }
    return s << 16 | a;
}
static Bytes build_gcz(const Bytes &disc, uint32_t block, uint32_t sub_type) {
    const uint32_t blocks = uint32_t((disc.size() + block - 1) / block);
    Bytes data;
    std::vector<uint64_t> pointers;
    std::vector<uint32_t> sums;
    for (uint32_t i = 0; i < blocks; ++i) {
        const Bytes b(disc.begin() + std::ptrdiff_t(uint64_t(i) * block),
                      disc.begin() + std::ptrdiff_t(std::min<uint64_t>(uint64_t(i + 1) * block, disc.size())));
        pointers.push_back(data.size() | (uint64_t(1) << 63));
        sums.push_back(adler(b));
        append(data, b);
    }
    Bytes file(32, 0);
    put_le32(file.data(), 0xB10BC001u);
    put_le32(file.data() + 4, sub_type);
    put_le64(file.data() + 8, data.size());
    put_le64(file.data() + 16, disc.size());
    put_le32(file.data() + 24, block);
    put_le32(file.data() + 28, blocks);
    for (uint64_t p : pointers) { Bytes e(8); put_le64(e.data(), p); append(file, e); }
    for (uint32_t s : sums) { Bytes e(4); put_le32(e.data(), s); append(file, e); }
    append(file, data);
    return file;
}
// libwbfs layout with 512-byte hd sectors and 2^shift-byte WBFS blocks;
// blocks listed in `drop` are left out (as WBFS tools drop unused blocks).
static Bytes build_wbfs(const Bytes &disc, unsigned shift, const std::vector<uint64_t> &drop) {
    const uint64_t hd = 512, block = uint64_t(1) << shift;
    const uint64_t blocks = (143432u * 2) >> (shift - 15);
    const uint64_t info = (0x100 + blocks * 2 + hd - 1) / hd * hd;
    const uint64_t first_data = (hd + info + block - 1) / block;  // first free WBFS block
    Bytes file(size_t(first_data * block), 0);
    std::memcpy(file.data(), "WBFS", 4);
    put_be32(file.data() + 4, 0x100000);
    file[8] = 9;
    file[9] = uint8_t(shift);
    file[12] = 1;  // disc slot 0 used
    std::memcpy(file.data() + hd, disc.data(), 0x100);
    uint64_t next = first_data;
    for (uint64_t i = 0; i * block < disc.size(); ++i) {
        if (std::find(drop.begin(), drop.end(), i) != drop.end()) continue;
        put_be16(file.data() + hd + 0x100 + 2 * i, uint32_t(next));
        Bytes b(disc.begin() + std::ptrdiff_t(i * block), disc.begin() + std::ptrdiff_t(std::min<uint64_t>((i + 1) * block, disc.size())));
        b.resize(size_t(block), 0);
        append(file, b);
        ++next;
    }
    return file;
}

static Bytes read_all(NintendoDisc &disc, uint64_t bytes) {
    Bytes out(static_cast<size_t>(bytes));
    disc.read_into(0, out.data(), out.size());
    return out;
}

static void check_partition_view(NintendoDisc &disc, const WiiSynth &s) {
    CHECK(disc.wii_partitions().size() == 1);
    if (disc.wii_partitions().size() != 1) return;
    const auto &p = disc.wii_partitions()[0];
    CHECK(p.decryptable);
    CHECK(p.user_size == kClusters * kData);
    Bytes out(size_t(p.user_size));
    disc.read_wii_partition(0, 0, out.data(), out.size());
    CHECK(out == s.user);
    // Unaligned reads across cluster and hash-group boundaries.
    Bytes part(0x9000);
    disc.read_wii_partition(0, 63 * kData + 0x123, part.data(), part.size());
    CHECK(std::equal(part.begin(), part.end(), s.user.begin() + std::ptrdiff_t(63 * kData + 0x123)));
    CHECK(throws([&] { disc.read_wii_partition(0, p.user_size - 1, part.data(), 2); }));
    CHECK(throws([&] { disc.read_wii_partition(1, 0, part.data(), 1); }));
}

static void wii(const fs::path &root) {
    WiiSynth s = wii_synth();
    NintendoKeys keys;
    keys.wii_common[0].set(s.common);

    // Plain image: container reads need no key; the partition needs common key 0.
    write_file(root / "wii.iso", s.image);
    CHECK(NintendoDisc::probe(root / "wii.iso"));
    {
        NintendoDisc disc(root / "wii.iso");
        CHECK(disc.platform() == NintendoDisc::Platform::Wii);
        CHECK(std::string(disc.container_name()) == "wii-iso");
        CHECK(disc.size() == kWiiSize);
        CHECK(disc.game_id() == "RTSE01");
        CHECK(read_all(disc, kWiiSize) == s.image);
        CHECK(disc.absent_bytes() == 0);
        const auto &parts = disc.wii_partitions();
        CHECK(parts.size() == 1);
        CHECK(parts[0].offset == kPart && parts[0].data_offset == kDataStart);
        CHECK(parts[0].data_size == kClusters * kCluster);
        CHECK(parts[0].title_id == "0001000052545345");
        CHECK(parts[0].type == 0 && parts[0].common_key_index == 0);
        CHECK(!parts[0].decryptable);
        CHECK(contains(parts[0].requirement, "Wii common key 0"));
        unsigned char b[16];
        CHECK(contains(error_of([&] { disc.read_wii_partition(0, 0, b, 16); }), "Wii common key 0"));
        // A wrong common key is caught by the first cluster's H0 hash.
        NintendoKeys wrong;
        unsigned char other[16];
        synthetic_key(other, 8);
        wrong.wii_common[0].set(other);
        disc.supply_keys(wrong);
        CHECK(disc.wii_partitions()[0].decryptable);
        CHECK(contains(error_of([&] { disc.read_wii_partition(0, 0, b, 16); }), "H0 hash mismatch"));
        disc.supply_keys(keys);
        check_partition_view(disc, s);
        CHECK(read_all(disc, kWiiSize) == s.image);  // keys never change the byte view
    }

    // CISO: single-layer logical size; omitted blocks read as zero.
    write_file(root / "wii.ciso", build_ciso(s.image, 0x200000));
    {
        NintendoDisc disc(root / "wii.ciso");
        CHECK(std::string(disc.container_name()) == "wii-ciso");
        CHECK(disc.size() == NintendoDisc::kWiiSingleLayerSize);
        CHECK(disc.absent_bytes() == NintendoDisc::kWiiSingleLayerSize - 2 * 0x200000);
        CHECK(read_all(disc, kWiiSize) == s.image);
        Bytes tail(0x10000);
        disc.read_into(NintendoDisc::kWiiSingleLayerSize - tail.size(), tail.data(), tail.size());
        CHECK(std::all_of(tail.begin(), tail.end(), [](unsigned char v) { return !v; }));
        disc.supply_keys(keys);
        check_partition_view(disc, s);
    }

    // 32 KiB blocks cannot map a whole Wii disc.
    write_file(root / "small-block.ciso", build_ciso(s.image, 0x8000));
    CHECK(contains(error_of([&] { NintendoDisc d(root / "small-block.ciso"); }), "cannot cover the disc"));

    // GCZ (sub type 1 = Wii).
    write_file(root / "wii.gcz", build_gcz(s.image, 0x8000, 1));
    {
        NintendoDisc disc(root / "wii.gcz");
        CHECK(std::string(disc.container_name()) == "gcz");
        CHECK(disc.platform() == NintendoDisc::Platform::Wii);
        CHECK(read_all(disc, kWiiSize) == s.image);
        disc.supply_keys(keys);
        check_partition_view(disc, s);
    }

    // WBFS: 64 KiB blocks, one unused block dropped; then split into parts.
    const uint64_t dropped = (kWiiSize - 0x10000) / 0x10000;  // last tail block
    Bytes wbfs = build_wbfs(s.image, 16, {dropped});
    write_file(root / "wii.wbfs", wbfs);
    CHECK(NintendoDisc::probe(root / "wii.wbfs"));
    {
        NintendoDisc disc(root / "wii.wbfs");
        CHECK(std::string(disc.container_name()) == "wbfs");
        CHECK(disc.size() == NintendoDisc::kWiiSingleLayerSize);
        CHECK(disc.absent_bytes() == NintendoDisc::kWiiSingleLayerSize - kWiiSize + 0x10000);
        Bytes got = read_all(disc, kWiiSize);
        Bytes want = s.image;
        std::fill(want.begin() + std::ptrdiff_t(dropped * 0x10000), want.begin() + std::ptrdiff_t((dropped + 1) * 0x10000), 0);
        CHECK(got == want);
        CHECK(got != s.image);  // a scrubbed WBFS is not the original disc
        disc.supply_keys(keys);
        check_partition_view(disc, s);
    }
    {
        const size_t split = 0x180000;
        write_file(root / "split.wbfs", Bytes(wbfs.begin(), wbfs.begin() + std::ptrdiff_t(split)));
        write_file(root / "split.wbf1", Bytes(wbfs.begin() + std::ptrdiff_t(split), wbfs.end()));
        NintendoDisc disc(root / "split.wbfs");
        CHECK(disc.source_size() == wbfs.size());
        NintendoDisc whole(root / "wii.wbfs");
        CHECK(read_all(disc, kWiiSize) == read_all(whole, kWiiSize));
    }
    {
        Bytes bad = wbfs;
        put_be16(bad.data() + 512 + 0x100, 0xFFFF);  // header block past the file end
        write_file(root / "bad.wbfs", bad);
        CHECK(contains(error_of([&] { NintendoDisc d(root / "bad.wbfs"); }), "WBFS block data is truncated"));
    }

    // Damage beyond the first group must fail even on a one-byte read
    // outside the altered block, including a retry on the buffered group.
    constexpr uint64_t deep = 67;
    for (const auto &damage : std::vector<std::pair<size_t, std::string>>{
             {0x7F00, "H0"}, {0x280 + (deep % 8) * 20, "H1"}, {0x340, "H2"}}) {
        Bytes bad = s.image;
        bad[kDataStart + deep * kCluster + damage.first] ^= 1;
        write_file(root / "damaged.iso", bad);
        NintendoDisc disc(root / "damaged.iso");
        disc.supply_keys(keys);
        unsigned char byte = 0;
        disc.read_wii_partition(0, (deep - 1) * kData, &byte, 1);
        CHECK(byte == s.user[(deep - 1) * kData]);
        for (int retry = 0; retry < 2; ++retry) {
            byte = 0xBA;
            const auto error = error_of([&] { disc.read_wii_partition(0, deep * kData, &byte, 1); });
            CHECK(error.find(damage.second + " hash mismatch at LBA " +
                             std::to_string(kDataStart / kCluster + deep)) != std::string::npos);
            CHECK(byte == 0xBA);
        }
    }

    s = wii_synth(true); // Only WIA/RVZ carry explicit hash exceptions.
    // WIA/RVZ: the original encrypted image is rebuilt from the file alone.
    struct Case { const char *name; WiiWiaOptions o; };
    std::vector<Case> cases;
    { WiiWiaOptions o; o.method = 0; cases.push_back({"none-2m.wia", o}); }
    { WiiWiaOptions o; o.method = 1; cases.push_back({"purge-2m.wia", o}); }
    { WiiWiaOptions o; o.method = 2; cases.push_back({"bzip2-2m.wia", o}); }
    { WiiWiaOptions o; o.method = 4; cases.push_back({"lzma2-2m.wia", o}); }
    { WiiWiaOptions o; o.method = 0; o.chunk = 0x400000; cases.push_back({"none-4m.wia", o}); }
    { WiiWiaOptions o; o.rvz = true; o.method = 5; o.chunk = 0x20000; cases.push_back({"zstd-128k.rvz", o}); }
    { WiiWiaOptions o; o.rvz = true; o.method = 5; o.chunk = 0x20000; o.pack = true; cases.push_back({"zstd-128k-packed.rvz", o}); }
    { WiiWiaOptions o; o.rvz = true; o.method = 5; o.pack = true; cases.push_back({"zstd-2m-packed.rvz", o}); }
    { WiiWiaOptions o; o.rvz = true; o.method = 5; o.chunk = 0x8000; o.pack = true; o.uncompressed_groups = true; cases.push_back({"none-32k-packed.rvz", o}); }
    { WiiWiaOptions o; o.rvz = true; o.method = 2; o.chunk = 0x400000; o.pack = true; cases.push_back({"bzip2-4m-packed.rvz", o}); }
    for (const Case &c : cases) {
        const fs::path path = root / c.name;
        write_file(path, build_wii_wia(s, c.o));
        std::string failure;
        try {
            NintendoDisc disc(path);
            CHECK(disc.platform() == NintendoDisc::Platform::Wii);
            CHECK(std::string(disc.container_name()) == (c.o.rvz ? "rvz" : "wia"));
            const Bytes got = read_all(disc, kWiiSize);
            if (got != s.image) {
                size_t i = 0;
                while (i < got.size() && got[i] == s.image[i]) ++i;
                std::printf("FAIL %s: rebuilt image differs from 0x%zx\n", c.name, i);
                ++g_failures;
            }
            // The decrypted view needs no key: the title key is in the file.
            CHECK(disc.wii_partitions().size() == 1 && disc.wii_partitions()[0].decryptable);
            check_partition_view(disc, s);
        } catch (const std::exception &e) {
            failure = e.what();
        }
        if (!failure.empty()) { std::printf("FAIL %s: %s\n", c.name, failure.c_str()); ++g_failures; }
    }
    // Without its exceptions the rebuild differs exactly at the shipped hash errors.
    {
        WiiWiaOptions o;
        o.exceptions = false;
        write_file(root / "no-exceptions.wia", build_wii_wia(s, o));
        NintendoDisc disc(root / "no-exceptions.wia");
        const Bytes got = read_all(disc, kWiiSize);
        for (const Corruption &k : s.corruption) {
            const size_t at = size_t(kDataStart + k.cluster * kCluster);
            CHECK(!std::equal(got.begin() + std::ptrdiff_t(at), got.begin() + std::ptrdiff_t(at + kCluster), s.image.begin() + std::ptrdiff_t(at)));
        }
        const size_t clean = size_t(kDataStart + 7 * kCluster);
        CHECK(std::equal(got.begin() + std::ptrdiff_t(clean), got.begin() + std::ptrdiff_t(clean + kCluster), s.image.begin() + std::ptrdiff_t(clean)));
    }
    // rvz_packed_size excludes the exception lists (as DolphinTool writes it);
    // a size that counts them is rejected.
    {
        WiiWiaOptions o;
        o.rvz = true; o.method = 5; o.pack = true; o.packed_counts_lists = true;
        write_file(root / "packed-lists.rvz", build_wii_wia(s, o));
        CHECK(contains(error_of([&] { NintendoDisc d(root / "packed-lists.rvz"); read_all(d, kWiiSize); }),
                       "RVZ packed size does not match"));
    }
    // Corrupt partition table hash is rejected.
    {
        Bytes bad = build_wii_wia(s, WiiWiaOptions{});
        bad[0x48 + 0xDC] ^= 1;  // first byte of the partition key
        write_file(root / "bad-part.wia", bad);
        CHECK(contains(error_of([&] { NintendoDisc d(root / "bad-part.wia"); }), "partition table hash does not match"));
    }
    // Wii NKit is rejected clearly.
    {
        Bytes n = s.image;
        std::memcpy(n.data() + 0x200, "NKIT v01", 8);
        write_file(root / "wii.nkit.iso", n);
        CHECK(contains(error_of([&] { NintendoDisc d(root / "wii.nkit.iso"); }), "Wii NKit images are not supported"));
    }
}

// ---- Synthetic Wii U disc ------------------------------------------------------
constexpr uint64_t kWiiUSize = 0x200000;
constexpr uint64_t kSi = 0x80000, kUp = 0x100000, kGm = 0x180000;
static const unsigned char kGmTitle[8] = {0x00, 0x05, 0x00, 0x00, 0x10, 0x10, 0x1A, 0x00};

struct WiiUSynth {
    Bytes image;
    unsigned char disc_key[16], common[16], title_key[16];
    Bytes big, app, data;   // file contents
};

struct FstFile { std::string dir, name; uint32_t offset_units, size, cluster; bool stored; };
struct FstCluster { uint32_t offset_sectors, size_sectors; unsigned mode; };
static Bytes build_fst(uint32_t factor, const std::vector<FstCluster> &clusters, const std::vector<FstFile> &files) {
    // Root, then one directory per distinct dir (in order), each followed by its files.
    std::vector<std::string> dirs;
    for (const FstFile &f : files) if (std::find(dirs.begin(), dirs.end(), f.dir) == dirs.end()) dirs.push_back(f.dir);
    Bytes names(1, 0);
    auto name = [&](const std::string &n) { const uint32_t at = uint32_t(names.size()); names.insert(names.end(), n.begin(), n.end()); names.push_back(0); return at; };
    struct E { uint32_t type_name, offset, size; uint16_t flags, cluster; };
    std::vector<E> entries{{0x01000000u, 0, 0, 0, 0}};
    for (const std::string &d : dirs) {
        const size_t dir_index = entries.size();
        entries.push_back({0x01000000u | name(d), 0, 0, 0, 0});
        for (const FstFile &f : files)
            if (f.dir == d) entries.push_back({(f.stored ? 0u : 0x80000000u) | name(f.name), f.offset_units, f.size, 0, uint16_t(f.cluster)});
        entries[dir_index].size = uint32_t(entries.size());
    }
    entries[0].size = uint32_t(entries.size());
    Bytes fst(0x20, 0);
    put_be32(fst.data(), 0x46535400u);
    put_be32(fst.data() + 4, factor);
    put_be32(fst.data() + 8, uint32_t(clusters.size()));
    for (const FstCluster &c : clusters) {
        Bytes e(0x20, 0);
        put_be32(e.data(), c.offset_sectors);
        put_be32(e.data() + 4, c.size_sectors);
        e[0x14] = uint8_t(c.mode);
        append(fst, e);
    }
    for (const E &e : entries) {
        Bytes b(0x10, 0);
        put_be32(b.data(), e.type_name);
        put_be32(b.data() + 4, e.offset);
        put_be32(b.data() + 8, e.size);
        put_be16(b.data() + 0x0C, e.flags);
        put_be16(b.data() + 0x0E, e.cluster);
        append(fst, b);
    }
    append(fst, names);
    return fst;
}

static void partition_header(Bytes &d, uint64_t at, uint32_t fst_size, unsigned hash_type, unsigned enc_type) {
    put_be32(d.data() + at, 0xCC93A4F5u);
    put_be32(d.data() + at + 4, 0x8000);
    put_be32(d.data() + at + 0x14, fst_size);
    put_be32(d.data() + at + 0x18, 1);
    d[at + 0x24] = uint8_t(hash_type);
    d[at + 0x25] = uint8_t(enc_type);
}

// Disc-key rules: FST 0x10000-byte blocks restart with a zero IV; cluster
// 0x10000-byte blocks use IV = block index (big-endian u64 in bytes 8-15).
static void disc_key_fst(const NintendoAes128 &aes, Bytes &d, uint64_t at, Bytes fst) {
    fst.resize((fst.size() + 15) & ~size_t(15), 0);
    const unsigned char zero[16] = {};
    for (size_t o = 0; o < fst.size(); o += 0x10000)
        aes.cbc_encrypt(zero, fst.data() + o, d.data() + at + o, std::min<size_t>(0x10000, fst.size() - o));
}
static void disc_key_cluster(const NintendoAes128 &aes, Bytes &d, uint64_t at, const Bytes &plain) {
    for (size_t b = 0; b * 0x10000 < plain.size(); ++b) {
        unsigned char iv[16] = {};
        put_be64(iv + 8, b);
        aes.cbc_encrypt(iv, plain.data() + b * 0x10000, d.data() + at + b * 0x10000, std::min<size_t>(0x10000, plain.size() - b * 0x10000));
    }
}

static WiiUSynth wiiu_synth() {
    WiiUSynth s;
    synthetic_key(s.disc_key, 21);
    synthetic_key(s.common, 22);
    synthetic_key(s.title_key, 23);
    s.image.assign(kWiiUSize, 0);
    Bytes &d = s.image;
    std::memcpy(d.data(), "WUP-P-RTSE", 10);
    put_be32(d.data() + 0x10000, 0xCC549EB9u);
    NintendoAes128 disc(s.disc_key), title(s.title_key);
    // Partition table.
    Bytes toc(0x8000, 0);
    put_be32(toc.data(), 0xCCA6E67Bu);
    put_be32(toc.data() + 4, 0x8000);
    put_be32(toc.data() + 0x1C, 3);
    const char *names[3] = {"SI", "UP01", "GM0005000010101A00"};
    const uint64_t at[3] = {kSi, kUp, kGm};
    for (int i = 0; i < 3; ++i) {
        std::memcpy(toc.data() + 0x800 + 0x80 * i, names[i], std::strlen(names[i]));
        put_be32(toc.data() + 0x800 + 0x80 * i + 0x20, uint32_t(at[i] / 0x8000));
    }
    const unsigned char zero[16] = {};
    disc.cbc_encrypt(zero, toc.data(), d.data() + 0x18000, toc.size());
    // SI: 01/title.tik, 01/title.tmd, 01/title.cert in cluster 0 (sector 2).
    Bytes tik(0x350, 0);
    std::memcpy(tik.data() + 0x1DC, kGmTitle, 8);
    {
        NintendoAes128 common(s.common);
        unsigned char iv[16] = {};
        std::memcpy(iv, kGmTitle, 8);
        common.cbc_encrypt(iv, s.title_key, tik.data() + 0x1BF, 16);
    }
    Bytes si_data(0x10000, 0);
    std::copy(tik.begin(), tik.end(), si_data.begin());
    const Bytes tmd = pattern(0x100, 30), cert = pattern(0x100, 31);
    std::copy(tmd.begin(), tmd.end(), si_data.begin() + 0x400);
    std::copy(cert.begin(), cert.end(), si_data.begin() + 0x800);
    const Bytes si_fst = build_fst(0x20, {{2, 2, 0}},
        {{"01", "title.tik", 0, 0x350, 0, true}, {"01", "title.tmd", 0x400 / 0x20, 0x100, 0, true},
         {"01", "title.cert", 0x800 / 0x20, 0x100, 0, true}});
    partition_header(d, kSi, uint32_t(si_fst.size()), 0, 1);
    disc_key_fst(disc, d, kSi + 0x8000, si_fst);
    disc_key_cluster(disc, d, kSi + 0x10000, si_data);
    // UP: a 0x18000-byte file spanning two disc-key blocks.
    s.big = pattern(0x18000, 32);
    Bytes up_data(0x20000, 0);
    std::copy(s.big.begin(), s.big.end(), up_data.begin() + 0x10);
    const Bytes up_fst = build_fst(0x10, {{2, 4, 0}}, {{"update", "big.bin", 1, 0x18000, 0, true}});
    partition_header(d, kUp, uint32_t(up_fst.size()), 0, 1);
    disc_key_fst(disc, d, kUp + 0x8000, up_fst);
    disc_key_cluster(disc, d, kUp + 0x10000, up_data);
    // GM: cluster 0 = FST (sector 1), 1 = hashed (sectors 4-7), 2 = raw (8-9).
    s.app = pattern(0xFC00 + 0x1000, 33);
    s.data = pattern(0x9000, 34);
    const Bytes gm_fst = build_fst(0x20, {{1, 1, 1}, {4, 4, 2}, {8, 2, 1}},
        {{"code", "app.rpx", 0, uint32_t(s.app.size()), 1, true},
         {"content", "data.bin", 1, uint32_t(s.data.size()), 2, true},
         {"content", "elsewhere.bin", 0, 0x100, 2, false}});
    partition_header(d, kGm, uint32_t(gm_fst.size()), 1, 2);
    {
        Bytes f = gm_fst;
        f.resize((f.size() + 15) & ~size_t(15), 0);
        title.cbc_encrypt(zero, f.data(), d.data() + kGm + 0x8000, f.size());
    }
    // Hashed cluster: two 0x10000 blocks of {0x400 hashes, 0xFC00 data}.
    Bytes hashed(0x1F800, 0);
    std::copy(s.app.begin(), s.app.end(), hashed.begin());
    unsigned char h0[16][20] = {};
    for (int b = 0; b < 2; ++b) sha1(hashed.data() + b * 0xFC00, 0xFC00, h0[b]);
    for (int b = 0; b < 2; ++b) {
        Bytes area(0x400, 0);
        for (int k = 0; k < 16; ++k) std::memcpy(area.data() + 20 * k, h0[k], 20);
        unsigned char h1[20];
        sha1(area.data(), 0x140, h1);
        std::memcpy(area.data() + 0x140, h1, 20);
        unsigned char *out = d.data() + kGm + 4 * 0x8000 + b * 0x10000;
        title.cbc_encrypt(zero, area.data(), out, 0x400);
        title.cbc_encrypt(h0[b], hashed.data() + b * 0xFC00, out + 0x400, 0xFC00);
    }
    // Raw cluster 2: one CBC stream, IV = cluster index in bytes 0-1.
    Bytes raw(0x10000, 0);
    std::copy(s.data.begin(), s.data.end(), raw.begin() + 0x20);
    unsigned char iv[16] = {0x00, 0x02};
    title.cbc_encrypt(iv, raw.data(), d.data() + kGm + 8 * 0x8000, raw.size());
    return s;
}

static Bytes build_wux(const Bytes &image, uint64_t logical) {
    const uint64_t sector = 0x8000, entries = (logical + sector - 1) / sector;
    std::vector<Bytes> stored;
    Bytes table(size_t(entries * 4));
    const Bytes zero(size_t(sector), 0);
    size_t zero_index = SIZE_MAX;
    for (uint64_t i = 0; i < entries; ++i) {
        size_t index;
        if (i * sector >= image.size() && zero_index != SIZE_MAX) {
            index = zero_index;
        } else {
            Bytes b(size_t(sector), 0);
            if (i * sector < image.size())
                std::copy(image.begin() + std::ptrdiff_t(i * sector), image.begin() + std::ptrdiff_t(std::min<uint64_t>((i + 1) * sector, image.size())), b.begin());
            index = size_t(std::find(stored.begin(), stored.end(), b) - stored.begin());
            if (index == stored.size()) stored.push_back(b);
            if (b == zero) zero_index = index;
        }
        put_le32(table.data() + 4 * i, uint32_t(index));
    }
    Bytes file(0x20, 0);
    put_le32(file.data(), 0x30585557u);
    put_le32(file.data() + 4, 0x1099D02Eu);
    put_le32(file.data() + 8, uint32_t(sector));
    put_le64(file.data() + 0x10, logical);
    append(file, table);
    file.resize(size_t((file.size() + sector - 1) / sector * sector), 0);
    for (const Bytes &b : stored) append(file, b);
    return file;
}

static void check_wiiu_view(WiiUDisc &disc, const WiiUSynth &s) {
    const auto &parts = disc.partitions();
    CHECK(parts.size() == 3);
    if (parts.size() != 3) return;
    CHECK(parts[0].name == "SI" && parts[1].name == "UP01" && parts[2].name == "GM0005000010101A00");
    CHECK(parts[0].decryptable && parts[1].decryptable && parts[2].decryptable);
    CHECK(parts[2].game && parts[2].title_id == "0005000010101A00");
    const size_t big = disc.find_file(1, "update/big.bin");
    Bytes out(s.big.size());
    disc.read_file(1, big, 0, out.data(), out.size());
    CHECK(out == s.big);
    Bytes mid(0x30);
    disc.read_file(1, big, 0xFFF0, mid.data(), mid.size());  // across the block boundary
    CHECK(std::equal(mid.begin(), mid.end(), s.big.begin() + 0xFFF0));
    const size_t app = disc.find_file(2, "code/app.rpx");
    Bytes a(s.app.size());
    disc.read_file(2, app, 0, a.data(), a.size());
    CHECK(a == s.app);
    disc.read_file(2, app, 0xFBF0, mid.data(), mid.size());  // across hashed blocks
    CHECK(std::equal(mid.begin(), mid.end(), s.app.begin() + 0xFBF0));
    const size_t data = disc.find_file(2, "content/data.bin");
    Bytes b(s.data.size());
    disc.read_file(2, data, 0, b.data(), b.size());
    CHECK(b == s.data);
    disc.read_file(2, data, 0x7FD0, mid.data(), mid.size());  // IV from the previous block
    CHECK(std::equal(mid.begin(), mid.end(), s.data.begin() + 0x7FD0));
    const size_t missing = disc.find_file(2, "content/elsewhere.bin");
    CHECK(!disc.files(2)[missing].stored);
    CHECK(contains(error_of([&] { disc.read_file(2, missing, 0, b.data(), 1); }), "not stored on this disc"));
    CHECK(throws([&] { disc.find_file(2, "nope"); }));
}

static void wiiu(const fs::path &root) {
    const WiiUSynth s = wiiu_synth();
    write_file(root / "disc.wud", s.image);
    CHECK(WiiUDisc::probe(root / "disc.wud"));
    CHECK(!NintendoDisc::probe(root / "disc.wud"));
    NintendoKeys keys;
    keys.wiiu_disc.set(s.disc_key);
    keys.wiiu_common.set(s.common);
    {
        WiiUDisc disc(root / "disc.wud");
        CHECK(std::string(disc.container_name()) == "wud");
        CHECK(disc.product_code() == "WUP-P-RTSE");
        CHECK(disc.size() == kWiiUSize);
        CHECK(disc.read(0, kWiiUSize) == s.image);
        CHECK(!disc.disc_key_supplied());
        CHECK(contains(error_of([&] { disc.partitions(); }), "Wii U disc key is required"));
        NintendoKeys wrong;
        unsigned char other[16];
        synthetic_key(other, 99);
        wrong.wiiu_disc.set(other);
        disc.supply_keys(wrong);
        CHECK(contains(error_of([&] { disc.partitions(); }), "does not decrypt the partition table"));
        // Disc key alone: SI and UP open, GM needs the common key.
        NintendoKeys disc_only;
        disc_only.wiiu_disc.set(s.disc_key);
        disc.supply_keys(disc_only);
        CHECK(disc.partitions().size() == 3);
        CHECK(disc.partitions()[1].decryptable);
        CHECK(!disc.partitions()[2].decryptable);
        CHECK(contains(disc.partitions()[2].requirement, "Wii U common key is required"));
        CHECK(contains(error_of([&] { disc.files(2); }), "Wii U common key is required"));
        NintendoKeys bad_common = disc_only;
        bad_common.wiiu_common.set(other);
        disc.supply_keys(bad_common);
        CHECK(!disc.partitions()[2].decryptable);
        CHECK(contains(disc.partitions()[2].requirement, "does not decrypt"));
        disc.supply_keys(keys);
        check_wiiu_view(disc, s);
        CHECK(disc.read(0, kWiiUSize) == s.image);
    }
    // A tampered hashed block fails its H0 check.
    {
        Bytes bad = s.image;
        bad[kGm + 4 * 0x8000 + 0x10000 + 0x500] ^= 1;
        write_file(root / "bad.wud", bad);
        WiiUDisc disc(root / "bad.wud");
        disc.supply_keys(keys);
        Bytes out(0x2000);
        const size_t app = disc.find_file(2, "code/app.rpx");
        CHECK(contains(error_of([&] { disc.read_file(2, app, 0xFC00, out.data(), 0x10); }), "H0 hash"));
    }
    // Split WUD set.
    {
        const fs::path dir = root / "split";
        fs::create_directories(dir);
        write_file(dir / "game_part1.wud", Bytes(s.image.begin(), s.image.begin() + 0x100000));
        write_file(dir / "game_part2.wud", Bytes(s.image.begin() + 0x100000, s.image.end()));
        WiiUDisc disc(dir / "game_part1.wud");
        CHECK(disc.size() == kWiiUSize);
        CHECK(disc.read(0, kWiiUSize) == s.image);
        disc.supply_keys(keys);
        check_wiiu_view(disc, s);
    }
    // WUX at the full disc size: unused sectors deduplicate to one.
    {
        const Bytes wux = build_wux(s.image, WiiUDisc::kDiscSize);
        write_file(root / "disc.wux", wux);
        CHECK(WiiUDisc::probe(root / "disc.wux"));
        WiiUDisc disc(root / "disc.wux");
        CHECK(std::string(disc.container_name()) == "wux");
        CHECK(disc.size() == WiiUDisc::kDiscSize);
        CHECK(disc.source_size() == wux.size());
        CHECK(disc.read(0, kWiiUSize) == s.image);
        Bytes tail(0x10000);
        disc.read_into(WiiUDisc::kDiscSize - tail.size(), tail.data(), tail.size());
        CHECK(std::all_of(tail.begin(), tail.end(), [](unsigned char v) { return !v; }));
        disc.supply_keys(keys);
        check_wiiu_view(disc, s);
        Bytes bad = wux;
        put_le32(bad.data() + 0x20, 0x7FFFFFFF);
        write_file(root / "bad.wux", bad);
        CHECK(contains(error_of([&] { WiiUDisc d(root / "bad.wux"); }), "WUX sector table points past"));
    }
}

// ---- ImageReader and C API ------------------------------------------------------
static void api(const fs::path &root) {
    const WiiSynth w = wii_synth();
    char error[256] = {};
    // Wii plain image: partition read reports the missing key, then works.
    {
        recomp_image_handle *h = recomp_image_open_ex(recomp_image::utf8_bytes((root / "wii.iso").u8string()).c_str(), error, sizeof(error));
        CHECK(h != nullptr);
        if (h) {
            CHECK(std::string(recomp_image_platform(h)) == "wii");
            CHECK(std::string(recomp_image_container(h)) == "wii-iso");
            CHECK(recomp_image_byte_size(h) == kWiiSize);
            CHECK(recomp_image_wii_partition_count(h) == 1);
            uint32_t type = 9; uint64_t user = 0; char title[17] = {}; int ok = -1;
            CHECK(recomp_image_wii_partition_info(h, 0, &type, &user, title, &ok));
            CHECK(type == 0 && user == kClusters * kData && std::string(title) == "0001000052545345" && ok == 0);
            Bytes out(0x9000);
            CHECK(!recomp_image_wii_partition_read(h, 0, 0x100, out.data(), out.size(), error, sizeof(error)));
            CHECK(contains(error, "Wii common key 0"));
            CHECK(!recomp_image_supply_key(h, RECOMP_IMAGE_KEY_WII_COMMON, 3, w.common));
            CHECK(recomp_image_supply_key(h, RECOMP_IMAGE_KEY_WII_COMMON, 0, w.common));
            CHECK(recomp_image_wii_partition_read(h, 0, 0x100, out.data(), out.size(), error, sizeof(error)));
            CHECK(std::equal(out.begin(), out.end(), w.user.begin() + 0x100));
            Bytes head(0x100);
            CHECK(recomp_image_read_bytes(h, 0, head.data(), head.size()));
            CHECK(std::equal(head.begin(), head.end(), w.image.begin()));
            recomp_image_close(h);
        }
    }
    // Wii RVZ: no key needed for the partition view.
    {
        recomp_image_handle *h = recomp_image_open_ex(recomp_image::utf8_bytes((root / "zstd-128k-packed.rvz").u8string()).c_str(), error, sizeof(error));
        CHECK(h != nullptr);
        if (h) {
            CHECK(std::string(recomp_image_container(h)) == "rvz");
            Bytes out(0x9000);
            CHECK(recomp_image_wii_partition_read(h, 0, 0x100, out.data(), out.size(), error, sizeof(error)));
            CHECK(std::equal(out.begin(), out.end(), w.user.begin() + 0x100));
            Bytes all(kWiiSize);
            CHECK(recomp_image_read_bytes(h, 0, all.data(), all.size()));
            CHECK(all == wii_synth(true).image);
            recomp_image_close(h);
        }
    }
    // Wii U WUX through ImageReader and the C API.
    {
        const WiiUSynth s = wiiu_synth();
        recomp_image::ImageReader reader;
        CHECK(reader.Open(recomp_image::utf8_bytes((root / "disc.wux").u8string())));
        CHECK(std::string(reader.GetContainerName()) == "wux");
        CHECK(reader.GetByteSize() == WiiUDisc::kDiscSize);
        CHECK(reader.GetSectorCount() == WiiUDisc::kDiscSize / 2048);
        CHECK(reader.GetWiiUDisc() != nullptr);
        recomp_image_handle *h = recomp_image_open_ex(recomp_image::utf8_bytes((root / "disc.wux").u8string()).c_str(), error, sizeof(error));
        CHECK(h != nullptr);
        if (h) {
            CHECK(std::string(recomp_image_platform(h)) == "wiiu");
            CHECK(recomp_image_wiiu_partition_count(h, error, sizeof(error)) == -1);
            CHECK(contains(error, "Wii U disc key is required"));
            CHECK(recomp_image_supply_key(h, RECOMP_IMAGE_KEY_WIIU_DISC, 0, s.disc_key));
            CHECK(recomp_image_wiiu_partition_count(h, error, sizeof(error)) == 3);
            char name[64]; int ok = -1;
            CHECK(recomp_image_wiiu_partition_name(h, 2, name, sizeof(name), &ok));
            CHECK(std::string(name) == "GM0005000010101A00" && ok == 0);
            CHECK(recomp_image_wiiu_file_count(h, 2, error, sizeof(error)) == -1);
            CHECK(contains(error, "Wii U common key is required"));
            CHECK(recomp_image_supply_key(h, RECOMP_IMAGE_KEY_WIIU_COMMON, 0, s.common));
            const int files = recomp_image_wiiu_file_count(h, 2, error, sizeof(error));
            CHECK(files == 3);
            int index = -1;
            for (int i = 0; i < files; ++i) {
                char path[128]; uint64_t size = 0;
                if (recomp_image_wiiu_file_info(h, 2, i, path, sizeof(path), &size) && std::string(path) == "code/app.rpx") index = i;
            }
            CHECK(index >= 0);
            Bytes out(s.app.size());
            CHECK(recomp_image_wiiu_file_read(h, 2, index, 0, out.data(), out.size(), error, sizeof(error)));
            CHECK(out == s.app);
            recomp_image_close(h);
        }
    }
    // Containers that are not Nintendo discs report no platform.
    CHECK(std::string(recomp_image_platform(nullptr)).empty());
}

int main() {
    const fs::path root = fs::current_path();
    try {
        aes();
        wii(root);
        wiiu(root);
        api(root);
    } catch (const std::exception &e) {
        std::printf("FAIL uncaught: %s\n", e.what());
        ++g_failures;
    }
    if (g_failures) {
        std::printf("%d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("nintendo wii/wiiu: all checks passed\n");
    return 0;
}
