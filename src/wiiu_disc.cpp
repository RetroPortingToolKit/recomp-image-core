// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Matthew Stanley
// Wii U disc images: WUD/WUX containers and the key-gated decrypted view.
// Independently written from public descriptions of the Wii U disc layout
// (WiiUBrew) and the observable behaviour of public tools; no code is copied.
// See wiiu_disc.hpp for the layout and the key contract.
#include "recomp_image/wiiu_disc.hpp"
#include "nintendo_internal.hpp"
#include "host_path.hpp"
#include <algorithm>
#include <cctype>
#include <cstdio>
#include <cstring>
#include <system_error>

namespace recomp_image {
using namespace nintendo_detail;

namespace {
constexpr uint32_t kWuxMagic0 = 0x30585557u;  // "WUX0" little-endian
constexpr uint32_t kWuxMagic1 = 0x1099D02Eu;
constexpr uint32_t kDiscMagic = 0xCC549EB9u;  // at 0x10000
constexpr uint32_t kTableMagic = 0xCCA6E67Bu;
constexpr uint32_t kPartitionMagic = 0xCC93A4F5u;
constexpr uint64_t kSector = 0x8000;
constexpr uint64_t kTableOffset = 0x18000;
constexpr uint64_t kBlock = 0x10000;          // disc-key blocks and hashed blocks
constexpr uint64_t kHashedData = 0xFC00;
constexpr uint64_t kHashArea = 0x400;
constexpr uint64_t kTableBudget = 256u * 1024 * 1024;
constexpr uint64_t kFstBudget = 64u * 1024 * 1024;

std::string lower(std::string s) {
    for (char &c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

// game_part1.wud opens the whole numbered set.
std::vector<std::filesystem::path> wud_parts(const std::filesystem::path &path) {
    std::vector<std::filesystem::path> parts{path};
    if (lower(utf8_bytes(path.filename().u8string())) != "game_part1.wud") return parts;
    for (int i = 2; i < 100; ++i) {
        const std::filesystem::path next = path.parent_path() / ("game_part" + std::to_string(i) + ".wud");
        std::error_code error;
        if (!std::filesystem::is_regular_file(next, error)) break;
        parts.push_back(next);
    }
    return parts;
}
} // namespace

struct WiiUDisc::Source {
    virtual ~Source() = default;
    virtual uint64_t size() const = 0;
    virtual uint64_t source_size() const = 0;
    virtual void read(uint64_t at, unsigned char *out, uint64_t bytes) = 0;
};

namespace {
struct WudSource final : WiiUDisc::Source {
    explicit WudSource(const std::filesystem::path &path) : source(wud_parts(path)) {}
    uint64_t size() const override { return source.size(); }
    uint64_t source_size() const override { return source.size(); }
    void read(uint64_t at, unsigned char *out, uint64_t bytes) override { source.read_into(at, out, bytes); }
    SplitSource source;
};

struct WuxSource final : WiiUDisc::Source {
    explicit WuxSource(const std::filesystem::path &path) : source(path) {
        unsigned char h[0x20];
        if (source.size() < sizeof(h)) fail("WUX header is truncated");
        source.read_into(0, h, sizeof(h));
        if (le32(h) != kWuxMagic0 || le32(h + 4) != kWuxMagic1) fail("Not a WUX image");
        sector = le32(h + 8);
        logical = le64(h + 0x10);
        if (sector < 0x100 || sector >= 0x10000000u) fail("WUX sector size is invalid");
        if (logical == 0 || logical > 64ull * 1024 * 1024 * 1024) fail("WUX image size is invalid");
        const uint64_t entries = (logical + sector - 1) / sector;
        if (entries * 4 > kTableBudget) fail("WUX sector table exceeds its resource bound");
        if (0x20 + entries * 4 > source.size()) fail("WUX sector table is truncated");
        std::vector<unsigned char> raw = source.read(0x20, entries * 4, kTableBudget);
        base = (0x20 + entries * 4 + sector - 1) / sector * sector;
        if (base > source.size()) fail("WUX sector data is truncated");
        const uint64_t stored = (source.size() - base) / sector;
        table.resize(size_t(entries));
        for (uint64_t i = 0; i < entries; ++i) {
            table[size_t(i)] = le32(raw.data() + 4 * i);
            if (table[size_t(i)] >= stored) fail("WUX sector table points past the stored sectors");
        }
    }
    uint64_t size() const override { return logical; }
    uint64_t source_size() const override { return source.size(); }
    void read(uint64_t at, unsigned char *out, uint64_t bytes) override {
        while (bytes) {
            const uint64_t index = at / sector, offset = at % sector;
            const uint64_t take = std::min<uint64_t>(bytes, sector - offset);
            source.read_into(base + uint64_t(table[size_t(index)]) * sector + offset, out, take);
            out += take; at += take; bytes -= take;
        }
    }
    ByteSource source;
    uint32_t sector = 0;
    uint64_t logical = 0, base = 0;
    std::vector<uint32_t> table;
};
} // namespace

struct WiiUDisc::Volume {
    struct Cluster { uint64_t offset = 0, size = 0; unsigned mode = 0; };
    bool game = false;
    uint64_t start = 0;
    uint32_t factor = 1;
    std::unique_ptr<NintendoAes128> aes;
    std::vector<Cluster> clusters;
    std::vector<WiiUDisc::File> files;
    // One decrypted block, reused by sequential reads.
    uint32_t cached_cluster = UINT32_MAX;
    uint64_t cached_block = UINT64_MAX;
    std::vector<unsigned char> block, plain;
};

namespace {
using Volume = WiiUDisc::Volume;

// FST: "FST\0", offset factor (0x04), cluster count (0x08); 0x20-byte cluster
// entries {offset, size (sectors), owner title, group, hash mode (0x14)};
// then 0x10-byte file entries {type << 24 | name offset, offset or parent,
// size or end index, flags, cluster}; then the name table.
void parse_fst(Volume &v, const std::vector<unsigned char> &fst) {
    if (fst.size() < 0x20 || be32(fst.data()) != 0x46535400u) fail("Wii U FST header is invalid");
    v.factor = be32(fst.data() + 4);
    const uint64_t count = be32(fst.data() + 8);
    if (v.factor == 0 || count >= 0x1000) fail("Wii U FST header is invalid");
    const uint64_t entries_at = 0x20 + count * 0x20;
    if (entries_at + 0x10 > fst.size()) fail("Wii U FST is truncated");
    for (uint64_t i = 0; i < count; ++i) {
        const unsigned char *c = fst.data() + 0x20 + i * 0x20;
        Volume::Cluster cluster;
        cluster.offset = uint64_t(be32(c)) * kSector;
        cluster.size = uint64_t(be32(c + 4)) * kSector;
        cluster.mode = c[0x14];
        v.clusters.push_back(cluster);
    }
    const unsigned char *root = fst.data() + entries_at;
    if (!(root[0] & 1)) fail("Wii U FST root is not a directory");
    const uint64_t total = be32(root + 8);
    if (total == 0 || entries_at + total * 0x10 > fst.size()) fail("Wii U FST is truncated");
    const uint64_t names_at = entries_at + total * 0x10;
    auto name_of = [&](const unsigned char *e) {
        const uint64_t at = names_at + (be32(e) & 0xFFFFFFu);
        if (at >= fst.size()) fail("Wii U FST name is outside its table");
        const unsigned char *p = fst.data() + at;
        const size_t limit = size_t(fst.size() - at);
        const size_t length = size_t(std::find(p, p + limit, 0) - p);
        if (length == limit) fail("Wii U FST name is not terminated");
        return std::string(reinterpret_cast<const char *>(p), length);
    };
    struct Dir { uint64_t end; std::string prefix; };
    std::vector<Dir> stack{{total, ""}};
    for (uint64_t i = 1; i < total; ++i) {
        while (stack.size() > 1 && i >= stack.back().end) stack.pop_back();
        const unsigned char *e = fst.data() + entries_at + i * 0x10;
        const std::string name = name_of(e);
        if (e[0] & 1) {
            const uint64_t end = be32(e + 8);
            if (end <= i || end > stack.back().end) fail("Wii U FST directory is malformed");
            stack.push_back(Dir{end, stack.back().prefix + name + "/"});
            continue;
        }
        WiiUDisc::File f;
        f.path = stack.back().prefix + name;
        f.offset = uint64_t(be32(e + 4)) * v.factor;
        f.size = be32(e + 8);
        f.cluster = be16(e + 0x0E);
        f.stored = !(e[0] & 0x80);
        if (f.stored && f.cluster >= v.clusters.size()) fail("Wii U FST file names an unknown cluster");
        v.files.push_back(f);
    }
}

void be64_iv(unsigned char iv[16], uint64_t value) {
    std::memset(iv, 0, 16);
    for (int i = 0; i < 8; ++i) iv[8 + i] = static_cast<unsigned char>(value >> (56 - 8 * i));
}

// Reads decrypted file bytes (see wiiu_disc.hpp for the per-partition rules).
void volume_read(WiiUDisc::Source &source, uint64_t disc_size, Volume &v, const WiiUDisc::File &f, uint64_t offset,
                 unsigned char *out, uint64_t bytes) {
    if (offset > f.size || bytes > f.size - offset || (bytes && !out))
        fail("Wii U file read is outside the file");
    if (!f.stored) fail("Wii U file " + f.path + " is not stored on this disc");
    const Volume::Cluster &cluster = v.clusters[f.cluster];
    const uint64_t base = v.start + cluster.offset;
    uint64_t pos = f.offset + offset;
    static const unsigned char zero_iv[16] = {};
    while (bytes) {
        uint64_t block_size, data_offset, block_index;
        if (v.game && cluster.mode == 2) {
            block_index = pos / kHashedData;
            data_offset = pos % kHashedData;
            block_size = kHashedData;
        } else if (v.game) {
            block_index = pos / kSector;
            data_offset = pos % kSector;
            block_size = kSector;
        } else {
            block_index = pos / kBlock;
            data_offset = pos % kBlock;
            block_size = kBlock;
        }
        if (v.cached_cluster != f.cluster || v.cached_block != block_index) {
            v.cached_cluster = UINT32_MAX;
            const uint64_t raw = v.game && cluster.mode == 2 ? kBlock : block_size;
            const uint64_t at = base + block_index * raw;
            if (at > disc_size || raw > disc_size - at) fail("Wii U cluster data lies outside the disc");
            v.block.resize(size_t(raw));
            v.plain.resize(size_t(block_size));
            source.read(at, v.block.data(), raw);
            if (v.game && cluster.mode == 2) {
                unsigned char hashes[kHashArea], digest[20];
                v.aes->cbc_decrypt(zero_iv, v.block.data(), hashes, sizeof(hashes));
                const unsigned char *h0 = hashes + (block_index % 16) * 20;
                v.aes->cbc_decrypt(h0, v.block.data() + kHashArea, v.plain.data(), size_t(kHashedData));
                nintendo_sha1(v.plain.data(), size_t(kHashedData), digest);
                if (std::memcmp(digest, h0, 20)) fail("Wii U hashed block does not match its H0 hash");
            } else if (v.game) {
                unsigned char iv[16] = {};
                if (block_index == 0) {
                    iv[0] = static_cast<unsigned char>(f.cluster >> 8);
                    iv[1] = static_cast<unsigned char>(f.cluster);
                } else {
                    source.read(at - 16, iv, 16);
                }
                v.aes->cbc_decrypt(iv, v.block.data(), v.plain.data(), v.plain.size());
            } else {
                unsigned char iv[16];
                be64_iv(iv, block_index);
                v.aes->cbc_decrypt(iv, v.block.data(), v.plain.data(), v.plain.size());
            }
            v.cached_cluster = f.cluster;
            v.cached_block = block_index;
        }
        const uint64_t take = std::min<uint64_t>(bytes, block_size - data_offset);
        std::memcpy(out, v.plain.data() + data_offset, size_t(take));
        out += take; pos += take; bytes -= take;
    }
}

} // namespace

bool WiiUDisc::probe(const std::filesystem::path &path) noexcept {
    try {
        ByteSource source(path);
        unsigned char h[8] = {};
        if (source.size() < 8) return false;
        source.read_into(0, h, 8);
        if (le32(h) == kWuxMagic0 && le32(h + 4) == kWuxMagic1) return true;
        if (std::memcmp(h, "WUP-", 4) || source.size() < 0x10004) return false;
        unsigned char m[4];
        source.read_into(0x10000, m, 4);
        return be32(m) == kDiscMagic;
    } catch (...) {
        return false;
    }
}

WiiUDisc::WiiUDisc(const std::filesystem::path &path) {
    unsigned char h[8] = {};
    {
        ByteSource probe_source(path);
        if (probe_source.size() < 8) fail("Wii U disc image is truncated");
        probe_source.read_into(0, h, 8);
    }
    if (le32(h) == kWuxMagic0 && le32(h + 4) == kWuxMagic1) {
        container_ = Container::Wux;
        source_ = std::make_unique<WuxSource>(path);
    } else {
        container_ = Container::Wud;
        source_ = std::make_unique<WudSource>(path);
    }
    if (source_->size() < kTableOffset + kSector) fail("Wii U disc image is truncated");
    unsigned char head[22], magic[4];
    source_->read(0, head, sizeof(head));
    source_->read(0x10000, magic, 4);
    if (std::memcmp(head, "WUP-", 4) || be32(magic) != kDiscMagic) fail("Not a Wii U disc image");
    for (unsigned char c : head) {
        if (!c) break;
        if (c < 0x20 || c > 0x7E) fail("Wii U product code is invalid");
        product_.push_back(static_cast<char>(c));
    }
}

WiiUDisc::~WiiUDisc() = default;

WiiUDisc::Container WiiUDisc::container() const { return container_; }
const char *WiiUDisc::container_name() const { return container_ == Container::Wux ? "wux" : "wud"; }
uint64_t WiiUDisc::size() const { return source_->size(); }
uint64_t WiiUDisc::source_size() const { return source_->source_size(); }
std::string WiiUDisc::product_code() const { return product_; }

void WiiUDisc::read_into(uint64_t at, void *destination, uint64_t bytes) {
    if (at > size() || bytes > size() - at || (bytes && !destination)) fail("Image extent is truncated or invalid");
    if (bytes) source_->read(at, static_cast<unsigned char *>(destination), bytes);
}

std::vector<unsigned char> WiiUDisc::read(uint64_t at, uint64_t bytes, uint64_t budget) {
    if (at > size() || bytes > size() - at || bytes > budget || bytes > SIZE_MAX)
        fail("Image extent is truncated or invalid");
    std::vector<unsigned char> out(static_cast<size_t>(bytes));
    read_into(at, out.data(), bytes);
    return out;
}

void WiiUDisc::supply_keys(const NintendoKeys &keys) {
    keys_ = keys;
    loaded_ = false;
    partitions_.clear();
    volumes_.clear();
}

bool WiiUDisc::disc_key_supplied() const { return keys_.wiiu_disc.present; }

void WiiUDisc::load_partitions() {
    if (loaded_) return;
    if (!keys_.wiiu_disc.present)
        fail("Wii U disc key is required to decrypt the partition table; supply it with WiiUDisc::supply_keys");
    std::vector<unsigned char> table(static_cast<size_t>(kSector));
    source_->read(kTableOffset, table.data(), table.size());
    static const unsigned char zero_iv[16] = {};
    NintendoAes128 disc(keys_.wiiu_disc.bytes);
    disc.cbc_decrypt(zero_iv, table.data(), table.data(), table.size());
    if (be32(table.data()) != kTableMagic) fail("Wii U disc key does not decrypt the partition table");
    if (be32(table.data() + 4) != kSector) fail("Wii U partition table block size is unsupported");
    const uint32_t count = be32(table.data() + 0x1C);
    if (count > (kSector - 0x800) / 0x80) fail("Wii U partition table is invalid");
    std::vector<Partition> parts;
    std::vector<std::unique_ptr<Volume>> volumes;
    for (uint32_t i = 0; i < count; ++i) {
        const unsigned char *e = table.data() + 0x800 + 0x80 * i;
        Partition p;
        for (int k = 0; k < 31 && e[k]; ++k) {
            if (e[k] < 0x20 || e[k] > 0x7E) fail("Wii U partition name is invalid");
            p.name.push_back(static_cast<char>(e[k]));
        }
        p.offset = uint64_t(be32(e + 0x20)) * kSector;
        p.game = p.name.compare(0, 2, "GM") == 0;
        if (p.offset > size() || 0x80 > size() - p.offset) fail("Wii U partition lies outside the disc");
        parts.push_back(p);
        volumes.push_back(nullptr);
    }
    // Disc-key partitions: FST blocks of 0x10000 bytes each restart CBC with a zero IV.
    auto open_volume = [&](size_t index, const unsigned char key[16], bool game) {
        const Partition &p = parts[index];
        unsigned char header[0x40];
        source_->read(p.offset, header, sizeof(header));
        if (be32(header) != kPartitionMagic) fail("Wii U partition " + p.name + " header is invalid");
        const uint64_t fst_size = be32(header + 0x14);
        const uint64_t fst_at = p.offset + uint64_t(be32(header + 0x18)) * kSector;
        const uint64_t padded = (fst_size + 15) & ~uint64_t(15);
        if (fst_size < 0x30 || padded > kFstBudget) fail("Wii U partition " + p.name + " FST size is invalid");
        if (fst_at > size() || padded > size() - fst_at) fail("Wii U partition " + p.name + " FST lies outside the disc");
        auto v = std::make_unique<Volume>();
        v->game = game;
        v->start = p.offset;
        v->aes = std::make_unique<NintendoAes128>(key);
        std::vector<unsigned char> fst(static_cast<size_t>(padded));
        source_->read(fst_at, fst.data(), fst.size());
        if (game) {
            v->aes->cbc_decrypt(zero_iv, fst.data(), fst.data(), fst.size());
        } else {
            for (uint64_t at = 0; at < padded; at += kBlock)
                v->aes->cbc_decrypt(zero_iv, fst.data() + at, fst.data() + at,
                                    size_t(std::min<uint64_t>(kBlock, padded - at)));
        }
        fst.resize(size_t(fst_size));
        if (fst.size() < 4 || be32(fst.data()) != 0x46535400u) return std::unique_ptr<Volume>();
        parse_fst(*v, fst);
        return v;
    };
    for (size_t i = 0; i < parts.size(); ++i) {
        if (parts[i].game) continue;
        volumes[i] = open_volume(i, keys_.wiiu_disc.bytes, false);
        if (!volumes[i]) fail("Wii U partition " + parts[i].name + " FST does not decrypt with the disc key");
        parts[i].decryptable = true;
    }
    // Game partitions: tickets live in the SI partition as <dir>/title.tik.
    size_t si = parts.size();
    for (size_t i = 0; i < parts.size(); ++i)
        if (parts[i].name.compare(0, 2, "SI") == 0) { si = i; break; }
    struct Ticket { std::string title; unsigned char key[16]; unsigned char id[8]; };
    std::vector<Ticket> tickets;
    if (si < parts.size()) {
        Volume &v = *volumes[si];
        for (size_t f = 0; f < v.files.size(); ++f) {
            const std::string &path = v.files[f].path;
            const size_t slash = path.find('/');
            if (slash == std::string::npos || path.substr(slash + 1) != "title.tik") continue;
            if (v.files[f].size < 0x1F2) fail("Wii U ticket " + path + " is truncated");
            std::vector<unsigned char> tik(size_t(v.files[f].size));
            volume_read(*source_, size(), v, v.files[f], 0, tik.data(), tik.size());
            Ticket t;
            std::memcpy(t.key, tik.data() + 0x1BF, 16);
            std::memcpy(t.id, tik.data() + 0x1DC, 8);
            char hex[17];
            for (int k = 0; k < 8; ++k) std::snprintf(hex + 2 * k, 3, "%02X", t.id[k]);
            t.title = hex;
            tickets.push_back(t);
        }
    }
    for (size_t i = 0; i < parts.size(); ++i) {
        Partition &p = parts[i];
        if (!p.game) continue;
        const Ticket *ticket = nullptr;
        for (const Ticket &t : tickets)
            if (p.name.compare(2, 16, t.title) == 0) { ticket = &t; break; }
        if (!ticket) {
            p.requirement = si < parts.size() ? "the SI partition holds no ticket for this partition"
                                              : "the disc has no SI partition with this partition's ticket";
            continue;
        }
        p.title_id = ticket->title;
        if (!keys_.wiiu_common.present) {
            p.requirement = "Wii U common key is required; supply it with WiiUDisc::supply_keys";
            continue;
        }
        // Title key = AES-128-CBC-decrypt(common key, IV = title ID || 0^8).
        unsigned char iv[16] = {}, title_key[16];
        std::memcpy(iv, ticket->id, 8);
        {
            NintendoAes128 common(keys_.wiiu_common.bytes);
            common.cbc_decrypt(iv, ticket->key, title_key, 16);
        }
        volumes[i] = open_volume(i, title_key, true);
        wipe(title_key, sizeof(title_key));
        if (!volumes[i]) {
            p.requirement = "the supplied Wii U common key does not decrypt this partition (FST magic mismatch)";
            continue;
        }
        p.decryptable = true;
    }
    partitions_ = std::move(parts);
    volumes_ = std::move(volumes);
    loaded_ = true;
}

const std::vector<WiiUDisc::Partition> &WiiUDisc::partitions() {
    load_partitions();
    return partitions_;
}

const std::vector<WiiUDisc::File> &WiiUDisc::files(size_t partition) {
    load_partitions();
    if (partition >= partitions_.size()) fail("Wii U partition index is out of range");
    if (!partitions_[partition].decryptable)
        fail("Wii U partition " + partitions_[partition].name + " cannot be decrypted: " + partitions_[partition].requirement);
    return volumes_[partition]->files;
}

size_t WiiUDisc::find_file(size_t partition, const std::string &path) {
    const std::vector<File> &list = files(partition);
    for (size_t i = 0; i < list.size(); ++i)
        if (list[i].path == path) return i;
    fail("Wii U file not found: " + path);
}

void WiiUDisc::read_file(size_t partition, size_t file, uint64_t offset, void *destination, uint64_t bytes) {
    const std::vector<File> &list = files(partition);
    if (file >= list.size()) fail("Wii U file index is out of range");
    volume_read(*source_, size(), *volumes_[partition], list[file], offset, static_cast<unsigned char *>(destination), bytes);
}

} // namespace recomp_image
