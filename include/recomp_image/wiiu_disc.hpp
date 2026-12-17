// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Matthew Stanley
#pragma once
#include "recomp_image/nintendo_disc.hpp"
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>
namespace recomp_image {

// Read-only Wii U optical disc image. Containers, chosen by content: WUD (a
// plain dump; a dump split into game_part1.wud, game_part2.wud, ... of equal
// size is joined when the first part is opened) and WUX (sector
// deduplication: little-endian header "WUX0", 0x1099D02E, sector size,
// uncompressed size, then one u32 per logical sector naming a stored sector).
// Byte reads (read_into/read/size) are the logical disc image, exactly as
// dumped (it is encrypted), and need no keys.
//
// Decrypted view (partitions(), files(), read_file()) follows the runtime key
// contract of NintendoKeys: the caller supplies the per-disc key (partition
// table and non-game partitions) and the Wii U common key (game partition
// title keys, decrypted in memory from the tickets stored in the SI
// partition) through supply_keys(). Nothing is stored, logged or written.
// Without the disc key, partitions() throws with a message naming the key;
// a game partition whose title key cannot be decrypted is listed with
// decryptable = false and a requirement. A wrong disc key is detected by the
// partition table magic, a wrong common key by the partition's FST magic, and
// hashed game data by its H0 hashes.
//
// Layout (from public descriptions and the behaviour of public tools): the
// partition table is the 0x8000 bytes at 0x18000, AES-128-CBC with the disc
// key and a zero IV (magic 0xCCA6E67B, count at 0x1C, 0x80-byte entries
// from 0x800: name, start sector at 0x20). Each partition starts with an
// unencrypted header (magic 0xCC93A4F5, FST size at 0x14, FST sector at
// 0x18). The FST lists clusters (offset and size in 0x8000-byte sectors from
// the partition start, hash mode at 0x14) and file entries (offsets in units
// of the FST's offset factor). Game (GM) partitions use the title key: the
// FST is CBC with a zero IV; hash mode 2 clusters are 0x10000-byte blocks of
// a 0x400-byte hash area (zero IV; H0 at 0, H1 at 0x140, H2 at 0x280) and
// 0xFC00 data bytes (IV = first 16 bytes of the block's H0 entry); other
// clusters are one CBC stream with IV = cluster index (big-endian u16 in
// bytes 0-1). Disc-key partitions (SI, UP, ...): each 0x10000-byte block of
// the FST restarts CBC with a zero IV, and each 0x10000-byte block of a
// cluster restarts CBC with IV = block index (big-endian u64 in bytes 8-15).
// These rules are proven here only against synthetic fixtures; no real Wii U
// disc image was available.
// One owner/thread per instance; malformed input throws std::runtime_error.
class WiiUDisc {
public:
    enum class Container { Wud, Wux };
    static constexpr uint64_t kDiscSize = 25025314816;  // 0x5D3A00000, a full dump
    struct Partition {
        std::string name;          // e.g. SI, UP..., GM0005000010101A00
        uint64_t offset = 0;       // partition start on the disc
        bool game = false;         // GM partition (title key) rather than disc key
        std::string title_id;      // GM: 16 hex digits from its ticket
        bool decryptable = false;
        std::string requirement;   // when not decryptable: what must be supplied
    };
    struct File {
        std::string path;          // '/'-separated, no leading slash
        uint64_t size = 0;
        uint32_t cluster = 0;
        uint64_t offset = 0;       // byte offset within the cluster's data
        bool stored = true;        // false for entries the FST marks as not on this disc
    };
    explicit WiiUDisc(const std::filesystem::path &path);
    ~WiiUDisc();
    WiiUDisc(const WiiUDisc &) = delete;
    WiiUDisc &operator=(const WiiUDisc &) = delete;
    // WUX magic, or "WUP-" at 0 with the disc magic 0xCC549EB9 at 0x10000.
    static bool probe(const std::filesystem::path &path) noexcept;
    Container container() const;
    const char *container_name() const;   // "wud" or "wux"
    uint64_t size() const;
    uint64_t source_size() const;
    std::string product_code() const;      // e.g. WUP-P-ARPE (from the first bytes)
    void read_into(uint64_t at, void *destination, uint64_t bytes);
    std::vector<unsigned char> read(uint64_t at, uint64_t bytes, uint64_t budget = 256u * 1024 * 1024);
    // Replaces the keys this disc may use (wiiu_disc and wiiu_common).
    void supply_keys(const NintendoKeys &keys);
    // True once a disc key is supplied (it may still be wrong; partitions()
    // checks it).
    bool disc_key_supplied() const;
    const std::vector<Partition> &partitions();
    const std::vector<File> &files(size_t partition);
    // Index into files(partition) for a '/'-separated path; throws if absent.
    size_t find_file(size_t partition, const std::string &path);
    void read_file(size_t partition, size_t file, uint64_t offset, void *destination, uint64_t bytes);
    struct Source;
    struct Volume;
private:
    void load_partitions();
    std::unique_ptr<Source> source_;
    Container container_ = Container::Wud;
    NintendoKeys keys_;
    bool loaded_ = false;
    std::vector<Partition> partitions_;
    std::vector<std::unique_ptr<Volume>> volumes_;
    std::string product_;
};

}
