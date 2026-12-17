// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Matthew Stanley. See PROVENANCE.md.
#ifndef RECOMP_IMAGE_XDVDFS_VOLUME_HPP
#define RECOMP_IMAGE_XDVDFS_VOLUME_HPP
/* Bounded, read-only nested XDVDFS volume (Xbox and Xbox 360 game discs).
 * The C++ counterpart of python/recomp_image/xdvdfs.py Volume.entries(): the
 * complete directory index is built and validated once at open, then files are
 * looked up by path and read by byte range. Format: public XDVDFS descriptor and
 * directory-tree layout. No extraction, executable admission or patching. */
#include "byte_source.hpp"
#include <algorithm>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <set>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <utility>
#include <vector>
namespace recomp_image {
struct XdvdfsEntry {
    // '/'-separated path from the volume root. Names are the disc's raw
    // Windows-1252 bytes; they are never used as host filesystem paths.
    std::string path;
    uint64_t offset;  // physical source byte offset of the extent
    uint32_t size;    // logical length in bytes
    bool directory;
};
class XdvdfsVolume {
public:
    static constexpr uint64_t sector = 2048;
    static constexpr uint32_t max_table = 64u * 1024 * 1024;
    static constexpr size_t max_entries = 100000;
    static constexpr unsigned max_depth = 32;
    static constexpr size_t max_path = 30000;
    // Game partition locations: whole volume, original Xbox (XGD1), Xbox 360
    // XGD2 and XGD3. The first location with both descriptor magics wins.
    static constexpr uint64_t partitions[4] = {0, 0x18300000, 0x0fd90000, 0x02080000};

    explicit XdvdfsVolume(const std::filesystem::path &path) : source_(path) {
        static constexpr char magic[] = "MICROSOFT*XBOX*MEDIA";
        bool found = false;
        uint64_t root = 0;
        uint32_t root_size = 0;
        for (const auto candidate : partitions) {
            if (candidate + 33 * sector > source_.size()) continue;
            unsigned char header[sector];
            source_.read_into(candidate + 32 * sector, header, sector);
            if (!std::memcmp(header, magic, 20) && !std::memcmp(header + sector - 20, magic, 20)) {
                base_ = candidate;
                root = base_ + uint64_t(le32(header + 20)) * sector;
                root_size = le32(header + 24);
                found = true;
                break;
            }
        }
        if (!found) throw std::runtime_error("Not an Xbox XDVDFS disc image");
        if (root_size < 14 || root_size > max_table)
            throw std::runtime_error("Xbox disc root directory is invalid");
        extent(root, root_size);
        index(root, root_size);
    }
    uint64_t source_size() const { return source_.size(); }
    uint64_t partition_base() const { return base_; }
    const std::vector<XdvdfsEntry> &entries() const { return entries_; }
    // Lookup accepts '/' or '\\' separators, ignores leading/trailing/repeated
    // separators and compares names case-insensitively (ASCII and the
    // single-byte Windows-1252 letter pairs). The root itself has no entry.
    const XdvdfsEntry *find(std::string_view path) const {
        const auto key = normalized(path);
        if (key.empty()) return nullptr;
        const auto found = lookup_.find(key);
        return found == lookup_.end() ? nullptr : &entries_[found->second];
    }
    // Byte reads inside one file extent; directories are refused. A request
    // past the logical end fails rather than returning a short read.
    void read(const XdvdfsEntry &entry, uint64_t offset, void *destination, uint64_t bytes) {
        if (entry.directory) throw std::runtime_error("Xbox disc entry is a directory");
        if (offset > entry.size || bytes > entry.size - offset)
            throw std::runtime_error("Xbox disc read is outside the file");
        source_.read_into(entry.offset + offset, destination, bytes);
    }
    std::vector<unsigned char> read_file(const XdvdfsEntry &entry, uint64_t budget = 256u * 1024 * 1024) {
        if (entry.directory || entry.size > budget)
            throw std::runtime_error("Xbox disc entry is a directory or exceeds the read budget");
        std::vector<unsigned char> bytes(entry.size);
        read(entry, 0, bytes.data(), bytes.size());
        return bytes;
    }

private:
    static uint32_t le32(const unsigned char *p) {
        return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
    }
    static uint32_t le16(const unsigned char *p) { return p[0] | uint32_t(p[1]) << 8; }
    static unsigned char fold(unsigned char c) {
        if (c >= 'A' && c <= 'Z') return c + 32;
        if (c >= 0xC0 && c <= 0xDE && c != 0xD7) return c + 32;
        switch (c) {
        case 0x8A: return 0x9A;
        case 0x8C: return 0x9C;
        case 0x8E: return 0x9E;
        case 0x9F: return 0xFF;
        default: return c;
        }
    }
    static std::string normalized(std::string_view path) {
        std::string out;
        size_t at = 0;
        while (at < path.size()) {
            while (at < path.size() && (path[at] == '/' || path[at] == '\\')) ++at;
            size_t end = at;
            while (end < path.size() && path[end] != '/' && path[end] != '\\') ++end;
            if (end > at) {
                if (!out.empty()) out += '/';
                for (size_t i = at; i < end; ++i) out += char(fold((unsigned char)path[i]));
            }
            at = end;
        }
        return out;
    }
    // Same name policy as the Python volume: Windows-1252, no control or
    // reserved punctuation, no dot names/trailing dot or space, no device names.
    static void check_name(const unsigned char *name, unsigned n) {
        auto unsafe = [] { return std::runtime_error("Xbox disc contains an unsafe filename"); };
        if ((n == 1 && name[0] == '.') || (n == 2 && name[0] == '.' && name[1] == '.')) throw unsafe();
        if (name[n - 1] == '.' || name[n - 1] == ' ') throw unsafe();
        for (unsigned i = 0; i < n; ++i) {
            const unsigned char c = name[i];
            if (c == 0x81 || c == 0x8D || c == 0x8F || c == 0x90 || c == 0x9D)
                throw std::runtime_error("Disc filename has an unsupported encoding");
            if (c < 32 || c == 127 || std::strchr("<>:\"/\\|?*", c)) throw unsafe();
        }
        unsigned stem = 0;
        while (stem < n && name[stem] != '.') ++stem;
        std::string base;
        for (unsigned i = 0; i < stem; ++i) base += char(fold(name[i]));
        static const char *const reserved[] = {"con", "prn", "aux", "nul"};
        for (const auto *word : reserved)
            if (base == word) throw unsafe();
        if (base.size() == 4 && (base.compare(0, 3, "com") == 0 || base.compare(0, 3, "lpt") == 0)) {
            const unsigned char d = (unsigned char)base[3];
            if ((d >= '1' && d <= '9') || d == 0xB9 || d == 0xB2 || d == 0xB3) throw unsafe();
        }
    }
    void extent(uint64_t offset, uint64_t size) const {
        if (offset > source_.size() || size > source_.size() - offset)
            throw std::runtime_error("Xbox disc contains a truncated or out-of-bounds extent");
    }
    struct Pending { std::string prefix; uint64_t offset; uint32_t size; unsigned depth; };
    void table(const Pending &dir, std::vector<Pending> &pending,
               std::vector<std::pair<uint64_t, uint64_t>> &extents) {
        if (dir.size < 14 || dir.size > max_table) throw std::runtime_error("Xbox disc directory table is invalid");
        const auto data = source_.read(dir.offset, dir.size, max_table);
        std::vector<uint32_t> nodes = {0};
        std::set<uint32_t> seen;
        std::set<std::string> names;
        std::vector<std::pair<uint32_t, uint32_t>> records;
        while (!nodes.empty()) {
            const uint32_t at = nodes.back();
            nodes.pop_back();
            if (seen.count(at) || uint64_t(at) + 14 > dir.size || seen.size() >= max_entries)
                throw std::runtime_error("Xbox disc directory has a cycle or invalid node");
            seen.insert(at);
            const unsigned char *p = data.data() + at;
            const unsigned n = p[13];
            const uint64_t end = uint64_t(at) + 14 + n;
            if (!n || end > dir.size) throw std::runtime_error("Xbox disc directory record is truncated");
            check_name(p + 14, n);
            std::string name(reinterpret_cast<const char *>(p + 14), n);
            std::string folded;
            for (const unsigned char c : name) folded += char(fold(c));
            if (!names.insert(folded).second) throw std::runtime_error("Xbox disc contains colliding filenames");
            records.emplace_back(at, uint32_t(end));
            const uint64_t start = base_ + uint64_t(le32(p + 4)) * sector;
            const uint32_t length = le32(p + 8);
            extent(start, length);
            const bool directory = (p[12] & 0x10) != 0;
            std::string path = dir.prefix + name;
            if (path.size() > max_path || entries_.size() >= max_entries)
                throw std::runtime_error("Xbox disc exceeds path or entry limits");
            lookup_.emplace(normalized(path), entries_.size());
            entries_.push_back({path, start, length, directory});
            if (length) extents.emplace_back(start, start + length);
            if (directory && length) pending.push_back({path + '/', start, length, dir.depth + 1});
            for (const uint32_t child : {le16(p), le16(p + 2)})
                if (child) nodes.push_back(child * 4);
        }
        std::sort(records.begin(), records.end());
        for (size_t i = 1; i < records.size(); ++i)
            if (records[i].first < records[i - 1].second)
                throw std::runtime_error("Xbox disc directory records overlap");
    }
    void index(uint64_t root, uint32_t root_size) {
        std::vector<Pending> pending = {{"", root, root_size, 0}};
        std::set<std::pair<uint64_t, uint32_t>> visited;
        std::vector<std::pair<uint64_t, uint64_t>> extents = {{root, root + root_size}};
        while (!pending.empty()) {
            const Pending dir = pending.back();
            pending.pop_back();
            if (dir.depth > max_depth || !visited.insert({dir.offset, dir.size}).second)
                throw std::runtime_error("Xbox disc has a directory cycle or excessive depth");
            table(dir, pending, extents);
        }
        std::sort(extents.begin(), extents.end());
        for (size_t i = 1; i < extents.size(); ++i)
            if (extents[i].first < extents[i - 1].second)
                throw std::runtime_error("Xbox disc file or directory extents overlap");
    }
    ByteSource source_;
    uint64_t base_ = 0;
    std::vector<XdvdfsEntry> entries_;
    std::unordered_map<std::string, size_t> lookup_;
};
}
#endif
