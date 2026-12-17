// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Matthew Stanley
#pragma once
#include "recomp_image/byte_source.hpp"
#include <cstdint>
#include <filesystem>
#include <memory>
#include <vector>
namespace recomp_image {
// Read-only block-compressed ISO containers: CISO v1 (raw deflate), CISO v2
// (raw deflate or LZ4 per block) and ZISO (LZ4). Offsets and sizes are logical
// (decompressed) image bytes. One owner/thread per instance; the instance keeps
// one decoded block and its packed bytes, and never writes to the source.
class CompressedIso {
public:
    enum class Format { Ciso1, Ciso2, Ziso };
    explicit CompressedIso(const std::filesystem::path &path);
    // True when the file starts with a ZISO magic, or a CISO magic that is not
    // a GameCube sparse CISO (see is_gamecube_ciso_header). Never throws.
    static bool probe(const std::filesystem::path &path) noexcept;
    Format format() const { return format_; }
    uint64_t size() const { return size_; }
    uint32_t block_size() const { return block_size_; }
    uint32_t index_shift() const { return shift_; }
    uint64_t block_count() const { return index_.size() - 1; }
    uint64_t source_size() const { return source_.size(); }
    // Logical reads into caller storage. Throws std::runtime_error on an
    // out-of-range request or a malformed/truncated block.
    void read_into(uint64_t at, void *destination, uint64_t bytes);
    std::vector<unsigned char> read(uint64_t at, uint64_t bytes,
                                    uint64_t budget = 256u * 1024 * 1024);
private:
    const std::vector<unsigned char> &block(uint64_t number);
    ByteSource source_;
    Format format_ = Format::Ciso1;
    uint64_t size_ = 0;
    uint32_t block_size_ = 0;
    uint32_t shift_ = 0;
    std::vector<uint32_t> index_;
    std::vector<unsigned char> decoded_, packed_;
    uint64_t cached_ = UINT64_MAX;
};

// "CISO" is shared by the PSP block-compressed format and the GameCube sparse
// format. Bytes 4-7 are the PSP header size (0x18, or 0 from early writers)
// or the GameCube block size (never 0 or 0x18), so they decide the format.
// True for a GameCube CISO header; needs at least 8 bytes.
bool is_gamecube_ciso_header(const unsigned char *header, size_t size) noexcept;

// A cooked 2048-byte disc image: a plain ISO file or any CompressedIso format,
// selected by content (magic), never by file name. A partial trailing sector
// is not addressable. A GameCube CISO is rejected (open it as NintendoDisc).
class IsoImage {
public:
    static constexpr uint32_t kSectorSize = 2048;
    explicit IsoImage(const std::filesystem::path &path);
    bool compressed() const { return compressed_ != nullptr; }
    const CompressedIso *container() const { return compressed_.get(); }
    uint64_t size() const;
    uint64_t source_size() const;
    uint32_t sector_count() const;
    void read_into(uint64_t at, void *destination, uint64_t bytes);
    void read_sectors(uint32_t lba, uint32_t count, void *destination);
private:
    std::unique_ptr<CompressedIso> compressed_;
    std::unique_ptr<ByteSource> plain_;
};

// Decoders exposed for component tests and other block-container profiles.
// Each fills exactly `output_size` bytes or throws std::runtime_error; input
// bytes after a complete block (writer alignment padding) are ignored.
void inflate_raw_block(const unsigned char *input, size_t input_size,
                       unsigned char *output, size_t output_size);
void lz4_decode_block(const unsigned char *input, size_t input_size,
                      unsigned char *output, size_t output_size);
}
