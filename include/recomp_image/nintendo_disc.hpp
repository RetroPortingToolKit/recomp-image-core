// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Matthew Stanley
#pragma once
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <string>
#include <vector>
namespace recomp_image {

// GameCube/Wii padding generator: a lagged Fibonacci generator (xor, j = 32,
// k = 521) re-seeded for every 32 KiB disc sector. Used to regenerate the
// pseudorandom padding that RVZ packs and that NKit removes.
class NintendoJunk {
public:
    static constexpr uint32_t kSectorBytes = 0x8000;
    static constexpr size_t kSeedWords = 17;
    // Seed from 17 explicit words (RVZ stores them big-endian; pass values).
    void seed(const uint32_t words[kSeedWords]);
    // Standard disc seed for the sector holding `offset`, then skip to
    // `offset` within that sector. `id` is the first four game-ID bytes.
    void seed_disc(const unsigned char id[4], unsigned disc_number, uint64_t offset);
    void skip(uint64_t bytes);
    void fill(unsigned char *out, size_t bytes);
    // Disc padding for [offset, offset + bytes), re-seeding at each sector.
    static void disc_junk(const unsigned char id[4], unsigned disc_number, uint64_t offset,
                          unsigned char *out, size_t bytes);
private:
    void initialise();
    void forward();
    void render();
    uint32_t words_[521] = {};
    unsigned char bytes_[521 * 4] = {};
    size_t position_ = 0;
};

// Read-only GameCube optical disc image. The container is chosen by content,
// never by file name: plain GCM/ISO, GameCube CISO (sparse block map), GCZ
// (Dolphin zlib blocks), WIA and RVZ (none/purge/bzip2/LZMA/LZMA2/Zstandard,
// RVZ junk packing). A legacy NKit v1 image (plain or inside GCZ/WIA/RVZ) is
// presented as its restored original disc: removed padding is regenerated,
// the FST and DOL offsets are restored, and the CRC32 of the complete restored
// image is checked against the NKit header before the constructor returns.
// With Options::verification_cache set, a successful check is recorded there
// (keyed by absolute path, size, modification time and recorded CRC32) and a
// later open of the unchanged file trusts that record; any change re-verifies.
// Offsets and sizes are logical disc bytes. One owner/thread per instance;
// the source file is never written. Malformed input throws std::runtime_error.
class NintendoDisc {
public:
    enum class Container { Plain, GameCubeCiso, Gcz, Wia, Rvz };
    static constexpr uint64_t kGameCubeDiscSize = 1459978240;  // 0x57058000
    struct Options {
        // Writable directory for NKit verification stamps; empty = verify on
        // every open. Never used for anything else.
        std::filesystem::path verification_cache;
    };
    explicit NintendoDisc(const std::filesystem::path &path);
    NintendoDisc(const std::filesystem::path &path, const Options &options);
    ~NintendoDisc();
    NintendoDisc(const NintendoDisc &) = delete;
    NintendoDisc &operator=(const NintendoDisc &) = delete;
    // True when the file is a GameCube CISO, GCZ, WIA or RVZ container, or a
    // plain image with the GameCube disc magic at 0x1C. Never throws.
    static bool probe(const std::filesystem::path &path) noexcept;
    // True for a "CISO" header that is a GameCube sparse CISO rather than a
    // PSP CISO: the PSP header-size field (bytes 4-7) is 0x18 or 0, and the
    // GameCube block-size field in the same place is neither.
    static bool is_gamecube_ciso(const unsigned char *header, size_t size) noexcept;
    Container container() const;
    bool nkit() const;
    // Stable name: gcm, gamecube-ciso, gcz, wia, rvz; "nkit-" prefixed when
    // an NKit image is being restored (nkit-iso for a plain NKit file).
    const char *container_name() const;
    uint64_t size() const;
    uint64_t source_size() const;
    std::string game_id() const;          // six-character ID from the disc header
    unsigned disc_number() const;
    unsigned disc_version() const;
    uint32_t nkit_crc32() const;          // recorded original CRC32; 0 when not NKit
    // True when this open trusted a verification stamp instead of re-reading.
    bool nkit_verified_by_stamp() const;
    // Container metadata: compression of WIA/RVZ (0 none, 1 purge, 2 bzip2,
    // 3 LZMA, 4 LZMA2, 5 Zstandard), and the container block/chunk size.
    unsigned compression() const;
    uint32_t block_size() const;
    void read_into(uint64_t at, void *destination, uint64_t bytes);
    std::vector<unsigned char> read(uint64_t at, uint64_t bytes,
                                    uint64_t budget = 256u * 1024 * 1024);
    // CRC32 (IEEE) of the complete logical disc; reads every byte.
    uint32_t crc32();
    struct Layer;
private:
    std::unique_ptr<Layer> layer_;
    Container container_ = Container::Plain;
    bool nkit_ = false;
    uint32_t nkit_crc_ = 0;
    bool nkit_verified_by_stamp_ = false;
    unsigned char header_[0x440] = {};
};

// Component decoders, exposed for tests. Each produces exactly `size` bytes
// into `out` or throws std::runtime_error.
void nintendo_decode_bzip2(const unsigned char *in, size_t in_size, unsigned char *out, size_t size);
void nintendo_decode_lzma(const unsigned char *props, size_t props_size, const unsigned char *in,
                          size_t in_size, unsigned char *out, size_t size);
void nintendo_decode_lzma2(unsigned char dictionary_prop, const unsigned char *in, size_t in_size,
                           unsigned char *out, size_t size);
void nintendo_decode_zstd(const unsigned char *in, size_t in_size, unsigned char *out, size_t size);
// zlib stream (RFC 1950) to at most `capacity` bytes; returns the decoded size.
size_t nintendo_decode_zlib(const unsigned char *in, size_t in_size, unsigned char *out, size_t capacity);
uint32_t nintendo_crc32(uint32_t crc, const unsigned char *data, size_t size);
void nintendo_sha1(const unsigned char *data, size_t size, unsigned char out[20]);
}
