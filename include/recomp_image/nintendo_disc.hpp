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

// Console keys handed in at run time by the engine or player. The core never
// stores, embeds, derives (beyond decrypting a disc's own ticket title keys
// in memory), logs or writes key material: keys live only in objects the
// caller supplies them to, are used only for decryption, and are wiped when
// those objects are cleared or destroyed. Error messages name the key that
// is missing, never key bytes. Tests use synthetic keys.
struct NintendoKey {
    bool present = false;
    unsigned char bytes[16] = {};
    void set(const unsigned char key[16]) noexcept;
    void clear() noexcept;
};
struct NintendoKeys {
    NintendoKey wii_common[3];  // by the ticket's common-key index: 0 retail, 1 Korean, 2 vWii
    NintendoKey wiiu_common;    // Wii U retail common key (decrypts GM partition title keys)
    NintendoKey wiiu_disc;      // the per-disc key of one Wii U disc
    NintendoKeys() = default;
    NintendoKeys(const NintendoKeys &other) = default;
    NintendoKeys &operator=(const NintendoKeys &other) = default;
    ~NintendoKeys();
    void clear() noexcept;
};

// Read-only GameCube or Wii optical disc image. The container is chosen by
// content, never by file name: plain GCM/ISO, CISO (sparse block map), GCZ
// (Dolphin zlib blocks), WIA and RVZ (none/purge/bzip2/LZMA/LZMA2/Zstandard,
// RVZ junk packing) and WBFS (Wii only; split .wbf1... parts are joined). A
// legacy NKit v1 GameCube image (plain or inside GCZ/WIA/RVZ) is presented
// as its restored original disc: removed padding is regenerated and the FST
// and DOL offsets are restored. Wii NKit images are rejected.
//
// Byte reads (read_into/read/size) are always the logical disc image with
// Wii partitions encrypted, as on the original disc. Wii WIA/RVZ files keep
// partition data decrypted without hashes; the reader rebuilds the original
// encrypted clusters from the title key stored in the file (H0-H2 recomputed,
// the file's hash exceptions applied, AES-128-CBC), so no console key is
// needed. Sparse containers (CISO, WBFS) read omitted blocks as zero;
// absent_bytes() reports how much of the logical image is omitted. A WBFS
// file whose writer dropped unused blocks (normal for WBFS tools) therefore
// cannot reproduce the original disc image; the stored blocks are exact.
//
// Wii partitions (wii_partitions(), read_wii_partition()) expose decrypted
// user data (0x7C00 bytes per 0x8000-byte cluster). WIA/RVZ serve it from the
// file. Other containers decrypt with the title key from the partition's
// ticket, which needs the Wii common key of the ticket's index supplied
// through supply_keys(); without it the partition reports the requirement
// and reads throw. Container-level byte reads never need keys.
//
// NKit verification contract. Opening parses only the NKit header and layout,
// so header reads are immediate. The restored image is checked against the
// CRC32 NKit recorded from the original disc either (a) by verify_restore(),
// which streams the whole disc, or (b) automatically once the caller's reads
// have covered the disc contiguously from offset 0 to the end (re-reads and
// out-of-order reads are allowed; only reads that extend the covered span
// count): the read that completes the span throws if the CRC32 differs. After a mismatch
// every read throws. With Options::verification_cache set, a successful check
// is recorded there, keyed by absolute path, file size, modification time and
// recorded CRC32; a later open of the unchanged file starts verified, and any
// change verifies again. restore_verified() reports the state; callers must
// not treat bytes of an unverified restore as final (call verify_restore() or
// finish the sequential pass first).
// Offsets and sizes are logical disc bytes. One owner/thread per instance;
// the source file is never written. Malformed input throws std::runtime_error.
class NintendoDisc {
public:
    enum class Container { Plain, GameCubeCiso, Gcz, Wia, Rvz, Wbfs };
    enum class Platform { GameCube, Wii };
    static constexpr uint64_t kGameCubeDiscSize = 1459978240;    // 0x57058000
    static constexpr uint64_t kWiiSingleLayerSize = 4699979776;  // 0x118240000
    static constexpr uint64_t kWiiDualLayerSize = 8511160320;    // 0x1FB4E0000
    struct Options {
        // Writable directory for NKit verification stamps; empty = verify on
        // every open. Never used for anything else.
        std::filesystem::path verification_cache;
    };
    struct WiiPartition {
        uint64_t offset = 0;          // partition start (ticket) on the disc
        uint32_t type = 0;            // 0 game, 1 update, 2 channel, other values as stored
        uint32_t table = 0;           // partition table group (0-3)
        std::string title_id;         // 16 hex digits from the ticket
        unsigned common_key_index = 0;
        uint64_t data_offset = 0;     // absolute disc offset of the encrypted data
        uint64_t data_size = 0;       // encrypted bytes on the disc (whole clusters)
        uint64_t user_size = 0;       // decrypted bytes: clusters * 0x7C00
        bool decryptable = false;     // a key is available (file title key or supplied common key)
        std::string requirement;      // when not decryptable: what must be supplied
    };
    explicit NintendoDisc(const std::filesystem::path &path);
    NintendoDisc(const std::filesystem::path &path, const Options &options);
    ~NintendoDisc();
    NintendoDisc(const NintendoDisc &) = delete;
    NintendoDisc &operator=(const NintendoDisc &) = delete;
    // True when the file is a CISO, GCZ, WIA, RVZ or WBFS container, or a
    // plain image with the GameCube magic at 0x1C or the Wii magic at 0x18.
    // Never throws.
    static bool probe(const std::filesystem::path &path) noexcept;
    // True for a "CISO" header that is a GameCube sparse CISO rather than a
    // PSP CISO: the PSP header-size field (bytes 4-7) is 0x18 or 0, and the
    // GameCube block-size field in the same place is neither.
    static bool is_gamecube_ciso(const unsigned char *header, size_t size) noexcept;
    Container container() const;
    Platform platform() const;
    bool nkit() const;
    // Stable name: gcm, wii-iso, gamecube-ciso, wii-ciso, gcz, wia, rvz, wbfs;
    // "nkit-" prefixed when an NKit image is being restored (nkit-iso for a
    // plain NKit file).
    const char *container_name() const;
    uint64_t size() const;
    uint64_t source_size() const;
    // Logical bytes the container does not store (read as zero); 0 for
    // complete containers.
    uint64_t absent_bytes() const;
    std::string game_id() const;          // six-character ID from the disc header
    unsigned disc_number() const;
    unsigned disc_version() const;
    uint32_t nkit_crc32() const;          // recorded original CRC32; 0 when not NKit
    // True when this open trusted a verification stamp instead of re-reading.
    bool nkit_verified_by_stamp() const;
    // Streams the restored disc and checks its CRC32; throws on mismatch. No-op
    // when already verified or not an NKit image.
    void verify_restore();
    // True unless this is an NKit restore whose CRC32 has not been checked yet.
    bool restore_verified() const;
    // Container metadata: compression of WIA/RVZ (0 none, 1 purge, 2 bzip2,
    // 3 LZMA, 4 LZMA2, 5 Zstandard), and the container block/chunk size.
    unsigned compression() const;
    uint32_t block_size() const;
    void read_into(uint64_t at, void *destination, uint64_t bytes);
    std::vector<unsigned char> read(uint64_t at, uint64_t bytes,
                                    uint64_t budget = 256u * 1024 * 1024);
    // CRC32 (IEEE) of the complete logical disc; reads every byte (and so also
    // verifies a pending NKit restore).
    uint32_t crc32();
    // Replaces the keys this disc may use (see NintendoKeys). Only the Wii
    // common keys matter here.
    void supply_keys(const NintendoKeys &keys);
    // Wii partition table (empty for GameCube discs), refreshed for
    // decryptable/requirement by supply_keys().
    const std::vector<WiiPartition> &wii_partitions() const;
    // Decrypted user data of partition `index`: offsets are within
    // [0, user_size). Throws, naming the missing key, when not decryptable;
    // throws when a supplied common key does not decrypt the partition
    // (first-cluster H0), or any accessed encrypted cluster fails its H0,
    // H1 or H2 check. LBA counts 0x8000-byte disc clusters. Clusters a sparse
    // container omits read as zero.
    void read_wii_partition(size_t index, uint64_t at, void *destination, uint64_t bytes);
    struct Layer;
private:
    struct WiiState;
    void open_wii();
    void refresh_wii_keys();
    std::unique_ptr<Layer> layer_;
    std::unique_ptr<WiiState> wii_;
    Container container_ = Container::Plain;
    Platform platform_ = Platform::GameCube;
    bool nkit_ = false;
    uint32_t nkit_crc_ = 0;
    bool nkit_verified_by_stamp_ = false;
    enum class Verification { NotNeeded, Pending, Verified, Failed };
    void finish_verification(uint32_t value);
    Verification verification_ = Verification::NotNeeded;
    uint64_t sequential_at_ = 0;
    uint32_t sequential_crc_ = 0;
    std::string failure_, stamp_key_;
    std::filesystem::path stamp_cache_, stamp_path_;
    unsigned char header_[0x440] = {};
    std::vector<WiiPartition> partitions_;
    NintendoKeys keys_;
};

// Component decoders, exposed for tests. Each produces exactly `size` bytes
// into `out` or throws std::runtime_error.
void nintendo_decode_bzip2(const unsigned char *in, size_t in_size, unsigned char *out, size_t size);
void nintendo_decode_lzma(const unsigned char *props, size_t props_size, const unsigned char *in,
                          size_t in_size, unsigned char *out, size_t size);
void nintendo_decode_lzma2(unsigned char dictionary_prop, const unsigned char *in, size_t in_size,
                           unsigned char *out, size_t size);
void nintendo_decode_zstd(const unsigned char *in, size_t in_size, unsigned char *out, size_t size);
// Bounded variants: decode at most `capacity` bytes and return the decoded
// size (throw when the stream holds more or is corrupt).
size_t nintendo_decode_bzip2_upto(const unsigned char *in, size_t in_size, unsigned char *out, size_t capacity);
size_t nintendo_decode_lzma_upto(const unsigned char *props, size_t props_size, const unsigned char *in,
                                 size_t in_size, unsigned char *out, size_t capacity);
size_t nintendo_decode_lzma2_upto(unsigned char dictionary_prop, const unsigned char *in, size_t in_size,
                                  unsigned char *out, size_t capacity);
size_t nintendo_decode_zstd_upto(const unsigned char *in, size_t in_size, unsigned char *out, size_t capacity);
// zlib stream (RFC 1950) to at most `capacity` bytes; returns the decoded size.
size_t nintendo_decode_zlib(const unsigned char *in, size_t in_size, unsigned char *out, size_t capacity);
uint32_t nintendo_crc32(uint32_t crc, const unsigned char *data, size_t size);
void nintendo_sha1(const unsigned char *data, size_t size, unsigned char out[20]);

// AES-128 (FIPS-197) with CBC mode (SP 800-38A). The AES-NI path is chosen
// at run time only when the CPU reports AES and SSE2 (x86/x86-64 builds);
// the portable table path is always available and gives identical output.
// Round keys live only in this object and are wiped on destruction.
class NintendoAes128 {
public:
    enum class Implementation { Automatic, Portable };
    explicit NintendoAes128(const unsigned char key[16],
                            Implementation implementation = Implementation::Automatic);
    ~NintendoAes128();
    NintendoAes128(const NintendoAes128 &) = delete;
    NintendoAes128 &operator=(const NintendoAes128 &) = delete;
    // `size` must be a multiple of 16; `in` and `out` may be the same buffer.
    void cbc_encrypt(const unsigned char iv[16], const unsigned char *in, unsigned char *out, size_t size) const;
    void cbc_decrypt(const unsigned char iv[16], const unsigned char *in, unsigned char *out, size_t size) const;
    void encrypt_block(const unsigned char in[16], unsigned char out[16]) const;  // portable path
    void decrypt_block(const unsigned char in[16], unsigned char out[16]) const;  // portable path
    bool hardware() const noexcept;               // this object uses AES-NI
    static bool hardware_available() noexcept;    // the CPU and build support AES-NI
private:
    uint32_t encrypt_[44] = {}, decrypt_[44] = {};
    unsigned char round_bytes_[176] = {}, inverse_bytes_[176] = {};
    bool hardware_ = false;
};
}
