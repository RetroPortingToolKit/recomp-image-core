// SPDX-License-Identifier: MIT
// Copyright (c) 2026 Matthew Stanley
// Independently written from RFC 1951 (raw deflate), the LZ4 block format
// description and the public CISO/ZISO container layouts. No decoder source
// is copied from zlib, miniz, LZ4, maxcso or PPSSPP.
#include "recomp_image/compressed_iso.hpp"
#include <algorithm>
#include <array>
#include <cstring>
#include <stdexcept>
#include <string>

namespace recomp_image {
namespace {

[[noreturn]] void fail(const char *what) { throw std::runtime_error(what); }

// ---- Raw deflate (RFC 1951) ------------------------------------------------
constexpr int kMaxBits = 15;
constexpr int kMaxLiteralCodes = 286;
constexpr int kMaxDistanceCodes = 30;
constexpr int kFixedLiteralCodes = 288;

struct Huffman {
    std::array<uint16_t, kMaxBits + 1> count{};
    std::array<uint16_t, kFixedLiteralCodes> symbol{};
};

class BitReader {
public:
    BitReader(const unsigned char *data, size_t size) : data_(data), size_(size) {}
    unsigned bits(int need) {
        uint32_t value = buffer_;
        while (count_ < need) {
            if (position_ >= size_) fail("Compressed ISO deflate block is truncated");
            value |= uint32_t(data_[position_++]) << count_;
            count_ += 8;
        }
        buffer_ = value >> need;
        count_ -= need;
        return value & ((1u << need) - 1u);
    }
    // Stored blocks start on the next byte boundary.
    void align() { buffer_ = 0; count_ = 0; }
    unsigned char byte() {
        if (position_ >= size_) fail("Compressed ISO stored block is truncated");
        return data_[position_++];
    }
    void copy(unsigned char *output, size_t bytes) {
        if (bytes > size_ - position_) fail("Compressed ISO stored block is truncated");
        std::memcpy(output, data_ + position_, bytes);
        position_ += bytes;
    }
private:
    const unsigned char *data_;
    size_t size_;
    size_t position_ = 0;
    uint32_t buffer_ = 0;
    int count_ = 0;
};

// Canonical code construction. Returns 0 for a complete code, a positive
// count of unused codes for an incomplete code and -1 when over-subscribed.
int build(Huffman &h, const uint8_t *lengths, int n) {
    h.count.fill(0);
    for (int i = 0; i < n; ++i) ++h.count[lengths[i]];
    if (h.count[0] == n) return 0;
    int left = 1;
    for (int len = 1; len <= kMaxBits; ++len) {
        left <<= 1;
        left -= h.count[len];
        if (left < 0) return -1;
    }
    std::array<uint16_t, kMaxBits + 1> offsets{};
    for (int len = 1; len < kMaxBits; ++len) offsets[len + 1] = uint16_t(offsets[len] + h.count[len]);
    for (int i = 0; i < n; ++i)
        if (lengths[i] != 0) h.symbol[offsets[lengths[i]]++] = uint16_t(i);
    return left;
}

int decode(BitReader &in, const Huffman &h) {
    int code = 0, first = 0, index = 0;
    for (int len = 1; len <= kMaxBits; ++len) {
        code |= int(in.bits(1));
        const int count = h.count[len];
        if (code - count < first) return h.symbol[index + (code - first)];
        index += count;
        first += count;
        first <<= 1;
        code <<= 1;
    }
    fail("Compressed ISO deflate code is invalid");
}

constexpr uint16_t kLengthBase[29] = {3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
                                      35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258};
constexpr uint8_t kLengthExtra[29] = {0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
                                      3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0};
constexpr uint16_t kDistanceBase[30] = {1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129,
                                        193, 257, 385, 513, 769, 1025, 1537, 2049, 3073,
                                        4097, 6145, 8193, 12289, 16385, 24577};
constexpr uint8_t kDistanceExtra[30] = {0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
                                        7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13};

void codes(BitReader &in, const Huffman &literal, const Huffman &distance,
           unsigned char *output, size_t size, size_t &position) {
    for (;;) {
        int symbol = decode(in, literal);
        if (symbol < 256) {
            if (position >= size) fail("Compressed ISO block decodes past its logical size");
            output[position++] = static_cast<unsigned char>(symbol);
            continue;
        }
        if (symbol == 256) return;
        symbol -= 257;
        if (symbol >= 29) fail("Compressed ISO deflate length code is invalid");
        const size_t length = kLengthBase[symbol] + in.bits(kLengthExtra[symbol]);
        const int code = decode(in, distance);
        if (code >= 30) fail("Compressed ISO deflate distance code is invalid");
        const size_t back = kDistanceBase[code] + in.bits(kDistanceExtra[code]);
        if (back > position) fail("Compressed ISO deflate distance precedes its block");
        if (length > size - position) fail("Compressed ISO block decodes past its logical size");
        for (size_t i = 0; i < length; ++i, ++position) output[position] = output[position - back];
    }
}

void fixed_codes(Huffman &literal, Huffman &distance) {
    uint8_t lengths[kFixedLiteralCodes];
    int i = 0;
    for (; i < 144; ++i) lengths[i] = 8;
    for (; i < 256; ++i) lengths[i] = 9;
    for (; i < 280; ++i) lengths[i] = 7;
    for (; i < kFixedLiteralCodes; ++i) lengths[i] = 8;
    build(literal, lengths, kFixedLiteralCodes);
    for (i = 0; i < kMaxDistanceCodes; ++i) lengths[i] = 5;
    build(distance, lengths, kMaxDistanceCodes);
}

void dynamic_codes(BitReader &in, Huffman &literal, Huffman &distance) {
    static constexpr uint8_t order[19] = {16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15};
    const int nlen = int(in.bits(5)) + 257, ndist = int(in.bits(5)) + 1, ncode = int(in.bits(4)) + 4;
    if (nlen > kMaxLiteralCodes || ndist > kMaxDistanceCodes)
        fail("Compressed ISO deflate code counts are invalid");
    uint8_t lengths[kMaxLiteralCodes + kMaxDistanceCodes] = {};
    for (int i = 0; i < ncode; ++i) lengths[order[i]] = uint8_t(in.bits(3));
    Huffman lencode;
    if (build(lencode, lengths, 19) != 0) fail("Compressed ISO deflate code-length code is incomplete");
    int index = 0;
    while (index < nlen + ndist) {
        int symbol = decode(in, lencode);
        if (symbol < 16) { lengths[index++] = uint8_t(symbol); continue; }
        uint8_t repeated = 0;
        int times;
        if (symbol == 16) {
            if (index == 0) fail("Compressed ISO deflate repeats a missing length");
            repeated = lengths[index - 1];
            times = 3 + int(in.bits(2));
        } else if (symbol == 17) times = 3 + int(in.bits(3));
        else times = 11 + int(in.bits(7));
        if (index + times > nlen + ndist) fail("Compressed ISO deflate lengths overflow");
        while (times--) lengths[index++] = repeated;
    }
    if (lengths[256] == 0) fail("Compressed ISO deflate block has no end code");
    int left = build(literal, lengths, nlen);
    if (left < 0 || (left > 0 && nlen != literal.count[0] + literal.count[1]))
        fail("Compressed ISO deflate literal code is invalid");
    left = build(distance, lengths + nlen, ndist);
    if (left < 0 || (left > 0 && ndist != distance.count[0] + distance.count[1]))
        fail("Compressed ISO deflate distance code is invalid");
}

// ---- Container -------------------------------------------------------------
constexpr uint32_t kHeaderSize = 0x18;
constexpr uint64_t kIndexBudget = 256u * 1024 * 1024;
constexpr uint32_t kMinBlock = 2048, kMaxBlock = 16u * 1024 * 1024;

uint32_t le32(const unsigned char *p) {
    return uint32_t(p[0]) | uint32_t(p[1]) << 8 | uint32_t(p[2]) << 16 | uint32_t(p[3]) << 24;
}
uint64_t le64(const unsigned char *p) { return uint64_t(le32(p)) | uint64_t(le32(p + 4)) << 32; }

} // namespace

void inflate_raw_block(const unsigned char *input, size_t input_size,
                       unsigned char *output, size_t output_size) {
    if ((!input && input_size) || (!output && output_size)) fail("Compressed ISO decoder buffer is invalid");
    BitReader in(input, input_size);
    size_t position = 0;
    Huffman literal, distance;
    for (bool last = false; !last;) {
        last = in.bits(1) != 0;
        const unsigned type = in.bits(2);
        if (type == 0) {
            in.align();
            const unsigned length = unsigned(in.byte()) | unsigned(in.byte()) << 8;
            const unsigned check = unsigned(in.byte()) | unsigned(in.byte()) << 8;
            if (length != (~check & 0xffffu)) fail("Compressed ISO stored block length is corrupt");
            if (length > output_size - position) fail("Compressed ISO block decodes past its logical size");
            in.copy(output + position, length);
            position += length;
        } else if (type == 1) {
            fixed_codes(literal, distance);
            codes(in, literal, distance, output, output_size, position);
        } else if (type == 2) {
            dynamic_codes(in, literal, distance);
            codes(in, literal, distance, output, output_size, position);
        } else fail("Compressed ISO deflate block type is reserved");
    }
    if (position != output_size) fail("Compressed ISO block is shorter than its logical size");
}

void lz4_decode_block(const unsigned char *input, size_t input_size,
                      unsigned char *output, size_t output_size) {
    if ((!input && input_size) || (!output && output_size)) fail("Compressed ISO decoder buffer is invalid");
    size_t in = 0, out = 0;
    auto length = [&](size_t value) {
        if (value != 15) return value;
        for (;;) {
            if (in >= input_size) fail("Compressed ISO LZ4 length is truncated");
            const unsigned char more = input[in++];
            if (value > SIZE_MAX - more) fail("Compressed ISO LZ4 length overflows");
            value += more;
            if (more != 255) return value;
        }
    };
    while (out < output_size) {
        if (in >= input_size) fail("Compressed ISO LZ4 block is truncated");
        const unsigned char token = input[in++];
        const size_t literals = length(token >> 4);
        if (literals > input_size - in) fail("Compressed ISO LZ4 literals are truncated");
        if (literals > output_size - out) fail("Compressed ISO block decodes past its logical size");
        std::memcpy(output + out, input + in, literals);
        in += literals;
        out += literals;
        if (out == output_size) break;  // Last sequence carries literals only.
        if (input_size - in < 2) fail("Compressed ISO LZ4 offset is truncated");
        const size_t back = size_t(input[in]) | size_t(input[in + 1]) << 8;
        in += 2;
        if (back == 0 || back > out) fail("Compressed ISO LZ4 offset precedes its block");
        const size_t match = length(token & 15u);
        if (match > SIZE_MAX - 4 || match + 4 > output_size - out)
            fail("Compressed ISO block decodes past its logical size");
        for (size_t i = 0; i < match + 4; ++i, ++out) output[out] = output[out - back];
    }
}

bool is_gamecube_ciso_header(const unsigned char *header, size_t size) noexcept {
    if (!header || size < 8 || std::memcmp(header, "CISO", 4)) return false;
    const uint32_t field = le32(header + 4);
    return field != 0 && field != kHeaderSize;
}

bool CompressedIso::probe(const std::filesystem::path &path) noexcept {
    try {
        ByteSource source(path);
        if (source.size() < 4) return false;
        unsigned char magic[8] = {};
        source.read_into(0, magic, std::min<uint64_t>(source.size(), 8));
        if (!std::memcmp(magic, "ZISO", 4)) return true;
        return !std::memcmp(magic, "CISO", 4) && !is_gamecube_ciso_header(magic, source.size() < 8 ? 4 : 8);
    } catch (...) {
        return false;
    }
}

CompressedIso::CompressedIso(const std::filesystem::path &path) : source_(path) {
    if (source_.size() < kHeaderSize) fail("Compressed ISO header is truncated");
    unsigned char header[kHeaderSize];
    source_.read_into(0, header, kHeaderSize);
    const bool ziso = !std::memcmp(header, "ZISO", 4);
    if (!ziso && std::memcmp(header, "CISO", 4)) fail("Not a CISO/ZISO compressed image");
    const uint32_t header_size = le32(header + 4);
    size_ = le64(header + 8);
    block_size_ = le32(header + 16);
    const unsigned version = header[20];
    shift_ = header[21];
    if (ziso) {
        if (version > 1) fail("Unsupported ZISO version");
        format_ = Format::Ziso;
    } else if (version <= 1) {
        format_ = Format::Ciso1;
    } else if (version == 2) {
        format_ = Format::Ciso2;
    } else fail("Unsupported CISO version");
    // Early v1 writers left the header size zero; v2 requires the real size.
    if (header_size != kHeaderSize && (format_ == Format::Ciso2 || header_size != 0))
        fail("Compressed ISO header size is invalid");
    if (block_size_ < kMinBlock || block_size_ > kMaxBlock || (block_size_ & (block_size_ - 1)))
        fail("Compressed ISO block size is invalid");
    if (shift_ > 31) fail("Compressed ISO index shift is invalid");
    if (size_ == 0) fail("Compressed ISO is empty");
    const uint64_t blocks = size_ / block_size_ + (size_ % block_size_ != 0);
    // v2 decides plain storage from the stored size alone; a short final
    // block would make that rule ambiguous.
    if (format_ == Format::Ciso2 && size_ % block_size_)
        fail("CISO v2 image size is not a whole number of blocks");
    if (blocks >= kIndexBudget / 4) fail("Compressed ISO index exceeds its resource bound");
    const uint64_t index_bytes = (blocks + 1) * 4;
    if (index_bytes > source_.size() - kHeaderSize) fail("Compressed ISO index is truncated");
    std::vector<unsigned char> raw = source_.read(kHeaderSize, index_bytes, kIndexBudget);
    index_.resize(size_t(blocks + 1));
    uint64_t previous = kHeaderSize + index_bytes;
    for (size_t i = 0; i < index_.size(); ++i) {
        index_[i] = le32(raw.data() + i * 4);
        const uint64_t position = uint64_t(index_[i] & 0x7fffffffu) << shift_;
        if (position < previous) fail("Compressed ISO index is not ordered");
        previous = position;
    }
    if (previous > source_.size()) fail("Compressed ISO blocks exceed the source file");
}

const std::vector<unsigned char> &CompressedIso::block(uint64_t number) {
    if (cached_ == number) return decoded_;
    cached_ = UINT64_MAX;
    const uint64_t begin = uint64_t(index_[number] & 0x7fffffffu) << shift_;
    const uint64_t end = uint64_t(index_[number + 1] & 0x7fffffffu) << shift_;
    const uint64_t stored = end - begin;
    const uint64_t logical = std::min<uint64_t>(block_size_, size_ - number * block_size_);
    const bool flag = (index_[number] & 0x80000000u) != 0;
    enum { Plain, Deflate, Lz4 } kind;
    if (format_ == Format::Ciso2) kind = stored >= block_size_ ? Plain : flag ? Lz4 : Deflate;
    else if (flag) kind = Plain;
    else kind = format_ == Format::Ziso ? Lz4 : Deflate;
    decoded_.resize(size_t(logical));
    if (kind == Plain) {
        if (stored < logical) fail("Compressed ISO plain block is truncated");
        source_.read_into(begin, decoded_.data(), logical);
    } else {
        // Alignment padding follows the packed bytes; any valid packed block
        // fits well inside two logical blocks.
        const uint64_t packed = std::min<uint64_t>(stored, uint64_t(block_size_) * 2 + 64);
        packed_.resize(size_t(packed));
        source_.read_into(begin, packed_.data(), packed);
        if (kind == Deflate) inflate_raw_block(packed_.data(), packed_.size(), decoded_.data(), decoded_.size());
        else lz4_decode_block(packed_.data(), packed_.size(), decoded_.data(), decoded_.size());
    }
    cached_ = number;
    return decoded_;
}

void CompressedIso::read_into(uint64_t at, void *destination, uint64_t bytes) {
    if (at > size_ || bytes > size_ - at || (bytes && !destination))
        fail("Image extent is truncated or invalid");
    auto *out = static_cast<unsigned char *>(destination);
    while (bytes) {
        const uint64_t number = at / block_size_, offset = at % block_size_;
        const auto &data = block(number);
        const uint64_t take = std::min<uint64_t>(bytes, data.size() - offset);
        std::memcpy(out, data.data() + offset, size_t(take));
        out += take;
        at += take;
        bytes -= take;
    }
}

std::vector<unsigned char> CompressedIso::read(uint64_t at, uint64_t bytes, uint64_t budget) {
    if (at > size_ || bytes > size_ - at || bytes > budget || bytes > SIZE_MAX)
        fail("Image extent is truncated or invalid");
    std::vector<unsigned char> result(static_cast<size_t>(bytes));
    read_into(at, result.data(), bytes);
    return result;
}

IsoImage::IsoImage(const std::filesystem::path &path) {
    {
        ByteSource source(path);
        unsigned char magic[8] = {};
        if (source.size() >= 8) source.read_into(0, magic, 8);
        if (is_gamecube_ciso_header(magic, sizeof(magic)))
            fail("GameCube CISO is not a PSP compressed ISO; open it as a Nintendo disc");
    }
    if (CompressedIso::probe(path)) compressed_ = std::make_unique<CompressedIso>(path);
    else plain_ = std::make_unique<ByteSource>(path);
}

uint64_t IsoImage::size() const { return compressed_ ? compressed_->size() : plain_->size(); }
uint64_t IsoImage::source_size() const { return compressed_ ? compressed_->source_size() : plain_->size(); }
uint32_t IsoImage::sector_count() const {
    const uint64_t sectors = size() / kSectorSize;
    return sectors > UINT32_MAX ? UINT32_MAX : uint32_t(sectors);
}

void IsoImage::read_into(uint64_t at, void *destination, uint64_t bytes) {
    if (compressed_) compressed_->read_into(at, destination, bytes);
    else plain_->read_into(at, destination, bytes);
}

void IsoImage::read_sectors(uint32_t lba, uint32_t count, void *destination) {
    if (uint64_t(lba) + count > sector_count()) fail("Image sector range is outside the disc");
    read_into(uint64_t(lba) * kSectorSize, destination, uint64_t(count) * kSectorSize);
}

}
