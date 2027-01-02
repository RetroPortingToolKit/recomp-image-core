// Cue PREGAP / POSTGAP are gaps the dump does NOT store. The mount must insert
// them as silent sectors so the disc layout (and the TOC games read through
// GetTD) matches the physical disc. The oracle here is layout equivalence: a
// cue that stores its pregap in the file (INDEX 00) and one that declares it
// with PREGAP describe the same disc, so every track LBA, the sector count and
// every sector's contents must agree.

#include "recomp_image/image_reader.hpp"

#include <cstdint>
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace fs = std::filesystem;

static int g_failures = 0;
#define CHECK(cond)                                                        \
    do {                                                                   \
        if (!(cond)) {                                                     \
            std::printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
            ++g_failures;                                                  \
        }                                                                  \
    } while (0)

// Sector i of a file is filled with byte `markers[i]` (0 = a silent sector).
static void write_bin(const fs::path& path, const std::vector<uint8_t>& markers) {
    std::ofstream out(path, std::ios::binary);
    for (uint8_t m : markers) {
        std::vector<uint8_t> sector(2352, m);
        out.write(reinterpret_cast<const char*>(sector.data()), sector.size());
    }
}

static void write_text(const fs::path& path, const char* text) {
    std::ofstream out(path);
    out << text;
}

static std::vector<uint8_t> run(uint8_t first, int count) {
    std::vector<uint8_t> v;
    for (int i = 0; i < count; ++i) v.push_back((uint8_t)(first + i));
    return v;
}

static std::vector<uint8_t> cat(std::vector<uint8_t> a, const std::vector<uint8_t>& b) {
    a.insert(a.end(), b.begin(), b.end());
    return a;
}

// CRC-16/CCITT of the ten Q bytes, inverted, as the Red Book stores it.
static uint16_t q_crc(const uint8_t* q) {
    uint16_t crc = 0;
    for (int i = 0; i < 10; ++i) {
        crc ^= (uint16_t)(q[i] << 8);
        for (int bit = 0; bit < 8; ++bit)
            crc = (crc & 0x8000) ? (uint16_t)((crc << 1) ^ 0x1021) : (uint16_t)(crc << 1);
    }
    return (uint16_t)~crc;
}

static void check_subq(const recomp_image::ImageReader& r, uint32_t lba, const uint8_t* want) {
    uint8_t q[12] = {};
    bool valid = false;
    CHECK(r.ReadSubChannelQ(lba, q, &valid) && valid);
    for (int i = 0; i < 10; ++i) {
        if (q[i] != want[i]) {
            std::printf("FAIL sub-Q lba %u byte %d: %02X != %02X\n", lba, i, q[i], want[i]);
            ++g_failures;
        }
    }
    const uint16_t crc = q_crc(want);
    if (q[10] != (uint8_t)(crc >> 8) || q[11] != (uint8_t)crc) {
        std::printf("FAIL sub-Q lba %u CRC %02X %02X != %02X %02X\n", lba, q[10], q[11],
                    (unsigned)(crc >> 8), (unsigned)(crc & 0xFF));
        ++g_failures;
    }
}

// Every observable of the two mounts must agree.
static void check_same_disc(const fs::path& a_cue, const fs::path& b_cue) {
    recomp_image::ImageReader a, b;
    CHECK(a.Open(a_cue.string()));
    CHECK(b.Open(b_cue.string()));
    CHECK(a.TrackCount() == b.TrackCount());
    CHECK(a.GetSectorCount() == b.GetSectorCount());
    for (int t = 1; t <= a.TrackCount(); ++t) {
        CHECK(a.TrackStartLBA(t) == b.TrackStartLBA(t));
        CHECK(a.TrackPregapLBA(t) == b.TrackPregapLBA(t));
        CHECK(a.TrackIsAudio(t) == b.TrackIsAudio(t));
    }
    uint8_t ra[2352], rb[2352];
    for (uint32_t lba = 0; lba < a.GetSectorCount(); ++lba) {
        const bool oa = a.ReadRawSector(lba, ra);
        const bool ob = b.ReadRawSector(lba, rb);
        CHECK(oa && ob);
        if (oa && ob && ra[0] != rb[0]) {
            std::printf("  sector %u differs: %02x vs %02x\n", lba, ra[0], rb[0]);
            ++g_failures;
        }
    }
    CHECK(!a.ReadRawSector(a.GetSectorCount(), ra));
}

// A CUE that names no gap, over dumps that store one.
static void check_unnamed_gaps(const fs::path& dir) {
    // Data 0..199, a silent gap 200..349, track 2 350..449 (shorter than a gap),
    // silence 450..599, track 3 600..799, silence 800..949, track 4 950..959.
    const auto write_disc = [&](long odd_byte) {
        std::vector<uint8_t> markers(960, 0x11);
        for (int i = 200; i < 950; ++i)
            markers[i] = i < 350 || (i >= 450 && i < 600) || i >= 800 ? 0 : 0x22;
        write_bin(dir / "gaps.bin", markers);
        if (odd_byte >= 0) {
            std::fstream f(dir / "gaps.bin", std::ios::in | std::ios::out | std::ios::binary);
            f.seekp(odd_byte);
            f.put(1);
        }
    };
    const auto cue = [&](const char* line2, const char* line3, const char* end) {
        const std::string text = std::string("FILE \"gaps.bin\" BINARY\n"
            "  TRACK 01 MODE2/2352\n    INDEX 01 00:00:00\n"
            "  TRACK 02 AUDIO\n") + line2 + "    INDEX 01 00:04:50\n"
            "  TRACK 03 AUDIO\n" + line3 + "    INDEX 01 00:08:00\n"
            "  TRACK 04 AUDIO\n    INDEX 01 00:12:50\n" + end;
        write_text(dir / "gaps.cue", text.c_str());
    };
    const auto check = [&](int found, uint32_t gap2, uint32_t gap3, uint32_t gap4, uint32_t added = 0) {
        recomp_image::ImageReader r, plain;
        CHECK(r.Open((dir / "gaps.cue").string()) && plain.Open((dir / "gaps.cue").string()));
        CHECK(r.FindUnnamedGaps() == found);
        CHECK(r.FindUnnamedGaps() == 0);
        const uint32_t gap[] = {0, gap2, gap3, gap4}, start[] = {0, 350, 600 + added, 950 + added};
        CHECK(r.GetSectorCount() == 960 + added);
        for (int t = 1; t <= 4; ++t) {
            CHECK(r.TrackPregapLBA(t) == gap[t - 1]);
            CHECK(r.TrackStartLBA(t) == start[t - 1] && plain.TrackStartLBA(t) == start[t - 1]);
        }
        if (!found) return;
        uint8_t a[2352], b[2352];
        for (uint32_t lba = 0; lba < 960; ++lba)
            CHECK(r.ReadRawSector(lba, a) && plain.ReadRawSector(lba, b) && !std::memcmp(a, b, sizeof a));
    };

    write_disc(-1);
    cue("", "", "");
    check(3, 200, 450, 800);
    {
        recomp_image::ImageReader r;    // the guess is the caller's choice
        CHECK(r.Open((dir / "gaps.cue").string()));
        CHECK(r.TrackPregapLBA(2) == 350 && r.TrackPregapLBA(3) == 600);
        CHECK(r.FindUnnamedGaps() == 3);
        const uint8_t first[10] = {0x01, 0x02, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x04, 0x50};
        const uint8_t before[10] = {0x41, 0x01, 0x01, 0x00, 0x02, 0x49, 0x00, 0x00, 0x04, 0x49};
        check_subq(r, 200, first);
        check_subq(r, 199, before);
    }
    // Any gap line, also one for another track or of length zero, is an answer.
    cue("    INDEX 00 00:02:50\n", "", "");
    check(0, 200, 600, 950);
    cue("", "    PREGAP 00:00:10\n", "");
    check(0, 350, 600, 960, 10);
    cue("    PREGAP 00:00:00\n", "", "");
    check(0, 350, 600, 950);
    cue("", "", "    POSTGAP 00:00:00\n");
    check(0, 350, 600, 950);

    // One sample that is not zero, in the first and in the last sector of a gap.
    cue("", "", "");
    write_disc(200L * 2352);
    check(2, 350, 450, 800);
    write_disc(600L * 2352 - 1);
    check(2, 200, 600, 800);

    // A track of 150 sectors or less before INDEX 01 cannot hold a gap.
    write_bin(dir / "gaps.bin", std::vector<uint8_t>(500, 0));
    write_text(dir / "gaps.cue", "FILE \"gaps.bin\" BINARY\n"
               "  TRACK 01 AUDIO\n    INDEX 01 00:00:00\n"
               "  TRACK 02 AUDIO\n    INDEX 01 00:02:00\n"
               "  TRACK 03 AUDIO\n    INDEX 01 00:03:00\n"
               "  TRACK 04 AUDIO\n    INDEX 01 00:05:01\n");
    {
        recomp_image::ImageReader r;
        CHECK(r.Open((dir / "gaps.cue").string()));
        CHECK(r.FindUnnamedGaps() == 1);
        CHECK(r.TrackPregapLBA(1) == 0 && r.TrackPregapLBA(2) == 150 && r.TrackPregapLBA(3) == 225);
        CHECK(r.TrackPregapLBA(4) == 226 && r.TrackStartLBA(4) == 376);
    }
    // One file per track, the gap at the end of the file before.
    write_bin(dir / "gaps.bin", std::vector<uint8_t>(200, 0));
    write_bin(dir / "last.bin", run(1, 3));
    write_text(dir / "gaps.cue", "FILE \"gaps.bin\" BINARY\n  TRACK 01 MODE2/2352\n    INDEX 01 00:00:00\n"
               "FILE \"last.bin\" BINARY\n  TRACK 02 AUDIO\n    INDEX 01 00:00:00\n");
    {
        recomp_image::ImageReader r;
        CHECK(r.Open((dir / "gaps.cue").string()));
        CHECK(r.FindUnnamedGaps() == 1);
        CHECK(r.TrackPregapLBA(2) == 50 && r.TrackStartLBA(2) == 200);
    }
    // No CUE, nothing to guess from.
    write_bin(dir / "none.bin", run(1, 3));
    recomp_image::ImageReader bare;
    CHECK(bare.Open((dir / "none.bin").string()));
    CHECK(bare.FindUnnamedGaps() == 0);
}

int main() {
    const fs::path dir = fs::current_path() / "psxrecomp-cue-pregap-test";
    fs::remove_all(dir);
    fs::create_directories(dir);

    // Single-file dump shaped like Xi (issue #388): data track, then the first
    // audio track with a 3-sector PREGAP that is not in the file, then an audio
    // track whose pregap IS in the file (INDEX 00).
    const std::vector<uint8_t> data  = run(0x10, 10);  // file sectors 0..9
    const std::vector<uint8_t> aud2  = run(0x40, 3);   // file sectors 10..12
    const std::vector<uint8_t> aud3  = run(0x60, 3);   // file sectors 13..15
    write_bin(dir / "gap.bin", cat(cat(data, aud2), aud3));
    write_text(dir / "gap.cue",
               "FILE \"gap.bin\" BINARY\n"
               "  TRACK 01 MODE2/2352\n"
               "    INDEX 01 00:00:00\n"
               "  TRACK 02 AUDIO\n"
               "    PREGAP 00:00:03\n"
               "    INDEX 01 00:00:10\n"
               "  TRACK 03 AUDIO\n"
               "    INDEX 00 00:00:13\n"
               "    INDEX 01 00:00:14\n");

    {
        recomp_image::ImageReader r;
        CHECK(r.Open((dir / "gap.cue").string()));
        CHECK(r.TrackCount() == 3);
        CHECK(r.TrackStartLBA(1) == 0);
        CHECK(r.TrackPregapLBA(2) == 10);   // the virtual gap starts here
        CHECK(r.TrackStartLBA(2) == 13);    // INDEX 01 moved by the gap
        CHECK(r.TrackPregapLBA(3) == 16);
        CHECK(r.TrackStartLBA(3) == 17);
        CHECK(r.GetSectorCount() == 19);
        uint8_t raw[2352];
        CHECK(r.ReadRawSector(9, raw) && raw[0] == 0x19);
        CHECK(r.ReadRawSector(10, raw) && raw[0] == 0x00 && raw[2351] == 0x00);
        CHECK(r.ReadRawSector(12, raw) && raw[0] == 0x00);
        CHECK(r.ReadRawSector(13, raw) && raw[0] == 0x40);
        CHECK(r.ReadRawSector(18, raw) && raw[0] == 0x62);
        uint8_t user[2048];
        CHECK(r.ReadSector(11, user) && user[0] == 0x00);
        // Generated sub-Q. A pregap sector (INDEX 00) belongs to the track it
        // precedes and counts down to INDEX 01. Byte 6 is the reserved zero
        // between the relative and absolute positions, and the CRC is stored
        // high byte first.
        const uint8_t want_pregap[10] = {0x01, 0x02, 0x00, 0x00, 0x00, 0x02,
                                         0x00, 0x00, 0x02, 0x11};
        const uint8_t want_index1[10] = {0x01, 0x02, 0x01, 0x00, 0x00, 0x00,
                                         0x00, 0x00, 0x02, 0x13};
        const uint8_t want_data[10]   = {0x41, 0x01, 0x01, 0x00, 0x00, 0x09,
                                         0x00, 0x00, 0x02, 0x09};
        check_subq(r, 11, want_pregap);
        check_subq(r, 13, want_index1);
        check_subq(r, 9, want_data);
    }

    // The same physical disc, with the pregap stored in the file as INDEX 00.
    write_bin(dir / "stored.bin",
              cat(cat(cat(data, std::vector<uint8_t>(3, 0)), aud2), aud3));
    write_text(dir / "stored.cue",
               "FILE \"stored.bin\" BINARY\n"
               "  TRACK 01 MODE2/2352\n"
               "    INDEX 01 00:00:00\n"
               "  TRACK 02 AUDIO\n"
               "    INDEX 00 00:00:10\n"
               "    INDEX 01 00:00:13\n"
               "  TRACK 03 AUDIO\n"
               "    INDEX 00 00:00:16\n"
               "    INDEX 01 00:00:17\n");
    check_same_disc(dir / "gap.cue", dir / "stored.cue");

    // Multi-file (redump layout) with every audio pregap stripped from its
    // file and declared as PREGAP, versus the redump original, plus a POSTGAP
    // on the data track.
    write_bin(dir / "t1.bin", run(0x10, 4));
    write_bin(dir / "t2_stored.bin", cat(std::vector<uint8_t>(2, 0), run(0x40, 3)));
    write_bin(dir / "t3_stored.bin", cat(std::vector<uint8_t>(2, 0), run(0x60, 2)));
    write_bin(dir / "t2_gap.bin", run(0x40, 3));
    write_bin(dir / "t3_gap.bin", run(0x60, 2));
    write_text(dir / "multi_stored.cue",
               "FILE \"t1.bin\" BINARY\n"
               "  TRACK 01 MODE2/2352\n"
               "    INDEX 01 00:00:00\n"
               "FILE \"t2_stored.bin\" BINARY\n"
               "  TRACK 02 AUDIO\n"
               "    INDEX 00 00:00:00\n"
               "    INDEX 01 00:00:02\n"
               "FILE \"t3_stored.bin\" BINARY\n"
               "  TRACK 03 AUDIO\n"
               "    INDEX 00 00:00:00\n"
               "    INDEX 01 00:00:02\n");
    write_text(dir / "multi_gap.cue",
               "FILE \"t1.bin\" BINARY\n"
               "  TRACK 01 MODE2/2352\n"
               "    INDEX 01 00:00:00\n"
               "FILE \"t2_gap.bin\" BINARY\n"
               "  TRACK 02 AUDIO\n"
               "    PREGAP 00:00:02\n"
               "    INDEX 01 00:00:00\n"
               "FILE \"t3_gap.bin\" BINARY\n"
               "  TRACK 03 AUDIO\n"
               "    PREGAP 00:00:02\n"
               "    INDEX 01 00:00:00\n");
    check_same_disc(dir / "multi_gap.cue", dir / "multi_stored.cue");

    // POSTGAP follows the track's stored data and precedes the next track.
    write_text(dir / "postgap.cue",
               "FILE \"t1.bin\" BINARY\n"
               "  TRACK 01 MODE2/2352\n"
               "    INDEX 01 00:00:00\n"
               "    POSTGAP 00:00:02\n"
               "FILE \"t2_gap.bin\" BINARY\n"
               "  TRACK 02 AUDIO\n"
               "    INDEX 01 00:00:00\n");
    {
        recomp_image::ImageReader r;
        CHECK(r.Open((dir / "postgap.cue").string()));
        CHECK(r.TrackPregapLBA(2) == 6);
        CHECK(r.TrackStartLBA(2) == 6);
        CHECK(r.GetSectorCount() == 9);
        uint8_t raw[2352];
        CHECK(r.ReadRawSector(3, raw) && raw[0] == 0x13);
        CHECK(r.ReadRawSector(4, raw) && raw[0] == 0x00);
        CHECK(r.ReadRawSector(5, raw) && raw[0] == 0x00);
        CHECK(r.ReadRawSector(6, raw) && raw[0] == 0x40);
    }

    // No gap lines: the layout is the plain concatenation, as before.
    {
        recomp_image::ImageReader r;
        CHECK(r.Open((dir / "multi_stored.cue").string()));
        CHECK(r.TrackPregapLBA(2) == 4);
        CHECK(r.TrackStartLBA(2) == 6);
        CHECK(r.TrackPregapLBA(3) == 9);
        CHECK(r.TrackStartLBA(3) == 11);
        CHECK(r.GetSectorCount() == 13);
    }

    check_unnamed_gaps(dir);

    fs::remove_all(dir);
    if (g_failures) {
        std::printf("iso_reader_pregap_test: %d failure(s)\n", g_failures);
        return 1;
    }
    std::printf("iso_reader_pregap_test: OK\n");
    return 0;
}
