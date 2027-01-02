// Extracted from psxrecomp; see PROVENANCE.md.
#include "recomp_image/image_reader.hpp"
#include "image_sha256.h"
#include "recomp_image/cue_sheet.hpp"
#include "recomp_image/compressed_iso.hpp"
#include "recomp_image/nintendo_disc.hpp"
#include "recomp_image/wiiu_disc.hpp"
#include <libchdr/cdrom.h>
#include <libchdr/chd.h>
#include <filesystem>
#include <algorithm>
#include <cstring>
#include <cstdio>
#include <limits>

namespace recomp_image {

// PS1 CD-ROM sector size (Mode 2, Form 1 user data)
constexpr size_t SECTOR_SIZE = 2048;

// Full sector size including headers/subchannel (2352 bytes for raw BIN files)
constexpr size_t RAW_SECTOR_SIZE = 2352;

// Offset to user data in raw sector (Mode 2, Form 1)
constexpr size_t RAW_DATA_OFFSET = 24;

// Primary Volume Descriptor location
constexpr uint32_t PVD_SECTOR = 16;

constexpr uint32_t CD_FRAMES_PER_SECOND = 75;
constexpr uint32_t CD_FRAMES_PER_MINUTE = 60 * CD_FRAMES_PER_SECOND;
constexpr uint32_t CD_LEAD_IN_FRAMES = 2 * CD_FRAMES_PER_SECOND;

static bool valid_bcd(uint8_t value) {
    return (value & 0x0f) <= 9 && (value >> 4) <= 9;
}

// Sector size the cue's TRACK modes declare for one FILE: 0 when no track of
// that file names a size, UINT32_MAX when its tracks disagree.
static uint32_t cue_declared_sector_size(
        const std::vector<recomp_image::CueTrackRef>& tracks, size_t file_index) {
    uint32_t declared = 0;
    for (const recomp_image::CueTrackRef& t : tracks) {
        if (t.file_index != file_index || t.sector_size == 0) continue;
        if (declared != 0 && declared != t.sector_size)
            return std::numeric_limits<uint32_t>::max();
        declared = t.sector_size;
    }
    return declared;
}

// Raw (2352) vs cooked (2048) for one stored file. The cue's TRACK mode is
// the authority. File length is not evidence: a raw dump can carry a partial
// trailing sector and still be a multiple of 2048, which a length test mounts
// as a cooked ISO so every read lands mid-sector (LBA 16 reads back zeros and
// the BIOS gives up with SystemError B/906). Without a cue mode, a raw sector
// 0 starts with the 12-byte CD sync pattern and an ISO's system area does not;
// length only decides when sector 0 is unreadable. Returns false for layouts
// this reader cannot mount (conflicting modes, MODE2/2336).
static bool stored_file_is_raw(std::ifstream& file, uint64_t size,
                               uint32_t declared, bool* raw) {
    if (declared == std::numeric_limits<uint32_t>::max() || declared == 2336)
        return false;
    if (declared != 0) {
        *raw = declared == RAW_SECTOR_SIZE;
        return true;
    }
    static const uint8_t kSync[12] = {0x00, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF,
                                      0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0x00};
    uint8_t head[sizeof(kSync)] = {};
    file.clear();
    file.seekg(0, std::ios::beg);
    file.read(reinterpret_cast<char*>(head), sizeof(head));
    const bool have_head = file.gcount() == (std::streamsize)sizeof(head);
    file.clear();
    *raw = have_head ? std::memcmp(head, kSync, sizeof(kSync)) == 0
                     : (size % RAW_SECTOR_SIZE) == 0;
    return true;
}

static uint32_t bcd_to_binary(uint8_t value) {
    return (value >> 4) * 10u + (value & 0x0f);
}

static uint8_t binary_to_bcd(uint32_t value) {
    return static_cast<uint8_t>(((value / 10u) << 4) | (value % 10u));
}

static uint16_t subq_crc(const uint8_t* data) {
    uint16_t crc = 0;
    for (int i = 0; i < 10; ++i) {
        crc ^= static_cast<uint16_t>(data[i]) << 8;
        for (int bit = 0; bit < 8; ++bit)
            crc = (crc & 0x8000) ? static_cast<uint16_t>((crc << 1) ^ 0x1021)
                                : static_cast<uint16_t>(crc << 1);
    }
    return static_cast<uint16_t>(~crc);
}

enum class CHDTrackMode {
    Mode1,
    Mode1Raw,
    Mode2,
    Mode2Form1,
    Mode2Form2,
    Mode2FormMix,
    Mode2Raw,
    Audio,
};

struct CHDSpan {
    uint32_t disc_start = 0;
    uint32_t sector_count = 0;
    uint64_t chd_frame_start = 0;
    CHDTrackMode mode = CHDTrackMode::Mode2Raw;
    bool stored = true;
};

struct CHDState {
    chd_file* file = nullptr;
    uint32_t hunk_bytes = 0;
    uint32_t frames_per_hunk = 0;
    uint32_t current_hunk = std::numeric_limits<uint32_t>::max();
    uint32_t disc_sector_count = 0;
    std::vector<uint8_t> hunk;
    std::vector<CHDSpan> spans;

    ~CHDState() {
        if (file) chd_close(file);
    }
};

static bool parse_chd_track_mode(const char* text, CHDTrackMode& mode) {
    if (std::strcmp(text, "MODE1") == 0) mode = CHDTrackMode::Mode1;
    else if (std::strcmp(text, "MODE1_RAW") == 0) mode = CHDTrackMode::Mode1Raw;
    else if (std::strcmp(text, "MODE2") == 0) mode = CHDTrackMode::Mode2;
    else if (std::strcmp(text, "MODE2_FORM1") == 0) mode = CHDTrackMode::Mode2Form1;
    else if (std::strcmp(text, "MODE2_FORM2") == 0) mode = CHDTrackMode::Mode2Form2;
    else if (std::strcmp(text, "MODE2_FORM_MIX") == 0) mode = CHDTrackMode::Mode2FormMix;
    else if (std::strcmp(text, "MODE2_RAW") == 0) mode = CHDTrackMode::Mode2Raw;
    else if (std::strcmp(text, "AUDIO") == 0) mode = CHDTrackMode::Audio;
    else return false;
    return true;
}

static const CHDSpan* chd_span_for_lba(const CHDState& chd, uint32_t lba) {
    for (const CHDSpan& span : chd.spans) {
        if (lba >= span.disc_start &&
            lba - span.disc_start < span.sector_count) {
            return &span;
        }
    }
    return nullptr;
}

static bool read_chd_raw(CHDState& chd, uint32_t lba, uint8_t* buffer,
                         CHDTrackMode* mode_out) {
    const CHDSpan* span = chd_span_for_lba(chd, lba);
    if (!span) return false;
    if (mode_out) *mode_out = span->mode;
    if (!span->stored) {
        std::memset(buffer, 0, RAW_SECTOR_SIZE);
        return true;
    }

    const uint64_t frame =
        span->chd_frame_start + (uint64_t)(lba - span->disc_start);
    const uint64_t hunk_index64 = frame / chd.frames_per_hunk;
    if (hunk_index64 > std::numeric_limits<uint32_t>::max()) return false;
    const uint32_t hunk_index = (uint32_t)hunk_index64;
    const size_t hunk_offset =
        (size_t)(frame % chd.frames_per_hunk) * CD_FRAME_SIZE;
    if (hunk_offset + CD_MAX_SECTOR_DATA > chd.hunk.size()) return false;

    if (chd.current_hunk != hunk_index) {
        if (chd_read(chd.file, hunk_index, chd.hunk.data()) != CHDERR_NONE) {
            chd.current_hunk = std::numeric_limits<uint32_t>::max();
            return false;
        }
        chd.current_hunk = hunk_index;
    }

    std::memcpy(buffer, chd.hunk.data() + hunk_offset, RAW_SECTOR_SIZE);
    if (span->mode == CHDTrackMode::Audio) {
        // CD audio in CHD is canonical big-endian PCM. The existing BIN/CUE
        // path and CD-ROM mixer exchange little-endian signed samples.
        for (size_t i = 0; i < RAW_SECTOR_SIZE; i += 2)
            std::swap(buffer[i], buffer[i + 1]);
    }
    return true;
}

ImageReader::ImageReader()
    : is_open_(false) {
    root_dir_.lba = 0;
    root_dir_.size = 0;
}

ImageReader::~ImageReader() {
    Close();
}

bool ImageReader::Open(const std::string& filename) {
    // Close any previously opened image (also resets tracks/segments)
    Close();
    open_error_.clear();

    // Check if file exists
    std::error_code existence_error;
    if (!std::filesystem::exists(filename, existence_error)) {
        open_error_ = "Image file does not exist or cannot be accessed";
        return false;
    }

    if (WiiUDisc::probe(std::filesystem::u8path(filename))) {
        // Wii U disc (WUD/WUX), exactly as dumped: one cooked data track.
        try {
            wiiu_ = std::make_unique<WiiUDisc>(std::filesystem::u8path(filename));
        } catch (const std::exception& error) {
            open_error_ = error.what();
            return false;
        }
        const uint64_t sectors = wiiu_->size() / SECTOR_SIZE;
        if (sectors == 0 || sectors > std::numeric_limits<uint32_t>::max()) {
            Close();
            open_error_ = "Disc image size is not addressable";
            return false;
        }
        disc_sector_count_ = static_cast<uint32_t>(sectors);
        CDTrack t;
        t.number = 1; t.is_audio = false; t.start_lba = 0; t.pregap_lba = 0;
        tracks_.push_back(t);
        bin_path_ = filename;
        is_open_ = true;
        volume_id_.clear();
        root_dir_.lba = 0;
        root_dir_.size = 0;
        return true;
    }

    if (NintendoDisc::probe(std::filesystem::u8path(filename))) {
        // GameCube or Wii disc (any container, NKit restored): one cooked data track.
        try {
            NintendoDisc::Options options;
            if (!verification_cache_.empty())
                options.verification_cache = std::filesystem::u8path(verification_cache_);
            nintendo_ = std::make_unique<NintendoDisc>(std::filesystem::u8path(filename), options);
        } catch (const std::exception& error) {
            open_error_ = error.what();
            return false;
        }
        const uint64_t sectors = nintendo_->size() / SECTOR_SIZE;
        if (sectors == 0 || sectors > std::numeric_limits<uint32_t>::max()) {
            Close();
            open_error_ = "Disc image size is not addressable";
            return false;
        }
        disc_sector_count_ = static_cast<uint32_t>(sectors);
        CDTrack t;
        t.number = 1; t.is_audio = false; t.start_lba = 0; t.pregap_lba = 0;
        tracks_.push_back(t);
        bin_path_ = filename;
        is_open_ = true;
        if (!ParseVolumeDescriptor()) {
            volume_id_.clear();
            root_dir_.lba = 0;
            root_dir_.size = 0;
        }
        return true;
    }

    if (CompressedIso::probe(std::filesystem::u8path(filename))) {
        // Cooked 2048-byte sectors decompressed on demand; one data track.
        try {
            cso_ = std::make_unique<CompressedIso>(std::filesystem::u8path(filename));
        } catch (const std::exception& error) {
            open_error_ = error.what();
            return false;
        }
        const uint64_t sectors = cso_->size() / SECTOR_SIZE;
        if (sectors == 0 || sectors > std::numeric_limits<uint32_t>::max()) {
            Close();
            return false;
        }
        disc_sector_count_ = static_cast<uint32_t>(sectors);
        CDTrack t;
        t.number = 1; t.is_audio = false; t.start_lba = 0; t.pregap_lba = 0;
        tracks_.push_back(t);
        bin_path_ = filename;
        is_open_ = true;
        if (!ParseVolumeDescriptor()) {
            volume_id_.clear();
            root_dir_.lba = 0;
            root_dir_.size = 0;
        }
        return true;
    }

    if (recomp_image::path_has_extension_ci(
            std::filesystem::path(filename), ".chd")) {
        auto state = std::make_unique<CHDState>();
        if (chd_open(filename.c_str(), CHD_OPEN_READ, nullptr, &state->file) !=
            CHDERR_NONE) {
            return false;
        }
        const chd_header* header = chd_get_header(state->file);
        if (!header || header->hunkbytes == 0 || header->hunkbytes > 16u * 1024u * 1024u ||
            (header->hunkbytes % CD_FRAME_SIZE) != 0) {
            return false;
        }
        state->hunk_bytes = header->hunkbytes;
        state->frames_per_hunk = header->hunkbytes / CD_FRAME_SIZE;
        state->hunk.resize(header->hunkbytes);

        uint32_t disc_lba = 0;
        uint64_t chd_frame = 0;
        for (uint32_t index = 0; index < CD_MAX_TRACKS; ++index) {
            char metadata[256] = {};
            uint32_t metadata_length = 0;
            int number = 0;
            int frames = 0;
            int pregap = 0;
            int postgap = 0;
            char type[64] = {};
            char subtype[64] = {};
            char pgtype[64] = {};
            char pgsub[64] = {};

            chd_error err = chd_get_metadata(
                state->file, CDROM_TRACK_METADATA2_TAG, index,
                metadata, sizeof(metadata) - 1, &metadata_length, nullptr, nullptr);
            bool v2 = err == CHDERR_NONE;
            if (v2) {
                if (std::sscanf(
                        metadata,
                        "TRACK:%d TYPE:%63s SUBTYPE:%63s FRAMES:%d "
                        "PREGAP:%d PGTYPE:%63s PGSUB:%63s POSTGAP:%d",
                        &number, type, subtype, &frames, &pregap,
                        pgtype, pgsub, &postgap) != 8) {
                    return false;
                }
            } else {
                err = chd_get_metadata(
                    state->file, CDROM_TRACK_METADATA_TAG, index,
                    metadata, sizeof(metadata) - 1, &metadata_length, nullptr, nullptr);
                if (err == CHDERR_METADATA_NOT_FOUND) break;
                if (err != CHDERR_NONE ||
                    std::sscanf(metadata,
                        "TRACK:%d TYPE:%63s SUBTYPE:%63s FRAMES:%d",
                        &number, type, subtype, &frames) != 4) {
                    return false;
                }
            }

            CHDTrackMode mode;
            if (number != (int)index + 1 || frames <= 0 || pregap < 0 || postgap < 0 ||
                !parse_chd_track_mode(type, mode)) {
                return false;
            }

            const bool pregap_stored =
                v2 && pregap > 0 && (pgtype[0] == 'V' || pgtype[0] == 'v');
            const uint32_t stored_pregap =
                pregap_stored ? std::min<uint32_t>((uint32_t)pregap,
                                                    (uint32_t)frames) : 0;
            const uint32_t virtual_pregap =
                !pregap_stored && pregap > 0 ? (uint32_t)pregap : 0;
            if ((uint64_t)disc_lba + (uint32_t)frames + virtual_pregap + (uint32_t)postgap > UINT32_MAX) return false;
            const uint32_t pregap_lba = disc_lba;

            if (virtual_pregap) {
                state->spans.push_back(
                    {disc_lba, virtual_pregap, 0, mode, false});
                disc_lba += virtual_pregap;
            }

            state->spans.push_back(
                {disc_lba, (uint32_t)frames, chd_frame, mode, true});
            CDTrack track;
            track.number = number;
            track.is_audio = mode == CHDTrackMode::Audio;
            track.start_lba = disc_lba + stored_pregap;
            track.pregap_lba = pregap_lba;
            tracks_.push_back(track);

            disc_lba += (uint32_t)frames;
            if (postgap) {
                state->spans.push_back({disc_lba, (uint32_t)postgap, 0, mode, false});
                disc_lba += (uint32_t)postgap;
            }
            chd_frame += (uint32_t)frames;
            chd_frame = (chd_frame + CD_TRACK_PADDING - 1) &
                        ~(uint64_t)(CD_TRACK_PADDING - 1);
        }
        if (tracks_.empty()) return false;

        state->disc_sector_count = disc_lba;
        bin_path_ = filename;
        chd_ = std::move(state);
        is_open_ = true;
        if (!ParseVolumeDescriptor()) {
            volume_id_.clear();
            root_dir_.lba = 0;
            root_dir_.size = 0;
        }
        if (!LoadSBICompanion(filename)) {
            Close();
            return false;
        }
        return true;
    }

    // Ordered list of BINARY files backing the disc. A bare .bin/.iso is a
    // single-entry list; a .cue contributes one entry per FILE line (redump
    // multi-track dumps ship one file per track).
    std::vector<std::string> bin_files;

    // Tracks parsed from the cue. INDEX times in a cue are relative to the
    // OWNING FILE, so remember which file each track belongs to and convert
    // to disc-relative LBAs once the segment table (with each file's first
    // disc sector) is built below.
    using PendingTrack = recomp_image::CueTrackRef;
    std::vector<PendingTrack> pending_tracks;

    if (recomp_image::path_has_extension_ci(std::filesystem::path(filename), ".cue")) {
        // Parse the .cue via the shared parser: resolve every FILE, AND build
        // the track TOC from the TRACK/INDEX lines. Single-file cues keep
        // their historical behavior; multi-file cues (data track + CD-DA audio
        // tracks in separate .bin files) map each file to a contiguous run of
        // disc sectors, concatenated in cue order.
        const recomp_image::CueSheet sheet =
            recomp_image::parse_cue_sheet(std::filesystem::path(filename));

        // A cue we cannot read, one that names no FILE, or one whose payload is
        // not raw BINARY (WAVE/MP3 have no fixed sector geometry — mis-mapping
        // the TOC would be worse than refusing the image) has nothing to mount.
        if (!sheet.usable()) {
            return false;
        }

        bin_files.reserve(sheet.files.size());
        for (const recomp_image::CueFileRef& f : sheet.files) {
            bin_files.push_back(f.path.string());
        }
        pending_tracks = sheet.tracks;
        cue_without_gaps_ = !sheet.names_gap;
    } else {
        bin_files.push_back(filename);
    }

    // Build the segment table: open every file and lay it out at the next
    // disc-relative sector. Every file must open — a multi-file dump with a
    // missing track file would otherwise silently read the wrong sectors.
    for (const std::string& bin_name : bin_files) {
        BinSegment seg;
        seg.path = bin_name;
        seg.file.open(bin_name, std::ios::binary);
        if (!seg.file.is_open()) {
            Close();
            return false;
        }
        seg.file.seekg(0, std::ios::end);
        const std::streampos file_size = seg.file.tellg();
        seg.file.clear();
        if (file_size <= 0) {
            Close();
            return false;
        }
        const uint64_t size = static_cast<uint64_t>(file_size);
        if (!stored_file_is_raw(seg.file, size,
                                cue_declared_sector_size(pending_tracks, segments_.size()),
                                &seg.raw)) {
            Close();
            return false;
        }
        // Whole sectors only; a partial trailing sector is not addressable.
        if (size / (seg.raw ? RAW_SECTOR_SIZE : SECTOR_SIZE) > UINT32_MAX) { Close(); return false; }
        seg.sector_count = static_cast<uint32_t>(size / (seg.raw ? RAW_SECTOR_SIZE
                                                                 : SECTOR_SIZE));
        if (seg.sector_count == 0) { Close(); return false; }
        seg.start_lba    = 0;  // assigned by the layout pass below
        segments_.push_back(std::move(seg));
    }

    // Lay the files out on the disc and convert the pending cue tracks to
    // disc-relative LBAs. INDEX times are file-relative; a cue PREGAP (before
    // a track's INDEX 00/01) or POSTGAP (after its data) is a run of sectors
    // the dump does not store, so it becomes a virtual span and moves every
    // later disc LBA. Real discs carry those sectors, and games locate tracks
    // through the TOC (GetTD), so dropping them shifts every later track
    // earlier than the game expects. Without gap lines each file is one stored
    // span and the layout is the plain concatenation of the files.
    uint64_t layout_total = 0;
    for (const auto& seg : segments_) layout_total += seg.sector_count;
    int expected_track = 1;
    for (const auto& track : pending_tracks) {
        if (track.number != expected_track++ || track.number > 99 ||
            track.file_index >= segments_.size() || track.sector_size == 0 ||
            track.index01 >= segments_[track.file_index].sector_count ||
            (track.has_index00 && track.index00 > track.index01)) {
            Close(); return false;
        }
        layout_total += (uint64_t)track.pregap + track.postgap;
    }
    if (layout_total > UINT32_MAX) { Close(); return false; }
    uint32_t disc = 0;
    auto push_stored = [&](size_t seg_index, uint32_t from, uint32_t to) {
        if (to <= from) return;
        spans_.push_back({disc, to - from, (int)seg_index, from});
        disc += to - from;
    };
    auto push_virtual = [&](uint32_t count) {
        if (count == 0) return;
        spans_.push_back({disc, count, -1, 0});
        disc += count;
    };
    for (size_t si = 0; si < segments_.size(); ++si) {
        BinSegment& seg = segments_[si];
        const uint32_t n = seg.sector_count;
        seg.start_lba = disc;
        uint32_t cursor = 0;
        for (size_t pi = 0; pi < pending_tracks.size(); ++pi) {
            const PendingTrack& p = pending_tracks[pi];
            if (p.file_index != si) continue;
            // The track's region in the file starts at INDEX 00 when it has
            // one; its PREGAP (if any) sits just before that point.
            const uint32_t region =
                std::min(std::max(p.has_index00 ? p.index00 : p.index01, cursor), n);
            push_stored(si, cursor, region);
            cursor = region;

            CDTrack t;
            t.number     = p.number;
            t.is_audio   = p.is_audio;
            t.pregap_lba = disc;
            push_virtual(p.pregap);
            t.start_lba  = disc + (p.index01 > region ? p.index01 - region : 0);
            tracks_.push_back(t);

            if (p.postgap) {
                // POSTGAP follows the track's stored data: the next track of
                // this file starts its region there, else the file ends.
                uint32_t end = n;
                for (size_t qi = pi + 1; qi < pending_tracks.size(); ++qi) {
                    const PendingTrack& q = pending_tracks[qi];
                    if (q.file_index != si) continue;
                    end = std::min(std::max(q.has_index00 ? q.index00 : q.index01,
                                            cursor), n);
                    break;
                }
                push_stored(si, cursor, end);
                cursor = end;
                push_virtual(p.postgap);
            }
        }
        push_stored(si, cursor, n);
    }
    disc_sector_count_ = disc;

    // Synthesize a single data track for a bare .bin/.iso or a .cue with no
    // parseable TRACK entries, so TrackCount() is always >= 1.
    if (tracks_.empty()) {
        CDTrack t;
        t.number = 1; t.is_audio = false; t.start_lba = 0; t.pregap_lba = 0;
        tracks_.push_back(t);
    }

    // Store the resolved data-track path for callers
    bin_path_ = segments_.front().path;

    is_open_ = true;

    // Parse the volume descriptor to extract filesystem metadata when
    // present. Runtime CD-ROM access only needs sector reads, so keep the
    // image mounted even if an ISO9660 header is missing or nonstandard.
    if (!ParseVolumeDescriptor()) {
        volume_id_.clear();
        root_dir_.lba = 0;
        root_dir_.size = 0;
    }

    if (!LoadSBICompanion(filename)) {
        Close();
        return false;
    }

    return true;
}

bool ImageReader::FirstFileIsRaw(const std::string& path, bool* raw) {
    if (!raw) return false;
    std::string stored = path;
    uint32_t declared = 0;
    if (recomp_image::path_has_extension_ci(std::filesystem::path(path), ".cue")) {
        const recomp_image::CueSheet sheet =
            recomp_image::parse_cue_sheet(std::filesystem::path(path));
        if (!sheet.opened || sheet.files.empty()) return false;
        stored = sheet.files.front().path.string();
        declared = cue_declared_sector_size(sheet.tracks, 0);
    }
    std::ifstream file(stored, std::ios::binary);
    if (!file.is_open()) return false;
    file.seekg(0, std::ios::end);
    const std::streampos size = file.tellg();
    if (size <= 0) return false;
    return stored_file_is_raw(file, static_cast<uint64_t>(size), declared, raw);
}

void ImageReader::Close() {
    chd_.reset();
    cso_.reset();
    nintendo_.reset();
    wiiu_.reset();
    for (BinSegment& seg : segments_) {
        if (seg.file.is_open()) {
            seg.file.close();
        }
    }
    segments_.clear();
    spans_.clear();
    disc_sector_count_ = 0;
    cue_without_gaps_ = false;
    tracks_.clear();
    subq_replacements_.clear();
    bin_path_.clear();
    volume_id_.clear();
    root_dir_.lba = 0;
    root_dir_.size = 0;
    is_open_ = false;
}

bool ImageReader::LoadSBICompanion(const std::string& image_path) {
    std::filesystem::path path(image_path);
    path.replace_extension(".sbi");
    if (!std::filesystem::exists(path)) return true;

    std::ifstream file(path, std::ios::binary);
    if (!file.is_open()) return false;
    char header[4] = {};
    file.read(header, sizeof(header));
    if (file.gcount() != sizeof(header) ||
        std::memcmp(header, "SBI\0", sizeof(header)) != 0) {
        return false;
    }

    while (true) {
        uint8_t record[14] = {};
        file.read(reinterpret_cast<char*>(record), sizeof(record));
        if (file.gcount() == 0 && file.eof()) break;
        if (file.gcount() != sizeof(record) || record[3] != 1 ||
            !valid_bcd(record[0]) || !valid_bcd(record[1]) ||
            !valid_bcd(record[2])) {
            return false;
        }
        const uint32_t absolute_frame =
            bcd_to_binary(record[0]) * CD_FRAMES_PER_MINUTE +
            bcd_to_binary(record[1]) * CD_FRAMES_PER_SECOND +
            bcd_to_binary(record[2]);
        if (absolute_frame < CD_LEAD_IN_FRAMES) return false;
        const uint32_t lba = absolute_frame - CD_LEAD_IN_FRAMES;
        std::array<uint8_t, 12> subq = {};
        std::memcpy(subq.data(), record + 4, 10);
        const uint16_t invalid_crc = static_cast<uint16_t>(subq_crc(subq.data()) ^ 0xffff);
        subq[10] = static_cast<uint8_t>(invalid_crc >> 8);
        subq[11] = static_cast<uint8_t>(invalid_crc);
        if (!subq_replacements_.emplace(lba, subq).second) return false;
    }
    return !subq_replacements_.empty();
}

bool ImageReader::ReadSubChannelQ(uint32_t lba, uint8_t* buffer, bool* valid) const {
    if (!buffer || !valid || !is_open_) return false;
    const auto replacement = subq_replacements_.find(lba);
    if (replacement != subq_replacements_.end()) {
        std::memcpy(buffer, replacement->second.data(), replacement->second.size());
        *valid = false;
        return true;
    }

    int track = 1;
    for (const CDTrack& candidate : tracks_) {
        // INDEX 00 belongs to the following track. CD-DA auto-pause compares
        // this track number even when playback starts within its pregap.
        if (candidate.pregap_lba > lba) break;
        track = candidate.number;
    }
    const uint32_t track_lba = TrackStartLBA(track);
    const bool pregap = lba < track_lba;
    const uint32_t relative = pregap ? track_lba - lba : lba - track_lba;
    const uint32_t absolute = lba + 150;
    std::memset(buffer, 0, 12);
    buffer[0] = TrackIsAudio(track) ? 0x01 : 0x41;
    buffer[1] = binary_to_bcd(static_cast<uint32_t>(track));
    buffer[2] = pregap ? 0x00 : 0x01;
    buffer[3] = binary_to_bcd(relative / CD_FRAMES_PER_MINUTE);
    buffer[4] = binary_to_bcd((relative / CD_FRAMES_PER_SECOND) % 60);
    buffer[5] = binary_to_bcd(relative % CD_FRAMES_PER_SECOND);
    // Raw twelve-byte Q includes a reserved zero between relative and
    // absolute positions. GetlocP omits this byte when forming its response.
    buffer[7] = binary_to_bcd(absolute / CD_FRAMES_PER_MINUTE);
    buffer[8] = binary_to_bcd((absolute / CD_FRAMES_PER_SECOND) % 60);
    buffer[9] = binary_to_bcd(absolute % CD_FRAMES_PER_SECOND);
    const uint16_t crc = subq_crc(buffer);
    buffer[10] = static_cast<uint8_t>(crc >> 8);
    buffer[11] = static_cast<uint8_t>(crc);
    *valid = true;
    return true;
}

const BinSpan* ImageReader::SpanForLBA(uint32_t lba) const {
    // Linear scan: images carry a handful of spans (one per track file, plus
    // one per cue gap).
    for (const BinSpan& span : spans_) {
        if (lba >= span.disc_start && lba - span.disc_start < span.sector_count) {
            return &span;
        }
    }
    return nullptr;
}

bool ImageReader::ReadSector(uint32_t lba, uint8_t* buffer) {
    if (!is_open_ || !buffer) {
        return false;
    }

    if (chd_) {
        uint8_t raw[RAW_SECTOR_SIZE];
        CHDTrackMode mode;
        if (!read_chd_raw(*chd_, lba, raw, &mode)) return false;
        const size_t offset =
            (mode == CHDTrackMode::Mode1 ||
             mode == CHDTrackMode::Mode1Raw) ? 16 : RAW_DATA_OFFSET;
        std::memcpy(buffer, raw + offset, SECTOR_SIZE);
        return true;
    }

    if (cso_) {
        if (lba >= disc_sector_count_) return false;
        try {
            cso_->read_into(uint64_t(lba) * SECTOR_SIZE, buffer, SECTOR_SIZE);
        } catch (const std::exception&) {
            return false;
        }
        return true;
    }

    if (nintendo_) {
        if (lba >= disc_sector_count_) return false;
        try {
            nintendo_->read_into(uint64_t(lba) * SECTOR_SIZE, buffer, SECTOR_SIZE);
        } catch (const std::exception&) {
            return false;
        }
        return true;
    }

    if (wiiu_) {
        if (lba >= disc_sector_count_) return false;
        try {
            wiiu_->read_into(uint64_t(lba) * SECTOR_SIZE, buffer, SECTOR_SIZE);
        } catch (const std::exception&) {
            return false;
        }
        return true;
    }

    const BinSpan* span = SpanForLBA(lba);
    if (!span) {
        return false;
    }
    if (span->segment < 0) {
        // Cue PREGAP/POSTGAP: not stored in the dump; reads back as zero.
        std::memset(buffer, 0, SECTOR_SIZE);
        return true;
    }
    BinSegment* seg = &segments_[(size_t)span->segment];
    const uint32_t local_lba = span->file_sector + (lba - span->disc_start);

    // Clear any error flags from a previous failed read
    seg->file.clear();

    if (seg->raw) {
        // Raw BIN format - read full sector, extract user data
        const auto base = static_cast<std::streamoff>(local_lba) * RAW_SECTOR_SIZE;
        seg->file.seekg(base + 15, std::ios::beg);
        char mode = 0;
        seg->file.read(&mode, 1);
        if (seg->file.gcount() != 1) { seg->file.clear(); return false; }
        std::streampos offset = base + (mode == 1 ? 16 : RAW_DATA_OFFSET);
        seg->file.seekg(offset, std::ios::beg);

        if (!seg->file.good()) {
            seg->file.clear();
            return false;
        }

        seg->file.read(reinterpret_cast<char*>(buffer), SECTOR_SIZE);
        std::streamsize bytes_read = seg->file.gcount();
        bool success = (bytes_read == SECTOR_SIZE);
        seg->file.clear();
        return success;
    } else {
        // ISO format - sectors are already 2048 bytes
        std::streampos offset = static_cast<std::streampos>(local_lba) * SECTOR_SIZE;
        seg->file.seekg(offset, std::ios::beg);

        if (!seg->file.good()) {
            seg->file.clear();
            return false;
        }

        seg->file.read(reinterpret_cast<char*>(buffer), SECTOR_SIZE);
        std::streamsize bytes_read = seg->file.gcount();
        bool success = (bytes_read == SECTOR_SIZE);
        seg->file.clear();
        return success;
    }
}

bool ImageReader::ReadRawSector(uint32_t lba, uint8_t* buffer) {
    if (!is_open_ || !buffer) {
        return false;
    }

    if (chd_) return read_chd_raw(*chd_, lba, buffer, nullptr);
    if (cso_ || nintendo_ || wiiu_) return false;  // Cooked-only containers.

    const BinSpan* span = SpanForLBA(lba);
    if (!span) {
        return false;
    }
    if (span->segment < 0) {
        // Cue PREGAP/POSTGAP: not stored in the dump; digital silence, the
        // same as the CHD path's virtual pregap.
        std::memset(buffer, 0, RAW_SECTOR_SIZE);
        return true;
    }
    BinSegment* seg = &segments_[(size_t)span->segment];
    if (!seg->raw) {
        return false;
    }
    const uint32_t local_lba = span->file_sector + (lba - span->disc_start);

    seg->file.clear();
    std::streampos offset = static_cast<std::streampos>(local_lba) * RAW_SECTOR_SIZE;
    seg->file.seekg(offset, std::ios::beg);
    if (!seg->file.good()) {
        seg->file.clear();
        return false;
    }

    seg->file.read(reinterpret_cast<char*>(buffer), RAW_SECTOR_SIZE);
    std::streamsize bytes_read = seg->file.gcount();
    bool success = (bytes_read == RAW_SECTOR_SIZE);
    seg->file.clear();
    return success;
}

void ImageReader::VerifyRestore() {
    if (nintendo_) nintendo_->verify_restore();
}

bool ImageReader::SupplyKeys(const NintendoKeys& keys) {
    if (nintendo_) { nintendo_->supply_keys(keys); return true; }
    if (wiiu_) { wiiu_->supply_keys(keys); return true; }
    return false;
}

uint64_t ImageReader::GetByteSize() {
    if (!is_open_) return 0;
    if (nintendo_) return nintendo_->size();
    if (wiiu_) return wiiu_->size();
    if (cso_) return cso_->size();
    return uint64_t(GetSectorCount()) * SECTOR_SIZE;
}

bool ImageReader::ReadBytes(uint64_t offset, uint8_t* buffer, size_t count) {
    if (!is_open_ || (!buffer && count)) return false;
    const uint64_t size = GetByteSize();
    if (offset > size || count > size - offset) return false;
    try {
        if (nintendo_) { nintendo_->read_into(offset, buffer, count); return true; }
        if (wiiu_) { wiiu_->read_into(offset, buffer, count); return true; }
        if (cso_) { cso_->read_into(offset, buffer, count); return true; }
    } catch (const std::exception&) {
        return false;
    }
    uint8_t sector[SECTOR_SIZE];
    while (count) {
        const uint32_t lba = static_cast<uint32_t>(offset / SECTOR_SIZE);
        const size_t within = static_cast<size_t>(offset % SECTOR_SIZE);
        const size_t take = std::min(count, SECTOR_SIZE - within);
        if (!ReadSector(lba, sector)) return false;
        std::memcpy(buffer, sector + within, take);
        buffer += take; offset += take; count -= take;
    }
    return true;
}

const char* ImageReader::GetContainerName() const {
    if (!is_open_) return "";
    if (nintendo_) return nintendo_->container_name();
    if (wiiu_) return wiiu_->container_name();
    if (cso_) return cso_->format() == CompressedIso::Format::Ziso ? "ziso" : "ciso";
    if (chd_) return "chd";
    for (const BinSegment& seg : segments_)
        if (seg.raw) return "bin";
    return "iso";
}

bool ImageReader::IsOpen() const {
    return is_open_;
}

std::string ImageReader::GetVolumeID() const {
    return volume_id_;
}

std::string ImageReader::GetBinPath() const {
    return bin_path_;
}

uint32_t ImageReader::GetSectorCount() {
    if (!is_open_) {
        return 0;
    }
    if (chd_) return chd_->disc_sector_count;
    return disc_sector_count_;
}

int ImageReader::TrackCount() const {
    return static_cast<int>(tracks_.size());
}

uint32_t ImageReader::TrackStartLBA(int track) const {
    for (const auto& t : tracks_) {
        if (t.number == track) return t.start_lba;
    }
    return 0;
}

uint32_t ImageReader::TrackPregapLBA(int track) const {
    for (const auto& t : tracks_) {
        if (t.number == track) return t.pregap_lba;
    }
    return 0;
}

bool ImageReader::TrackIsAudio(int track) const {
    for (const auto& t : tracks_) {
        if (t.number == track) return t.is_audio;
    }
    return false;
}

int ImageReader::FindUnnamedGaps() {
    constexpr uint32_t GAP = 2 * CD_FRAMES_PER_SECOND;
    if (!is_open_ || !cue_without_gaps_) return 0;
    int found = 0;
    uint8_t sector[RAW_SECTOR_SIZE];
    for (size_t i = 1; i < tracks_.size(); ++i) {
        CDTrack& track = tracks_[i];
        // The track before keeps at least one sector of its own.
        if (!track.is_audio || track.pregap_lba != track.start_lba ||
            track.start_lba <= tracks_[i - 1].start_lba + GAP)
            continue;
        const uint32_t gap = track.start_lba - GAP;
        uint32_t lba = gap;
        while (lba < track.start_lba && ReadRawSector(lba, sector) &&
               std::all_of(sector, sector + RAW_SECTOR_SIZE, [](uint8_t b) { return b == 0; }))
            ++lba;
        if (lba < track.start_lba) continue;
        track.pregap_lba = gap;
        ++found;
    }
    return found;
}

RootDirectoryInfo ImageReader::GetRootDirectory() const {
    return root_dir_;
}

uint32_t ImageReader::Read733(const uint8_t* data) const {
    // Read little-endian half of both-endian 32-bit value
    return (uint32_t)data[0] | ((uint32_t)data[1] << 8) | ((uint32_t)data[2] << 16) | ((uint32_t)data[3] << 24);
}

bool ImageReader::ParseVolumeDescriptor() {
    // Read Primary Volume Descriptor from sector 16
    uint8_t pvd[SECTOR_SIZE];
    if (!ReadSector(PVD_SECTOR, pvd)) {
        return false;
    }

    // Verify ISO9660 signature: offset 1 should contain "CD001"
    if (pvd[0] != 0x01 || std::memcmp(&pvd[1], "CD001", 5) != 0) {
        return false;  // Not a valid ISO9660 disc
    }

    // Extract volume ID (offset 40, 32 bytes, space-padded ASCII)
    volume_id_.clear();
    for (int i = 0; i < 32; i++) {
        char c = pvd[40 + i];
        if (c != ' ' && c != '\0') {
            volume_id_ += c;
        }
    }

    // Extract root directory record (offset 156, 34 bytes)
    const uint8_t* root_record = &pvd[156];

    // Root directory LBA is at offset 2 within the directory record (both-endian 32-bit)
    root_dir_.lba = Read733(&root_record[2]);

    // Root directory size is at offset 10 within the directory record (both-endian 32-bit)
    root_dir_.size = Read733(&root_record[10]);

    return true;
}

bool ImageReader::ParseDirectoryRecord(const uint8_t* data, ISOFileEntry& entry) const {
    // Check record length (offset 0)
    uint8_t record_len = data[0];
    if (record_len == 0 || record_len < 33) {
        return false;  // Invalid or padding record
    }

    // Extract LBA (offset 2, both-endian 32-bit)
    if (data[32] > record_len - 33) return false;
    entry.lba = Read733(&data[2]);

    // Extract file size (offset 10, both-endian 32-bit)
    entry.size = Read733(&data[10]);

    // Extract file flags (offset 25)
    uint8_t flags = data[25];
    entry.is_directory = (flags & 0x02) != 0;

    // Extract filename length (offset 32)
    uint8_t name_len = data[32];
    if (name_len == 0) {
        return false;  // Invalid record
    }

    // Extract filename (offset 33)
    const char* name_ptr = reinterpret_cast<const char*>(&data[33]);

    // Handle special directory entries
    if (name_len == 1 && name_ptr[0] == '\x00') {
        entry.name = ".";  // Current directory
        return true;
    }
    if (name_len == 1 && name_ptr[0] == '\x01') {
        entry.name = "..";  // Parent directory
        return true;
    }

    // Parse regular filename, strip version suffix (";1")
    entry.name.clear();
    for (uint8_t i = 0; i < name_len; i++) {
        char c = name_ptr[i];
        if (c == ';') {
            break;  // Stop at version separator
        }
        entry.name += c;
    }

    return true;
}

std::vector<ISOFileEntry> ImageReader::ListFilesByLBA(uint32_t lba, uint32_t dir_size) {
    std::vector<ISOFileEntry> results;

    if (!is_open_ || lba == 0 || dir_size == 0) {
        return results;
    }

    // Calculate number of sectors needed for directory data
    const uint64_t num_sectors64 = ((uint64_t)dir_size + 2047) / 2048;
    if (num_sectors64 > GetSectorCount() || lba >= GetSectorCount() ||
        num_sectors64 > GetSectorCount() - lba || dir_size > 64u * 1024u * 1024u) return results;
    uint32_t num_sectors = (uint32_t)num_sectors64;

    // Allocate buffer for directory data
    std::vector<uint8_t> dir_data(num_sectors * 2048, 0);

    // Read all directory sectors
    for (uint32_t i = 0; i < num_sectors; i++) {
        if (!ReadSector(lba + i, &dir_data[i * 2048])) {
            return results;  // Error reading sector
        }
    }

    // Parse directory records
    uint32_t offset = 0;
    while (offset < dir_size) {
        uint8_t record_len = dir_data[offset];

        if (record_len == 0) {
            // Skip to next sector boundary
            uint32_t sector_offset = offset % 2048;
            if (sector_offset != 0) {
                offset += (2048 - sector_offset);
                continue;
            }
            break;
        }

        if (record_len < 33 || offset + record_len > dir_size ||
            record_len > 2048 - offset % 2048) break;

        ISOFileEntry entry;
        if (ParseDirectoryRecord(&dir_data[offset], entry)) {
            if (entry.name != "." && entry.name != "..") {
                results.push_back(entry);
            }
        }

        offset += record_len;
    }

    return results;
}

std::vector<ISOFileEntry> ImageReader::ListFiles(const std::string& path) {
    std::vector<ISOFileEntry> results;

    // Check if file is open
    if (!is_open_) {
        return results;
    }

    if (path.empty()) {
        // List root directory
        RootDirectoryInfo root = GetRootDirectory();
        return ListFilesByLBA(root.lba, root.size);
    }

    // Non-empty path: navigate to that subdirectory within the root
    // Find the matching directory entry in root
    RootDirectoryInfo root = GetRootDirectory();
    std::vector<ISOFileEntry> root_entries = ListFilesByLBA(root.lba, root.size);

    std::string path_upper = path;
    std::transform(path_upper.begin(), path_upper.end(), path_upper.begin(),
                   [](unsigned char c) { return std::toupper(c); });

    for (const auto& e : root_entries) {
        if (!e.is_directory) continue;
        std::string name_upper = e.name;
        std::transform(name_upper.begin(), name_upper.end(), name_upper.begin(),
                       [](unsigned char c) { return std::toupper(c); });
        if (name_upper == path_upper) {
            // Found the subdirectory — list its contents
            return ListFilesByLBA(e.lba, e.size > 0 ? e.size : 2048);
        }
    }

    return results;  // Directory not found
}

bool ImageReader::FindFile(const std::string& path, ISOFileEntry& entry) {
    // Check if file is open
    if (!is_open_) {
        return false;
    }

    // Check if path contains a directory separator
    size_t sep = path.find('/');
    if (sep == std::string::npos) {
        sep = path.find('\\');
    }

    if (sep != std::string::npos) {
        // Subdirectory path: "DIR/FILE" or "DIR\FILE"
        std::string dir_name  = path.substr(0, sep);
        std::string file_name = path.substr(sep + 1);

        // List the subdirectory
        std::vector<ISOFileEntry> sub_files = ListFiles(dir_name);

        std::string file_upper = file_name;
        std::transform(file_upper.begin(), file_upper.end(), file_upper.begin(),
                       [](unsigned char c) { return std::toupper(c); });

        for (const auto& f : sub_files) {
            std::string name_upper = f.name;
            std::transform(name_upper.begin(), name_upper.end(), name_upper.begin(),
                           [](unsigned char c) { return std::toupper(c); });
            if (name_upper == file_upper) {
                entry = f;
                return true;
            }
        }
        return false;
    }

    // Root-level file: search root directory
    std::vector<ISOFileEntry> files = ListFiles("");

    // Search for matching filename (case-insensitive comparison)
    for (const auto& file : files) {
        std::string file_upper = file.name;
        std::string path_upper = path;

        std::transform(file_upper.begin(), file_upper.end(), file_upper.begin(),
                       [](unsigned char c) { return std::toupper(c); });
        std::transform(path_upper.begin(), path_upper.end(), path_upper.begin(),
                       [](unsigned char c) { return std::toupper(c); });

        if (file_upper == path_upper) {
            entry = file;
            return true;
        }
    }

    // File not found
    return false;
}

size_t ImageReader::ReadFile(const std::string& path, uint8_t* buffer, size_t max_size) {
    ISOFileEntry entry;
    if (!buffer || !FindFile(path, entry)) return 0;
    return ReadFile(entry, 0, buffer, max_size);
}

size_t ImageReader::ReadFile(const ISOFileEntry& entry, uint32_t offset, uint8_t* buffer,
                           size_t max_size) {
    if (!buffer || entry.is_directory || offset >= entry.size) return 0;

    const size_t size = std::min(static_cast<size_t>(entry.size - offset), max_size);
    uint64_t lba = static_cast<uint64_t>(entry.lba) + offset / SECTOR_SIZE;
    size_t sector_offset = offset % SECTOR_SIZE;
    size_t done = 0;
    uint8_t sector[SECTOR_SIZE];
    while (done < size && lba <= std::numeric_limits<uint32_t>::max()) {
        const size_t count = std::min(size - done, SECTOR_SIZE - sector_offset);
        if (sector_offset == 0 && count == SECTOR_SIZE) {
            if (!ReadSector(static_cast<uint32_t>(lba), buffer + done)) break;
        } else {
            if (!ReadSector(static_cast<uint32_t>(lba), sector)) break;
            std::memcpy(buffer + done, sector + sector_offset, count);
        }
        done += count;
        ++lba;
        sector_offset = 0;
    }
    return done;
}

size_t ImageReader::GetFileSize(const std::string& path) {
    // Find the file
    ISOFileEntry entry;
    if (!FindFile(path, entry)) {
        return 0;  // File not found
    }

    // Return file size
    return entry.size;
}


bool ImageReader::ReadView(uint32_t lba, recomp_image_view view, uint8_t* buffer, size_t capacity) {
    if (!buffer || !is_open_ || lba >= GetSectorCount()) return false;
    if (view == RECOMP_IMAGE_USER_2048)
        return capacity >= 2048 && ReadSector(lba, buffer);
    size_t size = 0, offset = 0;
    switch (view) {
        case RECOMP_IMAGE_RAW_2352: size = 2352; break;
        case RECOMP_IMAGE_MODE2_BODY_2336: size = 2336; offset = 16; break;
        case RECOMP_IMAGE_MODE2_FORM2_2324: size = 2324; offset = 24; break;
        default: return false;
    }
    if (capacity < size) return false;
    uint8_t raw[2352];
    if (!ReadRawSector(lba, raw)) return false;
    if (view == RECOMP_IMAGE_MODE2_BODY_2336 && raw[15] != 2) return false;
    if (view == RECOMP_IMAGE_MODE2_FORM2_2324 && (raw[15] != 2 || !(raw[18] & 0x20))) return false;
    std::memcpy(buffer, raw + offset, size);
    return true;
}

bool ImageReader::Identity(uint8_t out[32]) {
    if (!out || !is_open_) return false;
    // Domain-separated SHA-256 chain over explicit geometry and logical sectors.
    uint8_t digest[32];
    const char domain[] = "recomp-image-identity-v1";
    image_sha256_compute(reinterpret_cast<const uint8_t*>(domain), sizeof(domain)-1, digest);
    auto append = [&](const uint8_t* data, size_t size) {
        uint8_t link[68];
        std::memcpy(link, digest, 32);
        image_sha256_compute(data, size, link + 32);
        for (int i=0;i<4;++i) link[64+i]=(uint8_t)(size>>(8*i));
        image_sha256_compute(link, sizeof(link), digest);
    };
    auto word = [&](uint32_t n) { uint8_t b[4];for(int i=0;i<4;++i)b[i]=(uint8_t)(n>>(8*i));append(b,4); };
    word(GetSectorCount()); word((uint32_t)TrackCount());
    for (int i=1;i<=TrackCount();++i) {
        word((uint32_t)i); word(TrackStartLBA(i)); word(TrackPregapLBA(i)); word(TrackIsAudio(i)?1:0);
    }
    uint8_t sector[2352];
    for (uint32_t i=0;i<GetSectorCount();++i) {
        if (ReadRawSector(i, sector)) append(sector, 2352);
        else if (ReadSector(i, sector)) append(sector, 2048);
        else return false;
        // SBI/generated Q contributes to mounted media identity as well.
        uint8_t q[13] = {}; bool valid = false;
        if (!ReadSubChannelQ(i,q,&valid)) return false;
        q[12]=valid?1:0; append(q,sizeof(q));
    }
    std::memcpy(out,digest,32);
    return true;
}

} // namespace recomp_image
