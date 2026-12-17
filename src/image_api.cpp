#include "recomp_image/image.h"
#include "recomp_image/image_reader.hpp"
#include "recomp_image/nintendo_disc.hpp"
#include "recomp_image/wiiu_disc.hpp"
#include <algorithm>
#include <cstring>
#include <memory>
#include <string>
struct recomp_image_handle {
    recomp_image::ImageReader reader;
    recomp_image::NintendoKeys keys;  // runtime keys handed in through recomp_image_supply_key
};
namespace {
void report_to(char* error, size_t capacity, const char* text) {
    if (!error || !capacity) return;
    const size_t length = std::min(std::strlen(text), capacity - 1);
    std::memcpy(error, text, length);
    error[length] = 0;
}
}
extern "C" {
recomp_image_handle* recomp_image_open(const char* path) {
    if (!path) return nullptr;
    try {
        auto value = std::make_unique<recomp_image_handle>();
        if (!value->reader.Open(path)) return nullptr;
        return value.release();
    } catch (...) { return nullptr; }
}
recomp_image_handle* recomp_image_open_ex(const char* path, char* error, size_t capacity) {
    return recomp_image_open_cached(path, nullptr, error, capacity);
}
recomp_image_handle* recomp_image_open_cached(const char* path, const char* cache_dir,
                                              char* error, size_t capacity) {
    auto report = [&](const char* text) {
        if (!error || !capacity) return;
        const size_t length = std::min(std::strlen(text), capacity - 1);
        std::memcpy(error, text, length);
        error[length] = 0;
    };
    if (!path) { report("No image path"); return nullptr; }
    try {
        auto value = std::make_unique<recomp_image_handle>();
        if (cache_dir) value->reader.SetVerificationCache(cache_dir);
        if (!value->reader.Open(path)) {
            const std::string& reason = value->reader.GetOpenError();
            report(reason.empty() ? "Cannot open image" : reason.c_str());
            return nullptr;
        }
        return value.release();
    } catch (const std::exception& failure) {
        report(failure.what());
        return nullptr;
    } catch (...) {
        report("Cannot open image");
        return nullptr;
    }
}
void recomp_image_close(recomp_image_handle* image) { delete image; }
uint64_t recomp_image_byte_size(const recomp_image_handle* image) {
    try { return image ? const_cast<recomp_image_handle*>(image)->reader.GetByteSize() : 0; } catch (...) { return 0; }
}
int recomp_image_read_bytes(recomp_image_handle* image, uint64_t offset, uint8_t* bytes, size_t count) {
    try { return image && image->reader.ReadBytes(offset, bytes, count); } catch (...) { return 0; }
}
int recomp_image_verify(recomp_image_handle* image, char* error, size_t capacity) {
    auto report = [&](const char* text) {
        if (!error || !capacity) return;
        const size_t length = std::min(std::strlen(text), capacity - 1);
        std::memcpy(error, text, length);
        error[length] = 0;
    };
    if (!image) { report("No image"); return 0; }
    try {
        image->reader.VerifyRestore();
        return 1;
    } catch (const std::exception& failure) {
        report(failure.what());
        return 0;
    } catch (...) {
        report("Verification failed");
        return 0;
    }
}
int recomp_image_restore_verified(const recomp_image_handle* image) {
    if (!image) return 0;
    const recomp_image::NintendoDisc* disc = image->reader.GetNintendoDisc();
    return !disc || disc->restore_verified();
}
const char* recomp_image_container(const recomp_image_handle* image) {
    return image ? image->reader.GetContainerName() : "";
}
const char* recomp_image_platform(const recomp_image_handle* image) {
    if (!image) return "";
    if (image->reader.GetWiiUDisc()) return "wiiu";
    const recomp_image::NintendoDisc* disc = image->reader.GetNintendoDisc();
    if (!disc) return "";
    return disc->platform() == recomp_image::NintendoDisc::Platform::Wii ? "wii" : "gamecube";
}
int recomp_image_supply_key(recomp_image_handle* image, recomp_image_key_kind kind, unsigned index,
                            const uint8_t key[16]) {
    if (!image || !key) return 0;
    try {
        switch (kind) {
        case RECOMP_IMAGE_KEY_WII_COMMON:
            if (index >= 3) return 0;
            image->keys.wii_common[index].set(key);
            break;
        case RECOMP_IMAGE_KEY_WIIU_COMMON:
            if (index) return 0;
            image->keys.wiiu_common.set(key);
            break;
        case RECOMP_IMAGE_KEY_WIIU_DISC:
            if (index) return 0;
            image->keys.wiiu_disc.set(key);
            break;
        default: return 0;
        }
        return image->reader.SupplyKeys(image->keys) ? 1 : 0;
    } catch (...) { return 0; }
}
int recomp_image_wii_partition_count(const recomp_image_handle* image) {
    const recomp_image::NintendoDisc* disc = image ? image->reader.GetNintendoDisc() : nullptr;
    return disc ? static_cast<int>(disc->wii_partitions().size()) : 0;
}
int recomp_image_wii_partition_info(const recomp_image_handle* image, int index, uint32_t* type,
                                    uint64_t* user_size, char title_id[17], int* decryptable) {
    const recomp_image::NintendoDisc* disc = image ? image->reader.GetNintendoDisc() : nullptr;
    if (!disc || index < 0 || size_t(index) >= disc->wii_partitions().size()) return 0;
    const auto& p = disc->wii_partitions()[size_t(index)];
    if (type) *type = p.type;
    if (user_size) *user_size = p.user_size;
    if (title_id) { std::memset(title_id, 0, 17); std::memcpy(title_id, p.title_id.data(), std::min<size_t>(16, p.title_id.size())); }
    if (decryptable) *decryptable = p.decryptable ? 1 : 0;
    return 1;
}
int recomp_image_wii_partition_read(recomp_image_handle* image, int index, uint64_t offset,
                                    uint8_t* bytes, size_t count, char* error, size_t capacity) {
    recomp_image::NintendoDisc* disc = image ? image->reader.GetNintendoDisc() : nullptr;
    if (!disc) { report_to(error, capacity, "No Wii disc"); return 0; }
    if (index < 0) { report_to(error, capacity, "Wii partition index is out of range"); return 0; }
    try {
        disc->read_wii_partition(size_t(index), offset, bytes, count);
        return 1;
    } catch (const std::exception& failure) {
        report_to(error, capacity, failure.what());
        return 0;
    } catch (...) { report_to(error, capacity, "Wii partition read failed"); return 0; }
}
int recomp_image_wiiu_partition_count(recomp_image_handle* image, char* error, size_t capacity) {
    recomp_image::WiiUDisc* disc = image ? image->reader.GetWiiUDisc() : nullptr;
    if (!disc) { report_to(error, capacity, "No Wii U disc"); return -1; }
    try {
        return static_cast<int>(disc->partitions().size());
    } catch (const std::exception& failure) {
        report_to(error, capacity, failure.what());
        return -1;
    } catch (...) { report_to(error, capacity, "Wii U partition table failed"); return -1; }
}
int recomp_image_wiiu_partition_name(recomp_image_handle* image, int index, char* name, size_t capacity,
                                     int* decryptable) {
    recomp_image::WiiUDisc* disc = image ? image->reader.GetWiiUDisc() : nullptr;
    if (!disc || index < 0) return 0;
    try {
        const auto& parts = disc->partitions();
        if (size_t(index) >= parts.size()) return 0;
        report_to(name, capacity, parts[size_t(index)].name.c_str());
        if (decryptable) *decryptable = parts[size_t(index)].decryptable ? 1 : 0;
        return 1;
    } catch (...) { return 0; }
}
int recomp_image_wiiu_file_count(recomp_image_handle* image, int partition, char* error, size_t capacity) {
    recomp_image::WiiUDisc* disc = image ? image->reader.GetWiiUDisc() : nullptr;
    if (!disc) { report_to(error, capacity, "No Wii U disc"); return -1; }
    if (partition < 0) { report_to(error, capacity, "Wii U partition index is out of range"); return -1; }
    try {
        return static_cast<int>(disc->files(size_t(partition)).size());
    } catch (const std::exception& failure) {
        report_to(error, capacity, failure.what());
        return -1;
    } catch (...) { report_to(error, capacity, "Wii U file table failed"); return -1; }
}
int recomp_image_wiiu_file_info(recomp_image_handle* image, int partition, int file, char* path,
                                size_t capacity, uint64_t* size) {
    recomp_image::WiiUDisc* disc = image ? image->reader.GetWiiUDisc() : nullptr;
    if (!disc || partition < 0 || file < 0) return 0;
    try {
        const auto& files = disc->files(size_t(partition));
        if (size_t(file) >= files.size()) return 0;
        report_to(path, capacity, files[size_t(file)].path.c_str());
        if (size) *size = files[size_t(file)].size;
        return 1;
    } catch (...) { return 0; }
}
int recomp_image_wiiu_file_read(recomp_image_handle* image, int partition, int file, uint64_t offset,
                                uint8_t* bytes, size_t count, char* error, size_t capacity) {
    recomp_image::WiiUDisc* disc = image ? image->reader.GetWiiUDisc() : nullptr;
    if (!disc) { report_to(error, capacity, "No Wii U disc"); return 0; }
    if (partition < 0 || file < 0) { report_to(error, capacity, "Wii U index is out of range"); return 0; }
    try {
        disc->read_file(size_t(partition), size_t(file), offset, bytes, count);
        return 1;
    } catch (const std::exception& failure) {
        report_to(error, capacity, failure.what());
        return 0;
    } catch (...) { report_to(error, capacity, "Wii U file read failed"); return 0; }
}
uint32_t recomp_image_sector_count(const recomp_image_handle* image) {
    return image ? const_cast<recomp_image_handle*>(image)->reader.GetSectorCount() : 0;
}
int recomp_image_track_count(const recomp_image_handle* image) { return image ? image->reader.TrackCount() : 0; }
int recomp_image_track(const recomp_image_handle* image, int number, uint32_t* start, uint32_t* pregap, int* audio) {
    if (!image || number < 1 || number > image->reader.TrackCount() || !start || !pregap || !audio) return 0;
    *start = image->reader.TrackStartLBA(number);
    *pregap = image->reader.TrackPregapLBA(number);
    *audio = image->reader.TrackIsAudio(number) ? 1 : 0;
    return 1;
}
int recomp_image_read(recomp_image_handle* image, uint32_t lba, recomp_image_view view, uint8_t* bytes, size_t capacity) {
    try { return image && image->reader.ReadView(lba, view, bytes, capacity); } catch (...) { return 0; }
}
int recomp_image_identity(recomp_image_handle* image, uint8_t out[32]) {
    try { return image && image->reader.Identity(out); } catch (...) { return 0; }
}
}
