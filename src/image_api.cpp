#include "recomp_image/image.h"
#include "recomp_image/image_reader.hpp"
#include "recomp_image/nintendo_disc.hpp"
#include <algorithm>
#include <cstring>
#include <memory>
#include <string>
struct recomp_image_handle { recomp_image::ImageReader reader; };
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
