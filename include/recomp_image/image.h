#ifndef RECOMP_IMAGE_H
#define RECOMP_IMAGE_H
#include <stddef.h>
#include <stdint.h>
#ifdef __cplusplus
extern "C" {
#endif
typedef struct recomp_image_handle recomp_image_handle;
typedef enum recomp_image_view {
    RECOMP_IMAGE_USER_2048 = 0,
    RECOMP_IMAGE_RAW_2352 = 1,
    RECOMP_IMAGE_MODE2_BODY_2336 = 2,
    RECOMP_IMAGE_MODE2_FORM2_2324 = 3
} recomp_image_view;
/* One handle per owner/thread; no process globals. Files are always read-only.
 * All failures return zero/null, never propagate C++ exceptions into C. */
recomp_image_handle* recomp_image_open(const char* path);
void recomp_image_close(recomp_image_handle* image);
uint32_t recomp_image_sector_count(const recomp_image_handle* image);
int recomp_image_track_count(const recomp_image_handle* image);
int recomp_image_track(const recomp_image_handle* image, int number,
                       uint32_t* start, uint32_t* pregap, int* audio);
int recomp_image_read(recomp_image_handle* image, uint32_t lba,
                      recomp_image_view view, uint8_t* bytes, size_t capacity);
/* As recomp_image_open; on failure also writes a NUL-terminated reason
 * (truncated to capacity) when error is non-null and capacity is non-zero. */
recomp_image_handle* recomp_image_open_ex(const char* path, char* error, size_t capacity);
/* As recomp_image_open_ex; cache_dir (may be null) is a writable directory
 * where a verified NKit restore is recorded so later opens of the unchanged
 * file skip the full CRC32 pass. */
recomp_image_handle* recomp_image_open_cached(const char* path, const char* cache_dir,
                                              char* error, size_t capacity);
/* Byte-addressed reads over the cooked 2048-byte user-data view. GameCube
 * discs and CISO/ZISO images report their exact logical size. */
uint64_t recomp_image_byte_size(const recomp_image_handle* image);
int recomp_image_read_bytes(recomp_image_handle* image, uint64_t offset,
                            uint8_t* bytes, size_t count);
/* NKit restores (see NintendoDisc): opening does not read the whole disc.
 * recomp_image_verify streams the restored disc and checks the CRC32 NKit
 * recorded; returns 1 when verified or nothing needs verifying, 0 on failure
 * (with a reason when error is non-null). A complete sequential pass of
 * recomp_image_read_bytes/recomp_image_read also verifies; after a mismatch
 * reads fail. recomp_image_restore_verified reports whether the check has
 * passed (1 for images that need none). */
int recomp_image_verify(recomp_image_handle* image, char* error, size_t capacity);
int recomp_image_restore_verified(const recomp_image_handle* image);
/* Static container name (bin, iso, chd, ciso, ziso, gcm, wii-iso,
 * gamecube-ciso, wii-ciso, gcz, wia, rvz, wbfs, nkit-iso, nkit-gcz, nkit-wia,
 * nkit-rvz, wud, wux); "" for a null handle. */
const char* recomp_image_container(const recomp_image_handle* image);
/* "gamecube", "wii" or "wiiu" for a mounted Nintendo disc, otherwise "". */
const char* recomp_image_platform(const recomp_image_handle* image);

/* Runtime console keys (see NintendoKeys in nintendo_disc.hpp). The engine or
 * player hands keys in; the core keeps them only in this handle's disc
 * objects, uses them only to decrypt, never stores, logs or writes them, and
 * wipes them on close. Container-level byte reads never need keys. index is
 * the Wii ticket common-key index (0 retail, 1 Korean, 2 vWii) for
 * RECOMP_IMAGE_KEY_WII_COMMON and must be 0 otherwise. Returns 1 on success. */
typedef enum recomp_image_key_kind {
    RECOMP_IMAGE_KEY_WII_COMMON = 0,
    RECOMP_IMAGE_KEY_WIIU_COMMON = 1,
    RECOMP_IMAGE_KEY_WIIU_DISC = 2
} recomp_image_key_kind;
int recomp_image_supply_key(recomp_image_handle* image, recomp_image_key_kind kind,
                            unsigned index, const uint8_t key[16]);

/* Wii partitions: decrypted user data (0x7C00 bytes per cluster). Reads
 * return 1 on success; on failure 0 with a reason (e.g. the key that must be
 * supplied) when error is non-null. title_id receives 16 hex digits + NUL. */
int recomp_image_wii_partition_count(const recomp_image_handle* image);
int recomp_image_wii_partition_info(const recomp_image_handle* image, int index, uint32_t* type,
                                    uint64_t* user_size, char title_id[17], int* decryptable);
int recomp_image_wii_partition_read(recomp_image_handle* image, int index, uint64_t offset,
                                    uint8_t* bytes, size_t count, char* error, size_t capacity);

/* Wii U decrypted view: partitions and their FST files. Count functions
 * return -1 on failure (reason in error, e.g. the missing disc key). */
int recomp_image_wiiu_partition_count(recomp_image_handle* image, char* error, size_t capacity);
int recomp_image_wiiu_partition_name(recomp_image_handle* image, int index, char* name,
                                     size_t capacity, int* decryptable);
int recomp_image_wiiu_file_count(recomp_image_handle* image, int partition, char* error, size_t capacity);
int recomp_image_wiiu_file_info(recomp_image_handle* image, int partition, int file, char* path,
                                size_t capacity, uint64_t* size);
int recomp_image_wiiu_file_read(recomp_image_handle* image, int partition, int file, uint64_t offset,
                                uint8_t* bytes, size_t count, char* error, size_t capacity);
/* Explicit full-image computation; see README for canonical identity-v1.
 * Success writes 32 bytes. Failure leaves output unchanged. */
int recomp_image_identity(recomp_image_handle* image, uint8_t out[32]);
#ifdef __cplusplus
}
#endif
#endif
