# recomp-image-core

Current licensing and the grant for existing owner contributions are documented in [LICENSE-SCOPE.md](LICENSE-SCOPE.md).

Reusable host-native, read-only disc-image library. No console runtime or game inputs are required to build it. Rich native profiles retain their source geometry, identities, cached views and filesystem metadata.

## Build

```sh
cmake -S . -B build -DBUILD_TESTING=ON
cmake --build build --parallel 2
ctest --test-dir build --output-on-failure --timeout 0
```

The pinned libchdr source archive builds offline. `RECOMP_IMAGE_CHDR_SOURCE_DIR` can select an engine's existing qualified decoder source pin; the provider requires decoded-block CRC checking, raw sector data, subcode and the in-tree dr_flac backend. An existing `chdr-static` target must satisfy the same contract. Link `recomp-image-core::core` for the original reader, `::compressed` for CISO/ZISO compressed ISOs, `::nintendo` for GameCube discs (MIT; usable without the PolyForm `::core`), `::chd` for verified 2448-byte CHD frames, `::opera` for Opera volumes, `::cue` for cached CUE/ISO views or `::xdvdfs` for bounded byte/XDVDFS sources. Source consumers use `add_subdirectory`; no installed binary ABI is promised.

## Interface

C++: `recomp_image/image_reader.hpp` provides instance-owned `ImageReader` with the extracted mount/sector/track and ISO9660 methods. `recomp_image/cue_sheet.hpp` exposes the reusable CUE parser. C: `recomp_image/image.h` provides opaque lifecycle, track, sector-view and identity operations with exception containment. One owner/thread per reader; different instances are independent. No global mount or writable disk handle exists.

Supported: cooked 2048-byte ISO; raw 2352-byte BIN/IMG; single-/multiple-BINARY-file CUE, INDEX00/01, virtual PREGAP/POSTGAP and CDDA; libchdr-supported CD CHD track modes; generated subchannel Q and SBI replacements inherited from the donor. Raw Mode1 user data starts at 16, Mode2 at 24. Additional views expose Mode2 body (2336) and Form2 payload (2324) when raw geometry permits. Raw audio follows the donor little-endian PCM contract; CHD CDDA is byte-swapped accordingly.

The original reader's ISO9660 volume/root lookup, root files and one subdirectory level retain donor behavior. Richer profiles are separate interfaces below. Rock Ridge, Joliet, console authentication and disc-controller timing are not supplied. MODE2/2336 backing files and WAVE/MP3 CUE payloads are explicitly unsupported by the original reader. Parent CHDs need unavailable parent data and are rejected.

`chd_cd.hpp` supplies the verified single plain MODE1_RAW CHD-v5 profile: 2448-byte frames, bounded hunk cache, raw/combined SHA-1 metadata, parent rejection, track/padding validation and complete raw/subcode bytes. A borrowed hunk view lasts until another hunk is decoded or the source closes. `opera_volume.hpp` supplies recursive bounded read-only Opera volume indexing, stable file IDs, identity and byte/block reads; Portfolio items, scheduling and boot selection stay with the caller.

`cached_cue.hpp` supplies a single session of one BINARY file per track with embedded pregaps, complete-track caching, raw and MODE1 reads, and paged ISO9660 directories retaining attributes, XA unit/gap/number and self/parent records. A raw view is null before caching and immutable until that mounted owner closes; later reads and cache calls do not invalidate it. Saturn boot fields, first-read selection and FAD conversion stay in the caller.

`byte_source.hpp` and `xdvdfs.hpp` supply bounded physical byte reads and root-file lookup across compact/full XDVDFS partition locations. Physical source size is separate from the returned logical file length. `python/recomp_image/xdvdfs.py` supplies the tools-side read-only volume/index API with safe names, nested traversal, extent-overlap/cycle limits and source-change detection. The caller selects the executable and owns title admission, import-cache publication and progress/UI.

`xdvdfs_volume.hpp` (also `recomp-image-core::xdvdfs`) is the nested C++ counterpart of the Python volume for Xbox and Xbox 360 discs. `XdvdfsVolume` finds the first game partition (whole volume, original Xbox, Xbox 360 XGD2 or XGD3 location), then builds and validates the complete directory index once at open with the same limits as the Python reader: 64 MiB tables, 100000 entries, depth 32, 30000-byte paths, safe Windows-1252 names, per-directory case-insensitive collision, node/directory cycle, record overlap and extent overlap checks. `find` accepts `/` or `\` separators and compares ASCII and single-byte Windows-1252 letters case-insensitively; `read` is bounded to one file extent and refuses directories. Names stay raw disc bytes and are never host paths. One owner/thread per volume.

`python/recomp_image/stfs.py` reads Xbox 360 STFS content packages (`CON `, `LIVE`, `PIRS`) with single read-only backing tables: header bounds, the three-level block/hash-table layout, per-block SHA-1 on every block read, the directory chain and nested paths with cycle/parent/duplicate checks, and bounded file reads. Package signatures and hash-tree authenticity are not verified. Resilient/writable tables and SVOD are rejected rather than guessed. The caller owns executable interpretation and reporting.

Images can mount without ISO9660, which permits sector access to other console formats. Access outside the logical disc or an undersized explicit-view buffer fails. Directory reads reject invalid record names and geometry before allocation (64 MiB directory resource guard). CHD hunk storage is capped at 16 MiB. Partial trailing sectors remain unaddressable as in the donor. No inference from file length overrides declared CUE track geometry.

`compressed_iso.hpp` supplies the MIT block-compressed ISO profile: CISO v1 (raw deflate; plain blocks flagged by the index high bit), CISO v2 (per-block raw deflate, or LZ4 when the high bit is set; a block whose stored size reaches the block size is plain) and ZISO (LZ4; plain blocks flagged). `CompressedIso` validates the 24-byte header, power-of-two 2 KiB-16 MiB block size, index shift, ordered index and source bounds before any block read, then decodes one block at a time into a single cached block. Writer alignment padding after a packed block is ignored; a block that decodes to more or fewer bytes than its logical size is rejected. `IsoImage` selects plain or compressed by magic, never by file name, and exposes cooked 2048-byte sector reads. The deflate and LZ4 decoders are independent implementations with no third-party dependency. `ImageReader::Open` and `recomp_image_open` also mount CISO/ZISO images as one cooked data track, so ISO9660 lookups and identity-v1 work unchanged; a compressed image and its decompressed ISO have the same identity. `python/recomp_image/compressed_iso.py` is the matching tools-side reader (`open_image`, logical `read`, `chunks` and `sha256`, which equals the plain ISO file digest). CISO v2 images whose size is not a whole number of blocks are rejected as ambiguous; DAX and JSO are not supported.

`nintendo_disc.hpp` supplies the MIT GameCube disc profile. `NintendoDisc` chooses the container by content, never by file name: plain GCM/ISO (GameCube magic at 0x1C), GameCube CISO (sparse 32 KiB header map; absent blocks read as zero; logical size is the 1,459,978,240-byte GameCube disc), GCZ (Dolphin zlib blocks, per-block Adler-32 checked), and WIA/RVZ for GameCube discs with every compression method the formats define (none, purge, bzip2, LZMA, LZMA2, Zstandard) and RVZ junk packing. Header, disc-structure and purge SHA-1 hashes and the file size are verified. A legacy NKit v1 image, plain (`.nkit.iso`) or inside GCZ (`.nkit.gcz`), WIA or RVZ, is presented as the restored original disc: removed padding is regenerated with the shared `NintendoJunk` generator (the same one RVZ unpacking uses), FST file offsets/sizes and a relocated DOL pointer are restored, the NKit header bytes are cleared, and the restored image must match the CRC32 NKit recorded from the original. Opening parses only the header and layout (header reads are immediate); the check runs in `verify_restore()` (`ImageReader::VerifyRestore`, `recomp_image_verify`) or automatically during one complete sequential read of the disc, whose final read throws on a mismatch, after which every read fails. Given a writable cache directory (`NintendoDisc::Options::verification_cache`, `ImageReader::SetVerificationCache`, `recomp_image_open_cached`), a successful check is recorded as a stamp keyed by absolute path, file size, modification time and recorded CRC32, and later opens of the unchanged file start verified; any change verifies again. `restore_verified()`/`recomp_image_restore_verified` report the state. "CISO" is shared with PSP: bytes 4-7 are the PSP header size (0x18, or 0) or the GameCube block size (never either), so `CompressedIso::probe` and `IsoImage` (and the Python mirror) reject GameCube CISO and `NintendoDisc` takes it. Wii discs inside any of these containers are rejected with an explicit message until Wii support lands. `ImageReader`/`recomp_image_open` mount a GameCube disc as one cooked 2048-byte data track (712,880 sectors for a full disc); identity-v1 of a container equals that of the plain image. All images also gain byte-addressed reads (`ReadBytes`/`recomp_image_read_bytes`, `GetByteSize`/`recomp_image_byte_size`), a container name (`GetContainerName`/`recomp_image_container`) and an open error string (`GetOpenError`/`recomp_image_open_ex`). Decoders: libchdr's bundled miniz, LZMA SDK and Zstandard, plus libbzip2 1.0.8 from the in-tree, hash-checked upstream archive `third_party/bzip2-1.0.8.tar.gz` (`RECOMP_IMAGE_BZIP2_SOURCE_DIR` selects another qualified copy); configuration needs no network.

## Identity-v1

`Identity`/`recomp_image_identity` explicitly reads the complete mounted image; it is never an automatic mount cost. It computes a SHA-256 chain with domain `recomp-image-identity-v1`. Starting digest is SHA256(domain). Each append is SHA256(previous_digest || SHA256(bytes) || uint32_le(length)). First append 4-byte LE values individually: sector count, track count, then number/start/pregap/audio for each track. For every LBA append the raw 2352-byte view when available, otherwise its cooked 2048 bytes, then the 12-byte Q packet plus one validity byte. No path or modification-time trust cache contributes. Output is published only on complete success. This is a versioned mounted-media identity, not a standard whole-file SHA256 or a promise that cooked and raw containers have equal identity.

## Validation and limits

GameCube tests generate their fixtures: plain, GameCube CISO, GCZ (zlib and stored blocks, padded final block), WIA (none/purge/bzip2/LZMA2) and RVZ (none/Zstandard raw-block frames/bzip2/LZMA2, small chunks, packed junk, mixed compressed and stored groups), NKit (all gap record types, junk files, NKit inside GCZ, CRC mismatch), PSP/GameCube CISO routing, malformed headers/hashes, and ImageReader/C API mounting; a Python test writes GCZ/WIA/RVZ with CPython zlib, bz2 and LZMA1/LZMA2 encoders and checks the logical SHA-1/CRC32. Synthetic source-only tests cover CISO v1/v2 and ZISO containers (index shifts, old zero header sizes, 4 KiB blocks, short final blocks, malformed headers/indexes/blocks), the raw deflate and LZ4 decoders against CPython zlib output and the LZ4 block specification, ImageReader/C API mounting of compressed images, original reader geometry, mixed tracks, stored/virtual gaps, SBI Q, ISO9660 lookup, raw Mode1, Mode2 Form2, identity repeatability/change, unchanged source bytes, C interoperability, malformed directories, invalid indices and an uncompressed CHD-v5 fixture. These are component results, not console boot/gameplay or real-compressed-CHD acceptance. Preserve donor licenses and see `PROVENANCE.md`.

## Used by

Public repositories that pin this core as a submodule today:

- [psxrecomp](https://github.com/RetroPortingToolKit/psxrecomp) — Sony PlayStation
- [segacdrecomp](https://github.com/mstan/segacdrecomp) — Sega CD
- [xboxllr](https://github.com/mstan/xboxllr) — original Xbox
- [x360llr](https://github.com/mstan/x360llr) — Xbox 360

---

<p align="center">
  <sub><b>R.A.I.D. — Retro AI Development</b> · a Discord for AI-assisted retro reverse-engineering, decomp &amp; recomp</sub>
</p>

<p align="center">
  <a href="https://discord.gg/Ad9BwSzctP"><img src=".github/raid-discord.png" alt="Join the Retro AI Development (R.A.I.D.) Discord" width="200"></a>
</p>
