# Provenance

The image reader and CUE parser are extracted from RetroPortingToolKit/psxrecomp commit `cea1b825e48480530a38815499b8112992a1b2ff`:

- `runtime/include/iso_reader.h`, `runtime/src/iso_reader.cpp`
- `runtime/include/cue_sheet.h`, `runtime/src/cue_sheet.cpp`
- `recompiler/include/host_path.h` (portable path helper)
- `runtime/tests/test_iso_reader_{geometry,cdda,pregap,sbi}.cpp`

They retain the donor PolyForm Noncommercial license and permissions. Changes normalize namespaces and includes, add an independent build/C API, remove the consumer path helper dependency, add bounded directory/image geometry validation and sector views, correct raw Mode1 user offsets, and expose an explicit mounted-image identity. Existing consumer code is untouched.

The SHA-256 block implementation (`src/image_sha256.c`) is the public-domain reference from mstan/vbrecomp commit `f7dd008e09f849ceb9707aac881955b78a3e8c5d`, `runtime/src/vb_sha256.c` and its header, renamed without algorithm changes. Its original public-domain notice is retained.

libchdr source archive is the exact pinned psxrecomp third-party input at upstream commit `6cde5348eb118da3baf94f75a69577a005a484fd`. SHA-256: `a222b1f1c842f988c2aad51e5f56ba94a423ed87ccab71f1abdb757caa7444f5`. The source archive contains its upstream license/notices and dependency licenses. It is source-only, not a generated game artifact.

The accepted `781b4e4407745bfdbbf908164d45e5622ac75ed0` Sega sector-archive/residency implementation is retained unchanged, including its existing attribution and SHA helper. Console drive commands and guest scheduling remain outside the core.

The rich native profiles are extracted from owner-authored sources, with their complete Git history identifying Matthew Stanley as their author. These files use his MIT grant in LICENSES/MATTHEW-STANLEY-MIT.txt; this does not relicense unrelated donor material:

- mstan/3dollr `e5a76a55748f82e4d4893c49fd4ba891b96e827d`: `include/3dollr/{disc,opera_fs}.hpp`, `src/{disc,opera_fs}.cpp`. These become `chd_cd` and `opera_volume`; the donor's PROVENANCE states that its Opera parser was independently authored from documented on-disc layouts, without importing 3dokit implementation. The engine retains its qualified libchdr pin `47d794151b2b64f6aba60304e6480f4f5a2bc24b`; its BSD-3-Clause and permissive bundled decoder notices remain with that source. No Portfolio implementation is imported.
- mstan/saturnllr `a790a06c73321590fa75fc65abcaf17794e8dd80`: generic CUE/cache/raw/MODE1/ISO portions of `engine/disc.cpp` and `include/saturnllr/disc.h` become `cached_cue`; Saturn system-ID/header interpretation, first-read policy and C drive callbacks stay in the engine.
- mstan/xboxllr `3dd76039c7f60a5d3f9695f319c655153c23c523`: owner-authored `pilots/native-launcher/disc_image.h` and generic read-only portions of `tools/native_disc.py` become `byte_source`, `xdvdfs.hpp` and `python/recomp_image/xdvdfs.py`. The donor GPL grant remains available; this extraction selects the owner's additional MIT grant. Xbox executable admission, import-cache publication, native writable disks/FATX and GPL renderer/system code are not imported. Format references describe XDVDFS layouts; no extract-xiso implementation is copied.

- mstan/x360llr `417abedb67f97dc0394875d6daa7aac479766a7d`: the read-only STFS reader in `tools/intake.py` (class `Stfs`, `take`, `number`, `version`) becomes `python/recomp_image/stfs.py`, with metadata accessors added and the engine-specific XEX report left in the engine. Its complete Git history identifies Matthew Stanley as the author; it uses his MIT grant. `include/recomp_image/xdvdfs_volume.hpp` is new owner-authored MIT code following the same public XDVDFS layout and the limits of `python/recomp_image/xdvdfs.py`.

The block-compressed ISO profile (`include/recomp_image/compressed_iso.hpp`, `src/compressed_iso.cpp`, `python/recomp_image/compressed_iso.py` and their tests) is new owner-authored MIT code. Its raw deflate decoder follows RFC 1951 and its LZ4 decoder the published LZ4 block format; the CISO v1/v2 and ZISO layouts follow their public format descriptions. No zlib, miniz, LZ4, maxcso, ciso or PPSSPP implementation is copied or linked. `tests/compressed_iso_deflate.inc` holds raw deflate streams produced by CPython's zlib from the synthetic patterns in the test.

The GameCube disc profile (`include/recomp_image/nintendo_disc.hpp`, `src/nintendo_disc.cpp`, `src/nintendo_codecs.cpp`, `tests/nintendo_disc.cpp`, `tests/nintendo_disc_test.py`, `tests/disc_hash.cpp`) is new owner-authored MIT code. Sources of format knowledge: the WIA/RVZ format description in Dolphin's `docs/WiaAndRvz.md` (CC0-1.0), which also defines the padding generator; the public GameCube disc header/FST and GCZ/GameCube CISO layouts; and, for the legacy NKit v1 GameCube layout (which has no written specification), the observable behaviour of NKit's MIT-licensed reader (`NKit/Containers/NKitAsIso.cs`, `NKit/Formats/Nintendo/WiiGc/NJunk.cs` in Nanook/NKit) together with real NKit images. The disc seed derivation was checked against padding read from a retail disc and a published test vector. No Dolphin, NKit, wit or nod source is copied; restoration is accepted only when the restored image matches the CRC32 NKit recorded from the original disc. Decompression uses libchdr's bundled miniz (zlib), LZMA SDK `LzmaDec` and Zstandard decoders unchanged, plus libbzip2 1.0.8 fetched from sourceware.org by SHA-256 `ab5a03176ee106d3f0fa90e381da478ddae405918153cca248e682cd0c4a2269` (bzip2 licence, BSD-style). The LZMA2 chunk layer, SHA-1, CRC32 and Adler-32 are implemented from their public specifications. Test fixtures are generated at test time; none is committed.

New C bindings, contract tests and extraction glue are author-owned under the root license. No game image, firmware, user save or generated guest code is included.
