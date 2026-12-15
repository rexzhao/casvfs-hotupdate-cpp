# zstd (single-file amalgamation)

zstd **v1.5.7**, BSD-3-Clause (`LICENSE`), from https://github.com/facebook/zstd.

| File | Origin | Used by |
|---|---|---|
| `zstd.h` | `lib/zstd.h` | everything |
| `zstddeclib.c` | `build/single_file_libs/create_single_file_decoder.sh` | `casvfs_shared` (client runtime) — **decompressor only** |
| `zstd.c` | `build/single_file_libs/create_single_file_library.sh` | `casvfs_static`, CLI, tests — full encoder + decoder |

## Regenerating

```
curl -sSL -o zstd.tar.gz https://github.com/facebook/zstd/archive/refs/tags/v1.5.7.tar.gz
tar xzf zstd.tar.gz
cd zstd-1.5.7/build/single_file_libs
python3 combine.py -r ../../lib -x legacy/zstd_legacy.h -o zstddeclib.c zstddeclib-in.c
python3 combine.py -r ../../lib -x legacy/zstd_legacy.h -o zstd.c        zstd-in.c
```

Do not hand-edit the amalgamated files; regenerate and replace all four together so the header
and the two `.c` files stay on the same version.

## Why two files instead of one

The client runtime never compresses anything. It reads chunks the packer wrote and decompresses
them, so linking the full amalgamation would put an encoder the shipped library cannot call into
every game client — and, worse, would export or at least compile in symbol sets that a decoder-only
build does not need. `zstddeclib.c` is the decompressor half: `ZSTD_decompress*` and nothing else.

`casvfs_shared` therefore fails to link if any runtime source starts calling `ZSTD_compress*`, which
is exactly the guarantee we want: the split from `src/codec_encode.cpp` is enforced by the linker
rather than by review.

## Compile defines

Applied to the amalgamated `.c` files only, never to this project's C++:

- `ZSTD_DISABLE_ASM=1` — the bundled assembly paths are fragile on ARMv7 and unnecessary here.
- `ZSTD_LEGACY_SUPPORT=0` — no pre-0.8 frames exist on any content line built by this packer.
- `ZSTDLIB_VISIBILITY=`, `ZSTDLIB_STATIC_API=`, `ZSTDERRORLIB_VISIBILITY=` — empty visibility
  attributes, so nothing leaks into the shared library's export table.
