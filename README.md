# casvfs — FastCDC + CAS read-only virtual filesystem for game hot updates (cross-platform C++17)

English | [简体中文](README.zh-CN.md)

Cut a game's asset tree into content-addressed chunks, encrypt them, ship them, and let the client
download on demand and read the result as a read-only filesystem.

Three trade-offs run through the whole codebase:

- **The library owns the mechanism, the host owns the policy.** Formats, encryption, atomic writes
  and GC belong here. "When to download, what to download, is it ready yet" belongs to the host.
  Shipping a game in tag-scoped pieces — pull the 2 GB `core` set now, stream the rest while the
  player is in a level — is the central use case, and the library has no business deciding it.
- **The disk has exactly one source of truth.** `current_manifest.bin` (`CMNF` fmt 13) is the
  client's only persisted version state, in **100% the same byte format** as the CDN's published
  `manifest/<32hex>.bin`. `casvfs_activate_target()` mounts a patch chain as an in-memory overlay;
  `casvfs_activate_target_persist()` merges `base + patches` **without any key**, enforces
  `BLAKE3 == target_manifest_blake3` (byte-identical to a full server-side pack), and atomically
  writes the result back to `current_manifest.bin` — there is no `current_patches.bin`. Keys are
  memory-only; subscription state is the host's.
- **One filter condition, one implementation.** `CompiledFilter` answers plan, activate and gc
  alike; three copies of that logic means fixing one and leaving two wrong.

## Architecture

| Module | Files | Notes |
| :--- | :--- | :--- |
| **FastCDC chunking** | `include/casvfs/fastcdc.hpp`, `src/fastcdc.cpp` | Gear rolling hash, cut-point skipping, normalised two-mask bounds (MaskS / MaskL). Packer-side only; not linked into the client runtime |
| **Compression with fallback** | `include/casvfs/codec.hpp`, `src/codec.cpp` | Chunk first, then compress; a chunk that does not shrink is stored `Raw` (`flags` bit0=0). zstd is the only codec and a hard dependency — without it nothing current can be read |
| **Per-chunk encryption** | `include/casvfs/crypto.hpp`, `src/crypto.cpp` | Zero-dependency BLAKE3 (plain + keyed) and RFC 8439 ChaCha20-Poly1305. `K = derive_content_key(envelope_key)`, `nonce = BLAKE3_Keyed(salt, payload)[0..11]`, the synthetic nonce travels with the chunk, `ChunkID = BLAKE3(ciphertext)`. Deterministic: packing the same input twice yields identical bytes |
| **Sorted-CDC sharded manifest** | `include/casvfs/manifest.hpp`, `src/manifest.cpp` | Two wire formats in the whole library: `Manifest` (`CMNF` fmt 13, CDN `manifest/<32hex>.bin` byte-identical to the client's `current_manifest.bin`) and `PatchManifest` (`CPAT` fmt 4). Within one `key_id`, files sort by UTF-8 `virtual_path` and are cut by fixed Sorted-CDC parameters (`min=128 / avg_mask=0x7F / max=512`) into `EnvelopeShard`s. An unchanged shard keeps its `shard_version`, nonce and ciphertext across releases; AAD is `shard:v<shard_version>:key<key_id>` plus meta plus a `download_plan` digest, deliberately not bound to an array index. Every immutable CDN object (`pack/`, `manifest/`, `patch/`) is content-addressed `<32 lowercase hex>.bin` (first 16 bytes of BLAKE3), and `release/release_vNNNN.json` is the only versioned entry point and the only GC root. Volumes seal at 256 MiB by default, the unsealed tail is Copy-on-Append, and older sealed volumes with a high dead ratio get compacted locally. `download_plan` uses LEB128 varints; a `ChunkRef` is 9 B on the wire |
| **File tags and on-demand download** | `include/casvfs/vfs.hpp`, `src/vfs.cpp` | Packer-side `TagResolver` / `--file-list`; runtime `SyncFilter` (tag ∪ single file ∪ unlocked `key_id`). `is_file_ready`, `file_missing_bytes` and `list_files_by_tag` are pure in-memory queries. Subscription state belongs to the host; the library only receives the filter |
| **Volume container and index** | `include/casvfs/volume_store.hpp`, `src/volume_store.cpp` | Append-only 256 MB volumes `vol_XXXX.dat` with a 44 B fixed frame header (`Magic 4B \| ChunkID 32B \| CompLen 4B \| CRC32 4B`) plus an in-memory index. A torn trailing frame is truncated and rebuilt; commits are three-phase and crash-safe. Read handles hold their snapshot through `shared_ptr` and do I/O outside the lock |
| **Streaming VFS and LRU** | `include/casvfs/vfs.hpp`, `include/casvfs/lru_cache.hpp`, `src/vfs.cpp` | `open / read_at / close`, a thread-safe byte-budgeted plaintext LRU (32 MB default), HTTP-Range coalescing plans, graceful EOF truncation, and `extract_to_file` on demand |
| **Volume garbage collection** | `src/volume_store.cpp`, `src/vfs.cpp` | Mark-Sweep-Compact, marked **per shard**: unlocked shards are judged by the filter, shards that cannot be authenticated stay live wholesale (that shard only — nothing else is implicated). `DeadRatio==100%` updates the index before deleting, `>35%` relocates live chunks with a per-run volume cap |
| **Keyless shard patch** | `include/casvfs/patch.hpp`, `src/patch.cpp` | `CPAT` fmt 4: one shard-delta patch covering every `key_id`. **Building, rolling up and client-side merge-to-disk need no key at all** — no decryption, no re-encryption, and no plaintext tombstones (a deleted file is simply absent from every shard). Unchanged shards are matched by a 16 B content identity `ShardKey16`; a merge enforces `BLAKE3 == target_manifest_blake3`, so the result is byte-identical to the server's full `CMNF` fmt 13 pack. Read/apply lives in `patch.cpp`, building in `patch_build.cpp` |
| **C ABI** | `include/casvfs/casvfs_c.h`, `src/casvfs_c.cpp` | Internal symbols hidden; exactly 49 `CASVFS_API` entry points (including `casvfs_activate_target_persist` and the keyless `casvfs_target_manifest`). Download plans are an opaque `casvfs_plan_t`: the host gets "which volume, which ranges" and hands bytes back; slicing and verification stay inside the library |
| **CLI toolchain** | `tools/casvfs_cli.cpp` | `pack` / `make-patch` / `plan` / `sync` / `activate` / `dump` / `ls` / `gc` / `verify` / `retain` / `inspect` / `rebuild-index` / `diff-dedup` / `genkey` |
| **Read-only seed layer** | `VolumeStore`'s `seed_dir`; `casvfs_create_with_seed` | A store shipped inside the game package mounts read-only underneath the writable one. Existing chunks are read in place, never copied; a newer seed takes over the mount, and `gc` reclaims hot-update residue it superseded |
| **Content transform plugin** | `include/casvfs/casvfs_transform.h`, `tools/transform_plugin.*` | Before packing, source files go to a shared library loaded at run time (`casvfs_transform.dll` / `libcasvfs_transform.so` next to the CLI) that decides what bytes are stored. Without it, files are packed verbatim. What to transform is project-specific and does not live in this repository |

## Library layering

| Target | Contents | Who links it |
| :--- | :--- | :--- |
| `casvfs_shared` | Runtime: `crypto` `codec` `manifest` `patch` (read + apply) `volume_store` `vfs` `casvfs_c` | The game client (Android `.so`, iOS, desktop DLL) |
| `casvfs_static` | The above plus `fastcdc` `ingest` `patch_build` | CLI, tests, the packing machine |

The client does not pack, so neither the chunker nor the ingest pipeline goes into the `.so`.
Verified on the build output: the runtime `.so` exports the 49 declared `CASVFS_API` entry points and
zero offline symbols.

## Building

`Makefile` (native builds only), `CMakeLists.txt` (all platforms) and `scripts/build_all.py` (one
entry point).

### Quick native build

```bash
make all && make test                  # artifacts in build/make/
ZSTD_DIR=$HOME/zstd-dev/pfx make all   # when zstd lives in a non-standard prefix
```

### Per platform

```bash
./scripts/build_linux.sh              # libcasvfs.so / libcasvfs.a / casvfs_cli
scripts\build_windows.bat             # casvfs.dll / casvfs.lib / casvfs_cli.exe (MSVC)
./scripts/build_android.sh            # jniLibs/{arm64-v8a,armeabi-v7a,x86_64}/libcasvfs.so
./scripts/build_macos.sh              # universal arm64 + x86_64 .dylib
./scripts/build_ios.sh                # casvfs.xcframework

python3 scripts/build_all.py --target linux      # or drive it directly; --target is one of
                                                 # linux / android / windows / macos / ios
```

Android needs an NDK (`--ndk <path>` or `ANDROID_NDK_HOME`). Artifacts land in `dist/`.

### zstd is required

Not an option: it is the only compression format on the wire, so a build without it fails loudly
rather than silently degrading.

```bash
apt install libzstd-dev && ./scripts/build_linux.sh   # or
pacman -S mingw-w64-ucrt-x86_64-zstd
```

MSVC uses the prebuilt static libraries in `third_party/msvc-zstd`.

## Quick start

```bash
CLI=./build/make/casvfs_cli

# 1. Keys. Use a CSPRNG in production; genkey is deterministic, for tests and reproduction.
SALT=$($CLI genkey "ProdGlobalSalt_v1")
PUB=$($CLI genkey "PublicEnvelopeKey_0")

# 2. Pack the first release (256 MiB sealed volumes by default; --max-pack-size and --meta-dir
#    available; strictly append-only, nothing is overwritten)
$CLI pack --in ./assets_v100 --out ./cdn --meta-dir ./meta --version 100 \
          --salt "$SALT" --key "0:$PUB"
# ./cdn:  manifest/<32hex>.bin (CMNF fmt 13, Sorted-CDC shards for every key_id)
#         + pack/<32hex>.bin (sealed once a volume reaches the threshold; the rest is the tail)
# ./meta: release/release_v0100.json (the only version entry point and GC root; names the
#         manifest and carries upload_files)
#         + build/build_v0100.conf + md5/manifest_v0100.md5.zst

# 2b. Incremental release: sealed volumes are reused, the tail is Copy-on-Append, and old sealed
#     volumes with a high dead ratio are compacted locally
$CLI pack --in ./assets_v101 --out ./cdn --meta-dir ./meta --version 101 \
          --prev-manifest 100 --salt "$SALT" --key "0:$PUB"
# ./cdn:  manifest/<32hex>.bin + new content-addressed pack/<32hex>.bin
#         + patch/<32hex>.bin (CPAT fmt 4 keyless shard patch)
# ./meta: release/release_v0101.json (full blake3 for manifest/patches/rollup_patches,
#         plus upload_files)
# Pass --no-patch to skip patch generation; clients then download the whole manifest.

# 3. Client: see what is missing, download it, check it, mount it (--manifest takes a bare version
#    number, resolved through release_vNNNN.json)
$CLI plan     --store ./store --manifest 100 --cdn ./cdn --meta-dir ./meta
$CLI sync     --store ./store --cdn ./cdn --meta-dir ./meta --manifest 100 --key "0:$PUB"
# Narrow what is fetched: --tag for what you want, --exclude-tag for what you do not (both repeatable)
$CLI sync     --store ./store --cdn ./cdn --meta-dir ./meta --manifest 100 \
              --tag main --exclude-tag starter --key "0:$PUB"
$CLI plan     --store ./store --manifest 100 --cdn ./cdn --meta-dir ./meta      # missing_chunks == 0
$CLI activate --store ./store --manifest 100 --cdn ./cdn --meta-dir ./meta --key "0:$PUB"

# 3b. A read-only base shipped inside the game package: read through it, copy and re-download nothing
$CLI plan     --store ./storage --seed ./seed_store --manifest 100 --cdn ./cdn --meta-dir ./meta
$CLI sync     --store ./storage --seed ./seed_store --cdn ./cdn --meta-dir ./meta \
              --manifest 100 --key "0:$PUB"

# 4. Read. The key is required every time: it lives in memory only and dies with the process
$CLI ls   --store ./store --key "0:$PUB"
$CLI dump --store ./store --file ab/scene_01.ab --out ./scene_01.ab --key "0:$PUB"
```

`sync` only downloads and `activate` only mounts. They are separate because "is it ready yet" is the
host's call, not the library's.

**Keys are never written to disk**, so every command that reads file contents must be given `--key`
again. Mounting records "this version was chosen", not "this process may now read plaintext". The
host holds its keys for its own lifetime and hands them down each time — which is also why the
library has no `add-key` command: without persistence the command would be meaningless.

> **Security boundary (threat model).** The library uses symmetric keys only
> (ChaCha20-Poly1305) plus BLAKE3, and **contains no asymmetric publisher signature**. `key_id = 0`
> is a public baseline key: anyone holding it can construct a forged manifest and chunks that pass
> both AEAD and `chunk_id` verification. In production the host must obtain
> `release_vNNNN.json` over a trusted channel (TLS, or an interface signed by its own backend) and
> verify `manifest.blake3` and `patches[].blake3` with `casvfs_blake3()` before handing anything to
> the engine — or wrap the files in its own asymmetric signature. Separately,
> `activate_target` deliberately does not force versions to increase, so that an emergency rollback
> is possible; anti-rollback is the host's decision.
>
> **Operations note.** In production pass `--key` and `--salt` through `--config` with `env:` /
> `file:`, so plaintext secrets never appear in shell history or a process listing. The packer
> follows symlinks inside the input tree (so a build pipeline can assemble one), which means `--in`
> must be a controlled directory.

### Ship core assets, stream the rest

```bash
$CLI sync     --store ./store --cdn ./cdn --manifest 100 --tag core --key "0:$PUB"
$CLI activate --store ./store --manifest 100 --tag core --key "0:$PUB"
# Later, on demand:
$CLI sync     --store ./store --cdn ./cdn --manifest 100 --tag chapter_2 --key "0:$PUB"
```

A file with missing chunks does not disappear: it opens by name, `read_at` returns an error rather
than zeros, and `is_file_ready` / `file_missing_bytes` drive the top-up download.

### Pre-download an event that is not live yet

```bash
# No event key needed — the chunks are ciphertext either way
$CLI plan --store ./store --manifest 100 --locked-key-id 20101
$CLI sync --store ./store --cdn ./cdn --manifest 100 --locked-key-id 20101 --key "0:$PUB"

# When the event opens, hand over the 32 B key: the files are readable immediately, zero download
```

### Hotfix

```bash
# No keys needed: both manifests already name every chunk the patch could reference
$CLI make-patch --from ./cdn/manifest/<hash_v100>.bin --to ./cdn/manifest/<hash_v101>.bin \
                --out ./cdn --patch 1
# Produces ./cdn/patch/<32hex>.bin (content-addressed CPAT fmt 4, covering every key_id)
$CLI sync --store ./store --cdn ./cdn \
          --patch ./cdn/patch/<32hex>.bin --key "0:$PUB"
# A patch is an overlay: it takes effect immediately without activate, and is gone after a restart
# unless you persist it with the C ABI below.
```

## C ABI

Read:

```c
casvfs_engine_t* e = casvfs_create(store_dir, max_volume_bytes, cache_bytes);
casvfs_add_key(e, 0, public_key32);
casvfs_target_t* t = casvfs_target_create(manifest_bytes, manifest_len);
casvfs_activate_target(e, t);
casvfs_target_destroy(t);

casvfs_file_t* h = casvfs_open(e, "ab/scene_01.ab");
casvfs_read_at(e, h, offset, buf, len);
casvfs_close(h);
```

Download — assemble a target first, then plan against it:

```c
casvfs_target_t* t = casvfs_target_create(manifest_bytes, manifest_len); /* CMNF fmt 13 (CDN or local, same bytes) */
casvfs_target_add_patch(t, p100_101, len1);                              /* optional: keyless all-key_id hotfix (CPAT fmt 4) */
casvfs_target_add_patch(t, p101_102, len2);                              /* v100 -> v101 -> v102 */

casvfs_begin_update_session(e);                                          /* enter an update session (loads the index; nestable) */
casvfs_plan_t* plan = casvfs_plan_create(e, t);
casvfs_plan_add_tag(plan, "core");                                       /* optional: narrow by tag */
casvfs_plan_build(plan, &n, NULL);                                       /* reuses the target's cached merge */

for (size_t i = 0; i < n; ++i) {
    const char* pack_hash; uint64_t start, end;
    casvfs_plan_get_range(plan, i, &pack_hash, &start, &end);

    uint8_t* buf; size_t len;
    /* pack_hash is 32 lowercase hex characters naming the volume whose content hashes to it.
       The engine does not return a path: where volumes live is a directory convention shared
       between the packer and the host. Render the same template (default `pack/<pack_hash>.bin`).
       The pointer is read-only and lives as long as the plan. */
    http_get_range(pack_url(pack_hash), start, end, &buf, &len);         /* the host's HTTP */

    casvfs_plan_commit_range(e, plan, i, buf, len);                      /* slice + BLAKE3 + write */
}
casvfs_plan_flush(e, plan);                                              /* check the last batch landed */
casvfs_plan_destroy(plan);
casvfs_end_update_session(e);                                            /* leave the session: rebind and unload the index */

/* Option A: mount as an in-memory overlay (casvfs_mounted_version() reports the tip; a restart
   returns to the persisted baseline). */
casvfs_activate_target(e, t);
/* Option B: keylessly merge the chain and atomically persist it as a canonical CMNF fmt 13
   manifest — byte-identical to the CDN's manifest/<hash>.bin, BLAKE3 strictly equal. Works even
   without the key of an event envelope: its adds, edits and deletes land correctly and the old
   chunks become GC-able. */
casvfs_activate_target_persist(e, t);
casvfs_target_destroy(t);                                                /* also drops its plan cache */
```

The value of chaining is that **the plan only covers the end of the chain**: a file that patch1
changed and patch2 changed again is downloaded at its v102 chunks only, and a file patch1 added and
patch2 deleted downloads nothing at all. Fetching each step separately would pull those
intermediate versions twice.

`commit_range` requires the buffer to be **exactly** `end - start + 1` bytes — a truncated response
is rejected rather than turned into misaligned chunks. Verification failure returns
`CASVFS_ERR_CRYPTO`; re-download that range.

Commits batch at 32 MiB (`CASVFS_PLAN_FLUSH_BYTES`, overridable with `-D`) — measured 11% cheaper
than committing per range, at the cost of re-downloading at most that much after a crash.

`casvfs_begin_update_session` and `casvfs_end_update_session` **must be paired** (use `finally`, or
`CasVfs::UpdateSessionGuard` in C++). A missing `end` keeps the local index resident and makes
`casvfs_run_gc` return `CASVFS_ERR_BUSY` for as long as it is missing.

Every entry point that fails also records why: `casvfs_last_error()` returns a thread-local string
describing the call just made, or `""` when it succeeded. The integer codes are deliberately coarse
(`CASVFS_ERR_CORRUPT` covers a truncated volume, a broken patch chain and a duplicate path alike), so
log that string when a call fails — it is the difference between a usable bug report and a bare `-5`.
It is diagnostic only: switch on the return code, never parse the text.

The full surface is in [`include/casvfs/casvfs_c.h`](include/casvfs/casvfs_c.h). String parameters
are UTF-8 `char*`; `.NET Standard 2.0` has no `UnmanagedType.LPUTF8Str`, so bindings pass `byte[]`.

## Examples

| Example | What it shows |
| :--- | :--- |
| [`examples/minimal_c/`](examples/minimal_c/main.c) | A whole round trip in plain C: plan, fetch ranges, persist, read a file back. The only function you replace is the HTTP call |
| [`examples/unity_csharp/`](examples/unity_csharp/CasVfsNative.cs) | P/Invoke declarations plus a read-only `System.IO.Stream` for `AssetBundle.LoadFromStream` |

## Documentation

| Document | Contents |
| :--- | :--- |
| [`docs/casvfs_cli.md`](docs/casvfs_cli.md) | Command reference: every option, the config file format, typical flows, release operations |
| [`docs/casvfs_patch_design.md`](docs/casvfs_patch_design.md) | Wire formats for manifest and patch, what the AAD binds and why, library/host responsibilities, GC rules |

Chinese translations: [`README.zh-CN.md`](README.zh-CN.md),
[`docs/casvfs_cli.zh-CN.md`](docs/casvfs_cli.zh-CN.md),
[`docs/casvfs_patch_design.zh-CN.md`](docs/casvfs_patch_design.zh-CN.md).

## Tests

```bash
make test                              # 97 cases + assert-test
CASVFS_CLI_BIN=... make test           # also runs the CLI cases
cmake --build build/msvc-zstd          # MSVC: 95 cases (two need the CLI binary) + ctest 3/3
./build/make/casvfs_durability_tests   # POSIX crash recovery (Linux/Android only)
```
