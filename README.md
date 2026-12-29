# casvfs — FastCDC + CAS read-only virtual filesystem for game hot updates (cross-platform C++17)

English | [简体中文](README.zh-CN.md)

Cut a game's asset tree into content-addressed chunks, encrypt them, ship them, and let the client
download on demand and read the result as a read-only filesystem.

## What it does

A game ships a large asset tree and changes it every week. Downloading the whole tree per release
is too much; a per-file diff is too fine, because one changed byte in a bundle invalidates the file
and one changed file drags its whole neighbour set along. casvfs cuts every file into
content-addressed chunks instead: a release ships only chunks nobody has, and a client keeps them in
an append-only store it reads as a filesystem.

```
   build machine                    CDN                                  client
   ─────────────                    ───                                  ──────
   pack --in ./assets     →   pack/<32hex>.bin      ──── HTTP Range ───→  plan   (what is missing)
    (FastCDC + zstd +         manifest/<32hex>.bin                        sync   (fetch + commit)
     ChaCha20-Poly1305)       patch/<32hex>.bin                           activate (mount read-only)
                              release/release_vNNNN.json

   Every object is named by its own bytes, so a published file never changes and no CDN edge ever
   needs invalidating. release_vNNNN.json is the only versioned pointer, and the only thing a
   retention sweep treats as a root.
```

Four properties follow, and they are the reason to use this over a zip or a per-file manifest:

- **Chunks are shared across releases.** A 40 GB tree whose weekly update touches 2% ships megabytes,
  not gigabytes — measured reuse on the packs in this repository is 98%.
- **Files are read on demand.** Only chunks a client asks for are downloaded, so "core assets now,
  chapter 3 while they play" is a filter, not a fork of the packer.
- **Patches need no keys.** Building, publishing and applying a hotfix are keyless: the diff moves
  encrypted shards around without opening them, so a build machine does not hold the game's keys.
- **Retention is deterministic.** It walks `release/*.json`, never mtimes or clocks, so the same
  directory always yields the same answer.

## Thirty seconds

```bash
make all

CLI=./build/make/casvfs_cli
SALT=$($CLI genkey "my-salt")            # per content line, never changes
KEY=$($CLI genkey "my-envelope-key")     # 32 bytes; the client holds this, the packer does not

# Publish a release: writes CDN objects + a release index, and a patch for the previous version
$CLI pack --in ./assets --out ./cdn --meta-dir ./meta --version 100 --salt "$SALT" --key "0:$KEY"

# Client: plan, fetch, mount, read
$CLI plan     --store ./store --manifest 100 --cdn ./cdn --meta-dir ./meta
$CLI sync     --store ./store --cdn ./cdn --meta-dir ./meta --manifest 100 --key "0:$KEY"
$CLI activate --store ./store --manifest 100 --cdn ./cdn --meta-dir ./meta --key "0:$KEY"
$CLI ls       --store ./store --key "0:$KEY"
```

Modules, formats and layering are in [docs/architecture.md](docs/architecture.md); the command
reference is [docs/casvfs_cli.md](docs/casvfs_cli.md).

## Building

`Makefile` (native builds only), `CMakeLists.txt` (all platforms) and `scripts/build_all.py` (one
entry point).

### Quick native build

```bash
make all && make test                  # artifacts in build/make/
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

### zstd is required, and bundled

It is the only compression format on the wire, so a build without it fails loudly rather than
silently degrading. It also always comes from `third_party/zstd` - zstd v1.5.7 as the official
single-file amalgamations - so **nothing needs installing**:

```bash
./scripts/build_linux.sh     # no apt/pacman step
```

The client runtime links `zstddeclib.c` (decompressor only) and the offline half links `zstd.c`
(full), so a shipped `.so`/`.dll` contains no encoder it could call.

There is deliberately no option to link a system libzstd. There used to be, and every path through
it was a way to be wrong: the CMake package exists on some distributions and not others, so the
exported target could name an imported target the consumer could not resolve; the `find_library`
fallback had to link a bare name and could not carry its directory without baking a build-machine
path into a package that is supposed to be relocatable; and an MSVC build that resolved a MinGW
prefix died inside `vcruntime.h` with an error that reads like a library bug. Bundling removes all
three, and a shipped library then contains exactly the zstd it was tested with.

The bundled copy is BSD-3-Clause, reproduced in `third_party/zstd/LICENSE`. `cmake --install` places
that notice under `share/licenses/casvfs/`, and `scripts/build_all.py` does the same for every
`dist/<target>/` it produces.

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
#         manifest, its patches and the rollup routes)
#         + md5/manifest_v0100.md5.zst

# 2b. Incremental release: same-channel history is auto-discovered from --meta-dir / --out;
#     sealed volumes are reused, the tail is Copy-on-Append, and old sealed volumes with a high
#     dead ratio are compacted locally
$CLI pack --in ./assets_v101 --out ./cdn --meta-dir ./meta --version 101 \
          --salt "$SALT" --key "0:$PUB"
# ./cdn:  manifest/<32hex>.bin + new content-addressed pack/<32hex>.bin
#         + patch/<32hex>.bin (CPAT fmt 4 keyless shard patch)
# ./meta: release/release_v0101.json (content contract only: manifest, patches, rollup_patches)
#         plus md5/manifest_v0101.md5.zst; the objects to upload are printed by pack itself
# Pass --no-patch to skip patch generation; clients then download the whole manifest.

# 2c. Multi-channel shared CAS pool (e.g. Android + iOS sharing one --out ./cdn):
#     repeatable --in overlays directories in order (later overrides earlier); --channel isolates
#     release/<ch>/, build/<ch>/ and md5/<ch>/ while pack/, manifest/ and patch/ are shared
#     globally with zero-copy cross-channel deduplication.
$CLI pack --channel android --in ./assets/common --in ./assets/android \
          --out ./cdn --meta-dir ./meta --version 100 --salt "$SALT" --key "0:$PUB"
$CLI pack --channel ios     --in ./assets/common --in ./assets/ios \
          --out ./cdn --meta-dir ./meta --version 100 --salt "$SALT" --key "0:$PUB"
# iOS reuses 100% of ./assets/common chunks straight from Android's packs (zero duplicate upload).
# Client commands accept --channel when resolving bare version numbers; retain always scans all
# channels globally as joint GC roots so shared packs stay safe.
$CLI verify --cdn ./cdn --meta-dir ./meta --channel ios --manifest 100
$CLI retain --cdn ./cdn --meta-dir ./meta --verify-hash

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

[Pack options](docs/casvfs_cli.md#31-pack--build-one-release) allow public files with `--encryption none` and direct raw reads with `--compression none` in public mode.

**Keys are never written to disk**, so every command that reads encrypted files must be given `--key`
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
> **Operations note.** In production pass `--key` and `--salt` via `env:` / `file:` (directly or
> inside an `@file` response file), so plaintext secrets never appear in shell history or a process
> listing. The packer follows symlinks inside the input tree (so a build pipeline can assemble one),
> which means `--in` must be a controlled directory.

### Ship core assets, stream the rest

```bash
$CLI sync     --store ./store --cdn ./cdn --meta-dir ./meta --manifest 100 --tag core --key "0:$PUB"
$CLI activate --store ./store --cdn ./cdn --meta-dir ./meta --manifest 100 --tag core --key "0:$PUB"
# Later, on demand:
$CLI sync     --store ./store --cdn ./cdn --meta-dir ./meta --manifest 100 --tag chapter_2 --key "0:$PUB"
```

A file with missing chunks does not disappear: it opens by name, `read_at` returns an error rather
than zeros, and `is_file_ready` / `file_missing_bytes` drive the top-up download.

### Pre-download an event that is not live yet

```bash
# No event key needed — the chunks are ciphertext either way
$CLI plan --store ./store --cdn ./cdn --meta-dir ./meta --manifest 100 --locked-key-id 20101
$CLI sync --store ./store --cdn ./cdn --meta-dir ./meta --manifest 100 --locked-key-id 20101 --key "0:$PUB"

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

C ABI 2 removes the old entry points. Update bindings and rebuild callers with the new library.
Single-file operations and plan selectors use `_by_path` or `_by_id`. For cached IDs, use
`casvfs_open_by_id_checked` with the mapping hash. Use `casvfs_list_file_paths` or
`casvfs_list_file_ids` with a tag to filter results, or pass NULL to list all visible files.
Pathless mounts need a matching file index for path lookup and listing.

Read:

```c
casvfs_engine_t* e = casvfs_create(store_dir, max_volume_bytes, cache_bytes);
casvfs_add_key(e, 0, public_key32);
casvfs_target_t* t = casvfs_target_create(manifest_bytes, manifest_len);
casvfs_activate_target(e, t);
casvfs_target_destroy(t);

casvfs_file_t* h = casvfs_open_by_path(e, "ab/scene_01.ab");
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
| [`docs/architecture.md`](docs/architecture.md) | Modules, what ships in the client runtime, and how the two libraries differ |
| [`docs/casvfs_cli.md`](docs/casvfs_cli.md) | Command reference: every option, the config file format, typical flows, release operations |
| [`docs/casvfs_patch_design.md`](docs/casvfs_patch_design.md) | Wire formats for manifest and patch, what the AAD binds and why, library/host responsibilities, GC rules |

Chinese translations: [`README.zh-CN.md`](README.zh-CN.md),
[`docs/architecture.zh-CN.md`](docs/architecture.zh-CN.md),
[`docs/casvfs_cli.zh-CN.md`](docs/casvfs_cli.zh-CN.md),
[`docs/casvfs_patch_design.zh-CN.md`](docs/casvfs_patch_design.zh-CN.md).

## Tests

```bash
make test                              # 108 cases + assert-test
CASVFS_CLI_BIN=... make test           # also runs the CLI cases
cmake --build build/msvc-zstd          # MSVC: 106 cases (two need the CLI binary) + ctest 3/3
./build/make/casvfs_durability_tests   # POSIX crash recovery (Linux/Android only)
```

`make measure` builds a diagnostic that prints what mounting a release costs in memory — the chunk
index and the file table separately, so a regression shows up as its own number. It prints rather
than asserts: an RSS threshold would fail on whichever allocator the host uses. Run it as
`./build/make/casvfs_measure_memory <store-dir> <manifest> <key-id:64hex>`.
