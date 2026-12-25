# Architecture

English | [简体中文](architecture.zh-CN.md)

How the pieces are built and which of them ship in the client runtime. If this disagrees with the
code, the code wins; the format details live in [casvfs_patch_design.md](casvfs_patch_design.md).

## Three trade-offs that shape the code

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
- **File selection.** `CompiledFilter` matches files for plans and GC. The host chooses when to activate. GC selects locked keys independently.

### One shard decoder

The packer, runtime and inspection APIs share one compact decoder. It validates paths, tag indices,
chunk references and sizes. Tag references occupy two bytes each. The packer hashes the same
verified plaintext for shard reuse and expands files only when carrying them forward.

APIs that return owning `FileEntry` objects expand tag indices into strings. They enforce a
`4 × payload + 64 KiB` tag allocation budget before expansion. A valid shard with many repeated
long tags can exceed this budget and still mount through the compact runtime representation.

## Modules

| Module | Files | Notes |
| :--- | :--- | :--- |
| **FastCDC chunking** | `include/casvfs/fastcdc.hpp`, `src/fastcdc.cpp` | Gear rolling hash, cut-point skipping, normalised two-mask bounds (MaskS / MaskL). Packer-side only; not linked into the client runtime |
| **Compression with fallback** | `include/casvfs/codec.hpp`, `src/codec.cpp` | Chunk first, then compress; a chunk that does not shrink is stored `Raw` (`flags` bit0=0). zstd is the only codec and a hard dependency — without it nothing current can be read |
| **Per-chunk encryption** | `include/casvfs/crypto.hpp`, `src/crypto.cpp` | Zero-dependency BLAKE3 (plain + keyed) and RFC 8439 ChaCha20-Poly1305. `K = derive_content_key(envelope_key)`, `nonce = BLAKE3_Keyed(salt, payload)[0..11]`, the synthetic nonce travels with the chunk, `ChunkID = BLAKE3(ciphertext)`. Deterministic: packing the same input twice yields identical bytes |
| **Sorted-CDC sharded manifest** | `include/casvfs/manifest.hpp`, `src/manifest.cpp` | Two wire formats in the whole library: `Manifest` (`CMNF` fmt 13, CDN `manifest/<32hex>.bin` byte-identical to the client's `current_manifest.bin`) and `PatchManifest` (`CPAT` fmt 4). Within one `key_id`, files sort by UTF-8 `virtual_path` and are cut by fixed Sorted-CDC parameters (`min=128 / avg_mask=0x7F / max=512`) into `EnvelopeShard`s. An unchanged shard keeps its `shard_version`, nonce and ciphertext across releases; AAD is `shard:v<shard_version>:key<key_id>` plus meta plus a `download_plan` digest, deliberately not bound to an array index. Every immutable CDN object (`pack/`, `manifest/`, `patch/`) is content-addressed `<32 lowercase hex>.bin` (first 16 bytes of BLAKE3), and `release/release_vNNNN.json` is the only versioned entry point and the only GC root. Volumes seal at 256 MiB by default, the unsealed tail is Copy-on-Append, and older sealed volumes with a high dead ratio get compacted locally. `download_plan` uses LEB128 varints; a `ChunkRef` is 9 B on the wire |
| **File tags and on-demand download** | `include/casvfs/vfs.hpp`, `src/vfs.cpp` | Packer-side `TagResolver` / `--file-list`; runtime `SyncFilter` (tag ∪ single file ∪ locked `key_id`). `is_file_ready`, `file_missing_bytes` and `list_files_by_tag` are pure in-memory queries. Subscription state belongs to the host; the library only receives the filter |
| **Volume container and index** | `include/casvfs/volume_store.hpp`, `src/volume_store.cpp` | Append-only 256 MB volumes `vol_XXXX.dat` with a 44 B fixed frame header (`Magic 4B \| ChunkID 32B \| CompLen 4B \| CRC32 4B`) plus an in-memory index. A torn trailing frame is truncated and rebuilt; commits are three-phase and crash-safe. Read handles hold their snapshot through `shared_ptr` and do I/O outside the lock |
| **Streaming VFS and LRU** | `include/casvfs/vfs.hpp`, `include/casvfs/lru_cache.hpp`, `src/vfs.cpp` | `open / read_at / close`, a thread-safe byte-budgeted plaintext LRU (32 MB default), HTTP-Range coalescing plans, graceful EOF truncation, and `extract_to_file` on demand |
| **Volume garbage collection** | `src/volume_store.cpp`, `src/vfs.cpp` | Mark-Sweep-Compact, marked **per shard**: unlocked shards are judged by the filter, locked shards are retained by default or selected by key, and failed authentication always protects the shard. `DeadRatio==100%` updates the index before deleting, `>35%` relocates live chunks with a per-run volume cap |
| **Keyless shard patch** | `include/casvfs/patch.hpp`, `src/patch.cpp` | `CPAT` fmt 4: one shard-delta patch covering every `key_id`. **Building, rolling up and client-side merge-to-disk need no key at all** — no decryption, no re-encryption, and no plaintext tombstones (a deleted file is simply absent from every shard). Unchanged shards are matched by a 16 B content identity `ShardKey16`; a merge enforces `BLAKE3 == target_manifest_blake3`, so the result is byte-identical to the server's full `CMNF` fmt 13 pack. Read/apply lives in `patch.cpp`, building in `patch_build.cpp` |
| **C ABI** | `include/casvfs/casvfs_c.h`, `src/casvfs_c.cpp` | Internal symbols hidden; only `CASVFS_API` entry points (including `casvfs_activate_target_persist`, keyless `casvfs_target_manifest`, and the 5 external materialization entry points). Download plans are an opaque `casvfs_plan_t`: the host gets "which volume, which ranges" and hands bytes back; slicing and verification stay inside the library |
| **CLI toolchain** | `tools/casvfs_cli.cpp` | `pack` / `make-patch` / `plan` / `sync` / `activate` / `dump` / `ls` / `gc` / `verify` / `retain` / `inspect` / `rebuild-index` / `diff-dedup` / `genkey` |
| **Read-only seed layer** | `VolumeStore`'s `seed_dir`; `casvfs_create_with_seed` | A store shipped inside the game package mounts read-only underneath the writable one. Existing chunks are read in place, without copying. The writable manifest takes precedence. The seed is the fallback when it is missing |
| **Content transform plugin** | `include/casvfs/casvfs_transform.h`, `tools/transform_plugin.*` | Before packing, source files go to a shared library named by `--transform-dll` (for example `casvfs_transform.dll` / `libcasvfs_transform.so`) that decides what bytes are stored. Without the flag, files are packed verbatim even if a plugin sits next to the CLI. What to transform is project-specific and does not live in this repository |

### Migrating development builds

- Set `PackOptions::input_dirs` in C++, using `opts.input_dirs = {dir}` for one directory. Use `--out` for both full and incremental CLI builds.
- `build_pack` writes volumes, a manifest and an optional file index. Pass `previous_manifests` in reuse order, with the baseline last. Historical volumes are referenced in place by default. Set `append_to_tail` to rewrite the previous tail. Use `carry_locked_key` to retain selected locked shards. `source_digests` and `previous_digests` hold caller-supplied values compared for nonempty equality.
- Untagged files have a different content digest from files tagged `core`. The CLI keeps its `core` default. Its `run_ingest` in `tools/release.cpp` handles version checks, patch chains, release indexes and MD5 sidecars.
- `casvfs_mount_target` switches the in-memory view. `casvfs_persist_target` installs the next startup manifest without switching views. Both accept fully locked targets and authenticate all held keys. Enumerate readable files before mounting with `casvfs_target_visit_files` and select by FileId. `casvfs_plan_select_none` clears all selectors, including exclusions and locked keys. You can then add new selectors.
- `casvfs_run_gc` takes `casvfs_gc_options_t`. Supply literal tags and exclusions separately. Set `select_files` and `select_locked_keys` to express independent empty sets. `keep_seed_copies` retains writable copies of live seed chunks and external files. `keep_volume_copies` retains volume copies of external files. Use `casvfs_plan_set_storage` to request volumes only or both volumes and matched external files.
- Call `casvfs_plan_flush` and check the result before destroying a plan to keep all downloads. `casvfs_plan_destroy` discards pending data. Previously flushed batches remain durable.
- After resolving a manifest path, call `load_manifest_file(path, manifest)` or `load_release_snapshot(path, keys, snapshot, error)`. Path templates only locate files. Use the `*_rel_path` and `parse_*_rel_path` helpers in `path_layout.hpp` to format and parse relative paths.
- Incremental CLI builds read only zstd-compressed MD5 sidecars. The packer reprocesses inputs if a cache is unavailable.

## Version-local FileIds

A FileId is a zero-based uint32 offset in the final manifest. Each shard reserves its full file
count, even when locked. The offset is derived from preceding counts plus the entry ordinal.
Patch merge reconstructs the target order before assigning offsets. The ID never enters the
shard identity, so a reused shard can move. UINT32_MAX indicates an invalid ID. Every shard must
include its file count and ordered path digest. Repack development manifests that predate FileIds
and their dependent patches.

The shard flags 0x40 and 0x20 indicate file counts with ordered path hashes and omitted paths,
respectively. The latter retains safe extensions for external files. The mapping hash binds the
release version and ordered (key ID, count, path digest) tuples. A content-only change with the
same version and mapping may retain that hash. Use the manifest hash for byte identity.
For cached IDs use `vfs.open(FileRef(id, &mapping))` or `casvfs_open_by_id_checked`.
A successful mount with a different mapping detaches the optional path index.
When a shard contains paths, decoding recomputes their ordered digest and rejects a mismatch.
For pathless shards the runtime checks names when loading the separate CFI1 index.

### Mounting and rebinding

Pathless mounts can decode shards in FileId order while hashing each key group and binding
files to the snapshot. Publication follows validation. A single-ID plan can resolve and cache
one shard by ordinal range. Its cache is scoped to the target, keyring and shard. Only complete
plans can supply decoded data to activation or tag filtering.

The common 8-byte location encodes a 28-bit offset within a 256 MiB segment, 22-bit length,
12-bit segment slot and two state bits. Exceptional locations use a separate overflow table.
Missing slots initially hold stored lengths. On delivery the high bit identifies a location
index that survives GC relocation and redownload.

Use `casvfs_set_cache_capacity` to resize the plaintext LRU immediately. Zero disables it,
whereas zero at engine creation retains the 32 MiB default. `casvfs_clear_read_cache` keeps
the budget. `casvfs_trim_memory` also drops idle mappings and asks the process allocator to
release unused pages on glibc and Android API 28+. Reserve it for memory pressure. Release
the target's decoded cache separately with `casvfs_target_release_cache`.

## External files, GC and recovery

A batch keeps files promoted before a later failure. Direct binding advances the external
epoch only across consecutive updates. An unseen promotion by another target triggers a
rescan on external path lookup or GC even when every volume chunk is ready. GC stops on
directory scan errors and preserves tag sidecars with corresponding data or partial downloads.
Before reclaiming volume data, GC syncs the writable external directory so a rename that
previously failed its directory sync cannot cost the last durable copy.

`scrub_store` checks writable volumes and unlocked external files. If an external copy cannot
be read or a damaged copy cannot be removed, the engine excludes it in memory and invalidates
its open handles. Other files and valid volume or seed copies remain available. Release the
busy handles and rerun `scrub`. Failure to load the mounted manifest still invalidates the table.

Failure to open the delta index rolls back this batch's appended frames and permits a retry.
If a delta may have reached disk but durability is uncertain, the engine retains referenced
frames and blocks mutations until index rebuild or restart. Recovery checks deltas and scans
volume tails, syncing recovered data before publishing the index.

## Mobile reads and Android seeds

Select `Auto`, `Pread`, or `Mmap` through `VfsConfig::reads` or `casvfs_create_with_options`.
Auto enables read-only mappings on Android and iOS. Linux supports explicit Mmap. Windows uses
`ReadFile`. Eligible reads include seed volumes and direct plaintext Raw reads from sealed
volumes. The append target uses positional reads. Verification, decryption and decoding still apply.
Each engine defaults to 16 MiB windows aligned to the system page size and a 64 MiB mapping budget.
Resident memory depends on page use and reclamation. A failed mapping or a busy cache falls back
to positional reads. Keep seeds immutable and never externally truncate a mapped volume.

For Unity, put `local_index.bin`, `vol_*.dat` and optionally `current_manifest.bin` in
`Assets/StreamingAssets/seed/`. Call this on the Unity main thread using the relative prefix
`seed`. The StreamingAssets URL is unsuitable here. Omit the initial key array for a plaintext seed.

Use `sync --prepare-seed` to build the sorted directory. Select a mount mode with C++ `VfsConfig::mount_mode`, C `casvfs_create_with_mount_mode` or Unity `ReadOptions.Mount`. All modes return synchronously. Supply known keys together at creation.

Set the new `casvfs_read_options_t.seed_chunks_only` to suppress automatic seed mounting even on first install. Use `casvfs_target_from_seed` to read the target and `casvfs_seed_binding_changed` to check the saved binding. Skipping the manifest write also leaves the binding unchanged. Rebuild native and Unity callers together for this development release.

- `Balanced` (default) binds pathless files in order while one worker decrypts later shards and computes per-key digests. The queue holds up to eight shards within a 2 MiB plaintext budget, plus in-flight shards and decoding overhead. A single unlocked shard or an unlocked shard larger than the budget triggers serial binding.
- `Parallel` also overlaps index and manifest loading at a higher memory peak.
- `Serial` stays on the calling thread to minimize peak memory.

```csharp
#if UNITY_ANDROID && !UNITY_EDITOR
var engine = Native.CreateWithAndroidSeed(
    UnityEngine.Application.persistentDataPath + "/casvfs", "seed",
    0, UIntPtr.Zero, new Native.ReadOptions { Mount = Native.MountMode.Parallel }, keys);
#endif
```

Unity 2019.4 through 2022.1 needs the [Android Java plugin](../examples/README.md#unity_csharp--pinvoke-and-a-stream)
for `CreateWithAndroidSeed`. Unity 2022.2 and newer get the Java VM directly. Both use the
same APK asset manager and require no extraction.

Configure Android `noCompress` for `dat` to make volumes directly addressable by descriptor, offset
and length. ZIP-compressed entries use `AAsset_seek64` and `AAsset_read`, which may repeatedly
inflate data on random access. Chunk-level zstd is independent. Use `ensure_external` for files
that require an OS path in writable storage. Extracted seeds still use the normal directory API.
Unity's `CasVfsStream.Read(byte[], offset, count)` pins the destination for the synchronous call.
Use `Read(IntPtr dst, int count)` for existing native buffers or `ReadAt(long position, IntPtr dst, int count)`
to preserve the stream position. See the [Unity examples](../examples/README.md#unity_csharp--pinvoke-and-a-stream)
for pointer lifetimes and the optional `NativeArray<byte>` extensions.

## Library layering

| Target | Contents | Who links it |
| :--- | :--- | :--- |
| `casvfs_shared` | Runtime: `crypto` `codec` `manifest` `patch` (read + apply) `volume_store` `external_store` `vfs` `casvfs_c` | The game client (Android `.so`, iOS, desktop DLL) |
| `casvfs_static` | The above plus `fastcdc` `ingest` `patch_build` | CLI, tests, the packing machine |

The client does not pack, so neither the chunker nor the ingest pipeline goes into the `.so`.
Verified on the build output: the runtime `.so` exports the declared `CASVFS_API` entry points and
zero offline symbols.
