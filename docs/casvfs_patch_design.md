# CASVFS patch design: Sorted-CDC sharded envelopes

English | [简体中文](casvfs_patch_design.zh-CN.md)

This document describes the wire formats, cryptographic boundary and runtime semantics of
**CMNF fmt 13 / CPAT fmt 4** — Sorted-CDC sharded envelopes with fully keyless shard-delta patches.
Where it disagrees with the code, the code wins; change both together.

---

## 0. Scope: two wire formats, keyless merging, byte-for-byte isomorphism

The design removes the multiple container formats and the layered patch overlays. The library keeps
exactly **two wire formats**:

1. **`CMNF` fmt 13 (`Manifest`)** — the CDN's `manifest/<32hex>.bin` and the client's local
   `<store>/current_manifest.bin` are **100% the same bytes**.
2. **`CPAT` fmt 4 (`PatchManifest`)** — one shard-delta patch `patch/<32hex>.bin` covering every
   `key_id`, with no plaintext tombstones (`deleted_paths`).

Four hard properties follow, and the rest of this document is their consequences:

- **Build and merge need no key at all.** Building a single-step patch or a roll-up, and merging
  `base + patches` into `current_manifest.bin` on the client, are all **keyless**: no decryption, no
  re-encryption. A client that does not hold the key for an event envelope (say `key_id = 20101`)
  still merges its additions, edits and deletions losslessly, and the old ciphertext chunks of a
  deleted file leave `download_plan` immediately so GC can reclaim them.
- **Byte-for-byte isomorphism, and no partial rollback.** The `CMNF` fmt 13 bytes a client produces
  by merging `base_manifest + patch` are **exactly** the server's full-pack
  `manifest/<32hex>.bin`. The merge enforces `BLAKE3(serialize(out)) == patch.target_manifest_blake3`,
  which also stops a tampered shard order or a single shard swapped for an older release's valid
  ciphertext.
- **No plaintext tombstones.** A deletion is simply a path no shard carries any more;
  `deleted_paths` is gone from both the wire format and the ciphertext.
- **One flat runtime model.** `ReleaseTarget` collapses through the keyless `merge_patch()` into a
  single `Manifest`. Table building, on-demand planning and GC all work against that one layer
  (many `EnvelopeShard`s), with no multi-layer overlay logic to keep in sync.

---

## 1. Sorted-CDC sharding and the wire formats

### 1.1 Deterministic sharding, zero configuration

Three fixed constants in `include/casvfs/manifest.hpp`:

- `kShardMinFiles = 128u`
- `kShardAvgMask  = 0x7Fu` (1-in-128 hit once past the minimum; ~256 files per shard expected)
- `kShardMaxFiles = 512u`

Within one `key_id`, all `FileEntry`s sort by `virtual_path` (UTF-8 byte order) and are scanned in
order:

- append `entries[i]` to the current shard `cur`;
- compute `h = BLAKE3(entries[i].virtual_path)` — **file content, chunks and tags must never enter
  the cut-point hash**;
- cut after `i` when any of:
  1. `i + 1 == entries.size()`
  2. `cur.size() >= kShardMaxFiles`
  3. `cur.size() >= kShardMinFiles && (h[0] & kShardAvgMask) == 0`

A small envelope (≤ 128 files) naturally stays one shard with no extra cost. Inserting or deleting a
single file at the front of tens of thousands of files moves at most the one or two neighbouring
shards; every other shard keeps its boundaries, its plaintext and its ciphertext unchanged.

### 1.2 `Manifest` wire format (`CMNF` fmt 13)

```
Manifest (CMNF fmt 13) — CDN manifest/<32hex>.bin and <store>/current_manifest.bin are the same bytes
├── magic "CMNF" (4B) + fmt_ver = 13 (4B) + version (4B) + salt_id (4B)
├── pack_table[]                       strictly ascending and unique by pack_hash(16B)
│   └── { pack_hash(16B), LEB128(byte_size), flags(1B) }
└── shards[]                           non-decreasing key_id; Sorted-CDC order within a key_id;
    └── EnvelopeShard:                 ShardKey16 globally unique
        ├── key_id (4B) + shard_version (4B)
        ├── download_plan[]            { chunk_id(32B), LEB128(remote_pack_idx, remote_offset, comp_len) }
        ├── plain_flags (1B) + file_count (4B) + path_hash (32B) + plain_raw_len (4B)
        └── cipher_blob                12B nonce + AEAD(tag_table + FileEntry[]) + 16B tag
                                       AAD = "shard:v<shard_version>:key<key_id>" + file_count + path_hash + meta + plan_meta_hash
```

### 1.3 Shard content identity: `ShardKey16`

`compute_shard_key(shard, pack_table)` derives a 16-byte content identity (first 16 bytes of BLAKE3)
by hashing, in order:

- the domain-separation prefix `"casvfs:shard_key:v1"`
- `key_id (LE32)`, `shard_version (LE32)`, `plain_flags (u8)`, `plain_raw_len (LE32)`
- `cipher_blob.size() (LE32)`, `file_count (LE32)`, `path_hash (32B)`, then `cipher_blob`
- `download_plan.size() (LE32)` then, for each `dp`: `dp.chunk_id(32B)` +
  `pack_table[dp.remote_pack_idx].pack_hash(16B)` + `dp.remote_offset(LE64)` + `dp.comp_len(LE32)`

Two consequences carry the design:

- **Append-only releases**: a new volume shifts `remote_pack_idx` for later entries, but an untouched
  shard keeps its `pack_hash` and `remote_offset`, so its `ShardKey16` is unchanged and the patch
  carries zero bytes for it.
- **Pack compaction**: relocating a chunk changes its `pack_hash` or `remote_offset`, which changes
  the `ShardKey16`, so the patch automatically carries the updated shard — while the packer still
  reuses the original `cipher_blob` and `shard_version`, with no re-encryption.

### 1.4 `PatchManifest` wire format (`CPAT` fmt 4)

```
PatchManifest (CPAT fmt 4) — CDN patch/<32hex>.bin (every key_id, zero plaintext tombstones)
├── magic "CPAT" (4B) + fmt_ver = 4 (4B)
├── base_version (4B) + target_version (4B) + patch_id (4B) + salt_id (4B)
├── base_manifest_blake3 (32B)         binds the exact base CMNF fmt 13 bytes
├── target_manifest_blake3 (32B)       binds the exact target CMNF fmt 13 bytes
├── target_pack_table[]                the target's canonically ordered pack_table
├── target_shard_keys[]                the target's ordered, unique ShardKey16 list
└── new_shards[]                       full EnvelopeShard for each key absent from base
                                       stored in target_shard_keys first-appearance order,
                                       with no unreferenced shards
```

### 1.5 `download_plan` and `ChunkRef`

Each `download_plan` row is canonical LEB128 varints `(remote_pack_idx, remote_offset, comp_len)`,
where `remote_pack_idx` indexes `Manifest::pack_table` (or `PatchManifest::target_pack_table`).
Non-canonical varints, out-of-range indices, ranges past `byte_size` and unknown reserved bits are
all rejected during deserialization.

`ChunkRef` is 9 bytes on the wire: `plan_pos(4) + raw_len(4) + flags(1)`. Opening a shard resolves
`chunk_id` and `comp_len` from that shard's own `download_plan[plan_pos]`, accumulates `raw_offset`
in order, and verifies `sum(raw_len) == raw_size`.

---

## 2. Keyless building, merging, and packer-side reuse

### 2.1 Keyless build (`src/patch_build.cpp`)

`build_patch_in_memory()` / `build_patch_between()` take no keys at all:

1. serialize `from` and `to`, deriving `base_manifest_blake3` and `target_manifest_blake3`;
2. collect the `ShardKey16` set of `from.shards`;
3. walk `to.shards`: append each `ShardKey16` to `target_shard_keys`, and copy the full
   `EnvelopeShard` into `new_shards` when that key is absent from `from`;
4. if `new_shards` is empty and `target_shard_keys == base_shard_keys` with matching `pack_table`
   and `salt_id`, treat it as a no-op and write nothing;
5. serialize `CPAT` fmt 4 in memory, apply the `max_patch_bytes` gate (over the limit touches no
   disk), then atomically publish `patch/<32hex>.bin`.

Single-step and epoch roll-up patches share this logic entirely.

### 2.2 Keyless merge (`src/patch.cpp`)

`merge_patch(base, patch, out, why)` takes no keys:

1. require `base.version == patch.base_version`, serialize `base` and verify
   `BLAKE3 == patch.base_manifest_blake3`;
2. build a `pack_hash -> new_idx` map from `patch.target_pack_table`;
3. index `base.shards` (with their `base.pack_table`) and `patch.new_shards` by `ShardKey16`;
4. assemble `out.shards` in `patch.target_shard_keys` order; a shard reused from `base` gets its
   `remote_pack_idx` remapped in place by `old_pack_hash -> new_idx` (a missing `pack_hash` fails
   the merge);
5. verify `out.shards` is non-decreasing by `key_id`, then set `out.version = patch.target_version`,
   `out.salt_id = patch.salt_id`, `out.pack_table = patch.target_pack_table`;
6. serialize `out` and enforce **`BLAKE3(bytes) == patch.target_manifest_blake3`**, refusing
   otherwise.

### 2.3 Packer-side shard reuse (`src/ingest.cpp`)

After `build_pack` cuts the new release's Sorted-CDC shards per `key_id`, each is compared with the
previous release's shard for the same `key_id` (and `salt_id`) on
`(serialized_plaintext_bytes, plan_meta_hash)`, where `plan_meta_hash` is the ordered BLAKE3 of the
`(chunk_id, comp_len)` pairs in that shard's `download_plan`:

- identical: **reuse the previous `shard_version`, `plain_flags`, `plain_raw_len` and `cipher_blob`
  verbatim** (same nonce, same ciphertext), and only fill `remote_pack_idx` / `remote_offset` from
  the new `pack_table`;
- changed: set `shard_version = opts.version` and re-seal with AEAD.

For a locked `key_id` that appears in history but has neither a key nor matching input files this
run, the packer adds the `chunk_id`s its historical shards reference to the stage-2 live set, remaps
`remote_pack_idx`, and keeps those shards as they were.

---

## 3. Security and validation

### 3.1 Threat model and trust boundary

The library uses symmetric encryption (ChaCha20-Poly1305) and content hashing (BLAKE3). **The wire
format carries no asymmetric publisher signature.**

- **Publisher authentication is the host's job.** `key_id = 0` is a public baseline key, so the host
  must fetch `release_vNNNN.json` over a trusted channel and, before handing a manifest or patch to
  the engine, verify `manifest.blake3` and `patches[].blake3` with `casvfs_blake3()` — or wrap the
  files in its own asymmetric signature.
- **Shard integrity and partial-rollback resistance.** `CPAT` fmt 4 pins the exact shard sequence
  and `pack_table` of the whole target through `base_manifest_blake3` and
  `target_manifest_blake3`, so shards cannot be dropped, reordered or swapped for an older
  release's.
- **Duplicate paths.** Named manifests allow duplicate checks during table construction.
  Pathless manifests check names when loading the separate index. Locked shards reserve IDs.
- **Key revocation takes effect immediately.** `remove_key(key_id)` zeroes the key, clears the
  plaintext LRU, and invalidates already-open file handles under that `key_id`.

### 3.2 What the AAD binds

Encrypted shards build AAD with `indexed_aad()` and `envelope_aad_with_meta()`. Public shards
use `kPlainKeyId` and a BLAKE3 checksum over the same metadata and stored payload. This detects
corruption. The host still authenticates the publisher.

| Field | Why |
|---|---|
| `"shard:v<shard_version>:key<key_id>"` | binds the last-changed version and the `key_id`; **not** the shard's array index, so a shard may shift position when earlier ones are added or removed while its ciphertext and nonce stay put |
| `file_count`, `path_hash` | bind the count and ordered path digest while allowing a new starting FileId in the target |
| `plain_flags`, `plain_raw_len` | stops a tampered compression parameter from manufacturing a decompression bomb |
| `plan_meta_hash` (ordered BLAKE3 of every `(chunk_id, comp_len)` in `download_plan`) | the position table is plaintext; this stops it being reordered or pointed at different chunks |

`remote_pack_idx` and `remote_offset` are deliberately *not* bound: a volume reshuffle or a
compaction relocation must not force re-encryption. `ShardKey16` covers `(pack_hash,
remote_offset)` instead, so a moved chunk's new coordinates are carried by the patch automatically.

---

## 4. Runtime semantics (`CasVfs`) and the C ABI

### 4.1 Disk layout

```
<store>/vol_XXXX.dat         chunk storage; each chunk is a 44 B header (Magic+ChunkID+CompLen+CRC32) + ciphertext
<store>/local_index.bin      ChunkID -> (vol_id, offset, comp_len)
<store>/current_manifest.bin the next startup CMNF fmt 13 manifest (byte-identical to the CDN's copy)
```

### 4.2 Activate and persist

`casvfs_mount_target` switches the in-memory view only. `casvfs_persist_target` writes the merged
manifest for the next startup while readers keep the current view. Both allow fully locked
targets. The two combined operations below also switch the view.

```
casvfs_activate_target(eng, target)           mount as an in-memory overlay:
     ↓                                        - keyless merge_patch() produces the CMNF fmt 13
     ↓                                        - mounts the merged view in memory only; current_version_ = tip_version()
     ↓                                        - persist the base if needed and keep the patches in memory
     ↓                                        - revert_patch() returns to current_base_version_; a restart drops the patches

casvfs_activate_target_persist(eng, target)   keyless merge, then atomic persist:
     ↓                                        - keyless merge_patch() produces a canonical CMNF fmt 13
     ↓                                          (including edits inside envelopes whose key is not held)
     ↓                                        - atomically rewrites <store>/current_manifest.bin (byte-identical to
     ↓                                          the CDN's) and clears applied_patches_
     ↓                                        - a restart is already at the tip with zero patch replay; chunks deleted
     ↓                                          from a locked envelope leave download_plan and become GC-able
```

`casvfs_target_manifest(target, buf, cap, &out_len)` (four parameters, no `engine`, no keys)
performs the same fold in memory and returns bytes identical to the CDN's `manifest/<hash>.bin`.

### 4.3 GC liveness rules

- **Unlocked shard**: mark file chunks live per `keep_filter`.
- Locked shards are retained by default. Select a subset with `locked_key_ids` or set
  `select_locked_keys` with an empty list to drop all. Failed authentication always protects a shard.
- With an overlay, also mark the selected base chunks. If a temporary mount or a staged install
  leaves a different startup target, GC also protects that target's chunks.
- **After `activate_target_persist`**: `applied_patches_` is empty and only the merged `CMNF` fmt 13
  is marked, so old versions and the dead chunks of files deleted from locked envelopes are
  reclaimable immediately.
- **During an active update session**: `run_gc()` returns `CASVFS_ERR_BUSY`, so a chunk being
  downloaded cannot be swept underneath it.

---

## 5. Canonical content hash

```
compute_envelope_content_hash(key_id, entries)   // the file set of one key_id across its unlocked shards
compute_view_content_hash(envelope_hashes)       // the unlocked view
```

Everything about transport and sharding is excluded — shard boundaries, volume positions,
`Manifest::version`, `shard_version`, `patch_id`, AAD. What remains is the normalised
`(virtual_path, raw_size, sorted unique tags, chunks)`, so identical content hashes identically
whether it arrived through a full pack, an incremental pack, or a multi-step patch chain.
