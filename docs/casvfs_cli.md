# casvfs_cli reference

English | [简体中文](casvfs_cli.zh-CN.md)

`casvfs_cli` is the packer, the operations tool and a client-behaviour simulator. Every command
works on the same on-disk objects the library uses, so anything the CLI can do to a directory, a
host can do through the C ABI.

---

## 1. Building

### Linux / macOS

```bash
make all                      # build/make/casvfs_cli
./scripts/build_linux.sh      # also produces dist/ with the shared library
```

### Windows (MSVC)

```powershell
scripts\build_windows.bat
# artifacts: build\msvc-zstd\Release\casvfs_cli.exe
```

### Library layering

`casvfs_cli` links the static library, which includes the packer-only pieces (FastCDC, the ingest
pipeline, `patch_build`). The shared library a game client links contains none of them; see the
README for the split.

---

## 2. Conventions

### Global options

```
@<file>            expand CLI flags from a response file in-place (repeatable, nestable)
```

Response files contain plain CLI flags separated by whitespace or newlines (like gcc/clang/curl
`@file`), `#` starts a comment, single/double quotes preserve spaces and `#`, and nested `@other`
paths resolve relative to the referencing file. Optional `[cmd]`, `[cmd1, cmd2]`, or `[global]`
section headers let one shared file hold command-specific flags alongside shared ones without a
duplicated option table. Later flags override earlier ones.
`--salt`, `--key <id>:<secret>`, and `--domain-rule` accept `file:<path>` and `env:<NAME>` directly
on the command line or inside `@file` — in production pass them that way so plaintext secrets never
reach shell history or a process listing.

`file:<path>` is resolved against the **process working directory**, not against the `@file` that
mentions it. Nested `@other.args` resolve relative to the referencing file, but secrets do not: they
are resolved later, by each subcommand's own flag parser. So with `deploy/prod.args` containing
`--key 0:file:key.hex`, run from the repository root, the path is `./key.hex` and will not be found.
Use a path relative to where you run the CLI (`--key 0:file:deploy/key.hex`) or an absolute path.

`pack` follows symlinks while walking `--in` and while processing `--file-list` (so a build pipeline
can assemble one tree from several), which means the input directory must be controlled and trusted.

```
# deploy/casvfs/common.args — shared across commands in one content line
[pack]
--salt    env:CASVFS_SALT
--salt-id 1
--min     4096
--avg     16384
--max     65536

[pack, sync]
--key     0:env:CASVFS_KEY0

# deploy/casvfs/v0201.args
@common.args
[pack]
--in      D:/assets/v0201
--out     D:/cdn
--version 261204
```

```bash
casvfs_cli pack @deploy/casvfs/v0201.args
casvfs_cli pack @deploy/casvfs/v0201.args --version 261205   # override one flag
```

### Key model

- One 32-byte key per `key_id`. `key_id = 0` is the public baseline; the rest are event or
  pre-release locks.
- Keys are **memory only**: they die with the process and there is no keyring file on disk. The host
  hands them down on every start.
- Content keys are derived from the envelope key (`derive_content_key`), so a manifest carries no
  per-chunk keys.
- Encryption stays deterministic and reproducible: packing the same input twice yields identical
  bytes.

### Store layout

```
<store>/vol_XXXX.dat          chunk data
<store>/local_index.bin       ChunkID -> location
<store>/current_manifest.bin  the mounted version
```

That is all of it. No subscription file, no pending list, no rollback copy.

---

### FileIds and optional paths

`pack` keeps paths by default. Add `--store-paths false --export-file-index private/v42.cfi`
to omit them and export a separate index. The export is optional in both modes. Keep this
plaintext file private if names should be hidden. Pass `--prev-file-index private/v42.cfi`
on the next pack for path-based MD5 reuse or to re-export names for locked carried shards.
Switching path mode requires the keys for all carried shards. Exporting a locked shard requires
a matching previous index. If a new input duplicates a path in a carried locked shard, packing
stops before rewriting packs. Supply the missing keys to resolve ownership or remove the duplicate
input. Locked shards reserve their ID ranges. Load the target index after applying a patch.

CFI1 contains the four ASCII magic bytes, version and shard count, followed by each shard's
key ID, file count and length-prefixed UTF-8 paths, then the 32-byte mapping hash. Integers
and lengths are little-endian uint32. Entry order gives the FileId starting at zero.
Use `--file-id 0` with plan, sync, activate, gc or dump. For a pathless target use IDs or
tags in plans and tag globs for automatic external files. The ls command shows IDs as `#0`, etc.

## 3. Commands

### 3.1 `pack` — build one release

```bash
casvfs_cli pack --in <dir> [--in <dir>...] --out <dir> --version N [--salt <64hex>] [--key 0:<64hex>] \
                [--encryption chacha20-poly1305|none] [--compression zstd|none] \
                [--channel <name>] [--meta-dir <dir>] [--prev-pack-dir <dir>] \
                [--max-pack-size <bytes>] [--prev-version <P>] [--reuse-same-version] \
                [--compact-dead-ratio R] [--max-compact-volumes N] [--force-compact-all] \
                [--no-patch] [--no-patch-rollup] \
                [--patch-rollup-max-steps N] [--patch-rollup-size-ratio R] \
                [--file-list F] [--tags T...] [--tag-prefix P...] [--exclude-tags T...] \
                [--min N] [--avg N] [--max N] [--level N] [--read-threads N]
```

**Encryption and chunk compression are independent.** Defaults are
`--encryption chacha20-poly1305 --compression zstd --level 3`. Encryption requires
`--salt` and `--key`. With `--encryption none` both content and file tables are public.
This excludes `--rule` and `--domain-rule`. With `--compression none` the packer skips
resource compression. File tables and MD5 sidecars can still use Zstd.

```bash
casvfs_cli pack --in ./assets --out ./cdn --version 1 --encryption none --compression none
```

- Readers detect the mode from the manifest. Public shards reserve `key_id = 4294967295`
  and checksum the file table, chunk IDs and stored lengths using BLAKE3. Obtain the
  release digest through a trusted channel.
- ChunkID hashes stored bytes. With both options off this is the hash of the raw chunk
  after any input transform. Changing modes invalidates affected MD5 carry-over and
  clients download changed representations again. Supply the complete input when
  switching to public mode. Old encrypted shards are excluded.
- Public raw chunks, including Zstd fallbacks, support direct range reads without an
  LRU entry or whole-chunk verification. C++ hosts can set `VfsConfig::verify_plaintext_reads = true`
  to verify public chunks against the frame ID on cache misses. Download verification,
  volume repair and GC checks are unchanged.

**Every CDN object is content-addressed; `pack` is strictly append-only.**

Each immutable object is named by the first 16 bytes of BLAKE3 over its serialized bytes, as 32
lowercase hex characters. `pack` never overwrites and never deletes a published file, so a re-pack
of the same version cannot disturb a client mid-download. Everything that carries a version number
lives on the metadata side, and `release/release_vNNNN.json` is the only versioned entry point and
the only GC root:

- CDN directory (`--out`, all immutable, safe to serve with `Cache-Control: immutable`):
  - data volumes: `pack/<32hex>.bin` — sealed at 256 MiB by default; the unsealed tail is
    Copy-on-Append on the next release and old sealed volumes are never rewritten. Files under a
    non-zero `key_id` are packed into early sealed volumes on purpose, so tail rolling does less to
    event envelopes.
  - manifest: `manifest/<32hex>.bin` — `CMNF` fmt 13, carrying a canonically ordered `pack_table[]`
    and the Sorted-CDC `shards[]` for every `key_id`. Byte-identical to the client's
    `<store>/current_manifest.bin`.
  - patches: `patch/<32hex>.bin` — `CPAT` fmt 4, one keyless shard-delta patch covering every
    `key_id`, both single-step and epoch roll-up, with no plaintext tombstones and a mandatory
    `target_manifest_blake3` check on merge.
- CI metadata directory (`--meta-dir`, defaults to `--out`):
  - release entry / GC root: `release/release_v0100.json` — the only versioned pointer, naming the
    `blake3` of `manifest` / `patches` / `rollup_patches`.
  - digest sidecar: `md5/manifest_v0100.md5.zst` — named by version rather than by content, so
    `retain` can reclaim it alongside the release it belongs to.

**Custom path layout (`@layout.args`)**

The defaults above are what you get with no configuration. A project can put the five relative path
template flags into a shared `@layout.args` file, or pass them directly on the command line
(`--pack-path`, `--manifest-path`, …). `pack`, `make-patch`, `retain`, `verify`, `sync`, `plan`,
`activate`, `gc` and `inspect` all accept the same flags:

```
# layout.args (plain CLI flags; templates are relative to --out / --meta-dir / --cdn)
--pack-path     pack/<hash>.bin
--manifest-path manifest/<hash>.bin
--patch-path    patch/<hash>.bin
--release-path  release/<channel>/release_v<version>.json
--md5-path      md5/<channel>/manifest_v<version>.md5.zst
```

- **Placeholders and default padding**
  - `<hash>`: the content hash (32 lowercase hex characters, first 16 bytes of BLAKE3).
    **`pack-path`, `manifest-path` and `patch-path` must use `<hash>` and nothing else** — no
    `<version>`, no `<channel>`, no width suffix. The directory prefix, separators and extension are free.
  - `<version>`: at least 4 digits (`0100`; values wider than 4 print as they are, e.g. `261029`).
    Required in `release-path` and `md5-path`.
  - `<channel>`: optional channel name (`[A-Za-z0-9._-]`, neither `.` nor `..`), allowed in
    `release-path` and `md5-path`. When `--channel` is omitted, a standalone `<channel>`
    directory segment collapses cleanly (e.g. `release/<channel>/release_v<version>.json` ->
    `release/release_v<version>.json`). Templates that omit `<channel>` never have a channel forcibly
    inserted.
- **Custom padding**: `<version:N>` with `N` in `0..16`; `<version:0>` means no padding.
- **Constraints**: every template must be a safe relative path (no absolute paths, no `.` / `..`,
  no empty segments), the five must not collide, and a repeated placeholder must resolve to the same
  value and round-trip exactly.

`--max-pack-size <bytes>` sets the sealing threshold, defaulting to `CASVFS_CDN_SEAL_VOLUME_BYTES`
(256 MiB). `0` disables volumes entirely: everything goes into one unsealed volume that is rewritten
on every release. A single chunk larger than the threshold may occupy a sealed volume by itself.

**`release_vNNNN.json` — the client's entry point**

Two kinds of reader want different things from it:

- **Clients** answer three questions: which manifest to fetch (`manifest.blake3`, first 32 hex
  characters, run through the `manifest-path` template), how to get from where they are
  (`patches[].blake3` / `rollup_patches[].blake3` through `patch-path`), and what the result should
  be. Data volumes are requested from the engine as ranges, and the client renders their URLs from
  `pack-path` itself.
- **Operations / CI** take the `Upload Files` list `pack` prints as the exact set of objects this
  run produced (no `find` needed), and use `release_v*.json` as the only root for `retain`.

```json
{
  "version": 103,
  "manifest": { "bytes": 28823100, "blake3": "a1b2..." },
  "content_hash": "d4e5...",
  "patches": [
    { "from": 100, "to": 101, "patch_id": 1, "bytes": 42180,  "blake3": "778899..." },
    { "from": 101, "to": 102, "patch_id": 1, "bytes": 18920,  "blake3": "aabbcc..." },
    { "from": 102, "to": 103, "patch_id": 1, "bytes": 31040,  "blake3": "ddeeff..." }
  ],
  "rollup_patches": [
    { "from": 100, "to": 103, "patch_id": 1, "bytes": 62400,  "blake3": "1122aa...", "sealed": false }
  ],
  "patch_anchor": 100,
  "retained_versions": [100, 101, 102]
}
```

A host reads this file to answer one question - do I need to update, and by which route - and it
carries exactly what that answer needs. Pack statistics, the upload list and a publish timestamp are
deliberately absent; they belong to the build log, not to a file every client downloads.

`patches` is a **guaranteed-contiguous** tail chain: each entry's `to` equals the next entry's
`from`, and the last one ends at `version`. When a release in between used `--no-patch`, the chain is
**truncated** rather than left with a hole, so a client can apply it blindly in order.

**`patch_anchor` and `retained_versions` are packer state**, the only two such fields left:

| Field | Meaning | Why it is not derivable |
|---|---|---|
| `patch_anchor` | where the roll-up accumulator starts | survives versions that emit no roll-up at all, where `rollup_patches` is empty |
| `retained_versions` | which historical manifests to load for chunk reuse | deriving it means scanning `release/` and loading every manifest beside the current one |

Neither is a client contract: a client looks its own version up in `patches[].from` and falls back
to downloading the whole manifest when it is not there.

`retained_versions` is emitted for every release, empty for a base - a reader should never have to
test for the key's presence.

A pack is deterministic by construction: the index carries no timestamp, so the same inputs produce
the same bytes on every run. There is no `--published-at` to pin.

**Verifying a downloaded manifest or patch**

`manifest.blake3` and `patches[].blake3` can be recomputed with `casvfs_blake3()`; there is no need
to implement BLAKE3 yourself:

```c
uint8_t want[32] = { /* manifest.blake3 from the release JSON */ };
uint8_t got[32];
if (casvfs_blake3(bytes, len, got) != CASVFS_OK || memcmp(want, got, 32) != 0) {
    /* corrupted in transit, or substituted */
}
```

Same algorithm, same lowercase hex. Comparing lengths alone is not enough: a file of the right size
with different content passes a length check.

**`--no-patch` and `--patch-id`**

By default each pack writes a content-addressed patch `patch/<32hex>.bin` (`patch_id` defaults to 1)
for the release immediately before it, so an out-of-date client downloads a small delta instead of a
whole manifest, and records its hash in `release_vNNNN.json` under `patches[]`.

```bash
# No patch this time (clients will download the full manifest)
casvfs_cli pack ... --no-patch

# Pin the patch_id written into the PatchManifest header (default 1)
casvfs_cli pack ... --patch-id 7
```

When nothing changed at all (the two manifests are byte-identical) no patch is produced: a
zero-change patch would only make clients download bytes for nothing. `pack` builds the `patches[]`
chain from the previous `release_v<prev>.json` alone and never scans `patch/`; unreferenced patches
in that directory are left to `retain --apply`.

**Selecting a parent and rebuilding a leaf**

By default, `pack` follows the channel's highest version and its retained ancestors and rejects
lower versions. For a branch or hotfix, pass `--prev-version P` with an existing parent in this
channel and `0 < P < --version`. For example, with v100 and v110 published, use
`--version 105 --prev-version 100` to branch from v100.

Replacing any existing version requires `--reuse-same-version` and a leaf in the release graph.
A dependent release or a corrupt release index in this channel blocks the build even with an
explicit parent.

Because `pack/`, `manifest/` and `patch/` are all content-addressed `<32hex>.bin`, re-packing the
newest version with `--reuse-same-version` **never overwrites or deletes** the previous build's CDN
objects. Only `release_vNNNN.json` (plus `md5/manifest_vNNNN.md5.zst`) is
atomically replaced to point at the latest attempt. `auto_patch`, `base_version` and
`retained_versions` always **exclude the version itself**, so a release never descends from
itself.

```bash
# Development: hold v100 and re-pack as you edit
casvfs_cli pack @./deploy/v100.args --reuse-same-version
# Before shipping, or periodically: reclaim what nothing references
casvfs_cli retain --cdn ./cdn --meta-dir ./meta --apply --verify-hash
```

**Repeatable `--in <dir>` directory overlay**

Pass `--in <dir>` multiple times (or repeat the flag in an @args file) to merge several trees
into one deterministic virtual filesystem. Directories are scanned in order; when the same virtual
path appears in multiple `--in` directories, **later directories override earlier ones** (and the
summary prints `Overridden Files` when non-zero).

**Multi-channel shared CAS pool (`--channel <name>`)**

Multiple platforms or release tracks can share a single `--out ./cdn` object pool by passing
`--channel <name>` (valid characters: `[A-Za-z0-9._-]`, neither `.` nor `..`; omit for the default
root channel):

- **Shared object pools** (`pack/`, `manifest/`, `patch/`) are content-addressed and globally shared
  across all channels without path changes.
- **Channel-isolated version records** (`release-path`, `md5-path`) substitute the `<channel>`
  placeholder in the template (built-in defaults already include `<channel>`:
  `release/<channel>/release_v<version>.json`, `md5/<channel>/manifest_v<version>.md5.zst`).
  Omitting `--channel` collapses the standalone `<channel>` directory segment; templates without
  `<channel>` are left untouched without forced channel insertion.
- **Cross-channel zero-copy deduplication**: `pack` automatically discovers the latest live release
  of every *other* channel under `--meta-dir` / `--out`, verifies each `manifest_blake3`, and indexes
  its plaintext `download_plan` headers into a read-only dedup pool (no keys from other channels
  required). Any matching chunk is referenced directly in the existing `pack/<32hex>.bin` with zero
  bytes written and zero duplicate entries in `upload_files`. Other channels never affect this
  channel's version numbers, `base_version`, patches, roll-ups, or carry-over state.

```bash
# Multi-platform workflow sharing one CDN pool
casvfs_cli pack --channel android --in ./build/common --in ./build/android \
                --out ./cdn --meta-dir ./meta --version 100 --salt "$SALT" --key "0:$PUB"
casvfs_cli pack --channel ios     --in ./build/common --in ./build/ios \
                --out ./cdn --meta-dir ./meta --version 100 --salt "$SALT" --key "0:$PUB"
# Verify / plan / sync / activate accept --channel when resolving bare versions:
casvfs_cli verify --cdn ./cdn --meta-dir ./meta --channel ios --manifest 100
```

**Shipping in tag-scoped pieces**

```bash
# Put chapters 1-3 and the core assets into this release only
casvfs_cli pack --in ./assets --out ./cdn --version 261204 \
                --tags core --tag-prefix chapter_1 --tag-prefix chapter_2 --tag-prefix chapter_3 \
                --salt <64hex> --key 0:<hex>
```

`--file-list` is a strict allow-list that replaces the recursive scan: one relative path per line.
It is the only way to pack a few specific files out of a tree without dragging build junk in.

**Optional digests**: a line may end with `@<md5>`, the digest the game packager recorded for that
file.

```
ab/ui/lobby.ab = core @aabcf4bf0dc1484b69137c949f82fa6b
```

On incremental builds (when this channel has a previous release), a matching digest means `pack`
**does not read the file at all** — chunking, compression and encryption are all skipped and the
entry is carried over from the previous manifest. An unchanged file costs one stat instead of a full
read.

Those digests come from the sidecar `pack` itself writes into `--meta-dir` (default `--out`), at the
path the `md5-path` template names:

```
cdn/manifest/<32hex>.bin             content-addressed manifest (uploaded to the CDN)
meta/md5/manifest_v0200.md5.zst      zstd-compressed digest sidecar; one "md5<TAB>path" per line
```

A missing sidecar, a mismatched digest, a file absent from the previous release, or a transform
plugin that changed content without the caller declaring it unchanged
(`assume-transform-unchanged`) — any of these falls back to the normal path: read, chunk, compare.
**The digest is only an accelerator; deleting it costs speed, not correctness.**

`build/gen_tag_filelist.py` writes those digests from `packagelist.txt`:

```bash
python3 build/gen_tag_filelist.py -i packagelist.txt -o tag.txt --exclude-tags dynamic,download
# every manifest-eligible file gets an @md5; download-list entries keep none
```

On-demand (download-list) files have a size but no digest, so they always take the full path — which
is exactly the set whose content people edit without touching the packagelist.

**`--tags` / `--tag-prefix` / `--exclude-tags` require `--file-list`.** Tags come from the
`<path> = tag,tag` entries in that list; without one, every file falls into the default tag and there
is nothing to select on, so the CLI refuses rather than packing something the filter never applied
to.

```bash
# deploy/files_v201.txt
ab/scene_01.ab = core
ab/scene_02.ab = core,chapter_2
hd/tex/hero.ab = hd
```

Three selectors work on that table: `--tags` and `--tag-prefix` union, `--exclude-tags` subtracts.
A file with no tag lands in `core`, so "unclassified" never means "never downloaded".

#### Standalone packs and publishing defaults

Regular `pack` still handles release indexes, patches, versions, dependencies and salt changes. `--pack-only` builds a manifest and any new volumes directly. It skips release discovery, publishing checks, release indexes, patches and digest sidecars. Manage uploads and retention separately. `retain` cannot discover standalone manifests through a release index.

```bash
casvfs_cli pack --pack-only --in ./assets --out ./objects --version 101 \
    --reuse-manifest ./base.bin --prev-pack-dir ./cdn --key 0:env:BASE_KEY --salt env:SALT
```

Repeat `--reuse-manifest` to supply history in order, with the baseline last. Reused volumes are not copied into the output directory. Repeat `--pool-manifest` to supply shared chunk pools. The pool only reuses volumes already present under `--out` with the expected size. `--prev-pack-dir` does not change the pool lookup location.

To carry only locked envelopes, use an empty input directory and `--carry-locked`. Encrypted mode still needs `--salt`. Only new input files need keys in this mode.

To skip reading unchanged files, supply a baseline, `--previous-digests` and `--source-digests`. Use one digest, a tab and a unique virtual path per line. MD5 entries from `--file-list` can also supply current digests. Only use trusted digests because equal values can cause reuse of old content.

| Option | Regular release | `--pack-only` |
|---|---|---|
| `--default-tag T` or `--no-default-tag` | `core` | Untagged |
| `--key-order legacy\|numeric\|input` or comma-separated key IDs | `legacy`, key 0 last | `input`, no key reordering |
| `--carry-locked all\|none` or comma-separated key IDs | Carry all locked envelopes | Carry none |
| `--append-to-tail true\|false` | Append to the tail | Disabled |
| `--compact-dead-ratio` | 0.40 | 0, no automatic compaction |
| `--allow-empty` | Reject empty directories | Allow empty directories |

### 3.2 `plan` — see what is still missing

```bash
casvfs_cli plan --store <dir> [--manifest <path|version> | --from-seed] [--cdn <dir>] [--meta-dir <dir>] [--verbose] [--json] \
                [--tag T...] [--file P...] [--locked-key-id N...] [--patch <path>...] \
                [--key id:64hex...]
```

Read-only. Prints the missing chunk count, the byte count, and the coalesced HTTP ranges.

**`--manifest` may be a bare version number** (`--manifest 261204`): the CLI reads
`release/release_v261204.json` from `--meta-dir` (falling back to `--cdn`), takes the first 32 hex
characters of `manifest.blake3`, and runs it through the `manifest-path` template to locate
`manifest/<32hex>.bin`. `sync`, `activate` and `verify` behave the same way. When that release index
does not exist, the error says it may have been taken down by `retain`.

**`--tag` / `--exclude-tag`**: two independent options, each repeatable, and **neither splits on
commas**.

```bash
--tag main --tag pet --exclude-tag starter
--tag=main --tag=pet --exclude-tag=starter   # same thing
```

The reason not to use "comma-separated values plus a `-` prefix" is that tag names are data: a comma
can be part of a name, and a name starting with `-` would be inexpressible. One value per option
leaves no room for either ambiguity.

Exclusion beats inclusion: a file tagged both `main` and `starter` is **not** selected by
`--tag main --exclude-tag starter`. A path named by `--file` is still selected — naming a file is
more precise than any tag list.

Only `--exclude-tag` without `--tag` means "everything this client can read, except these".

An empty value (`--tag=`, `--tag ""`) is an error rather than a silent skip.

The CLI packer assigns `core` to unclassified files by default, so `--exclude-tag core` drops them. Files packed through the library with an empty tag list do not match `core`.

**`--locked-key-id`**: pre-download an event that is not unlocked yet. A locked envelope has no
readable file table, so tags and paths cannot reach it; naming its `key_id` is the only way, and it
brings that envelope's whole `download_plan`.

Boundary semantics:

| Input | Behaviour |
|---|---|
| nothing (no selector at all) | the whole release |
| only `--locked-key-id 20101` | **only** 20101; public assets contribute zero bytes |
| `--tag core` + `--locked-key-id 20101` | core's chunks plus all of 20101, skipping `hd_tex` and other events |
| the key for 20101 is already held | filtered by tag instead — otherwise an unlocked envelope would keep pulling tags the host excluded |

### 3.3 `sync` — download and commit

```bash
casvfs_cli sync --store <dir> --cdn <dir> [--manifest <path|version> | --from-seed] [--patch <path>...] \
                [--key id:64hex...] [--tag T...] [--file P...] [--locked-key-id N...] \
                [--max-vol N] [--max-gap N] [--max-range N] [--delay ms] [--flush-bytes N] \
                [--activate | --mount-only | --persist-only | --activate-persist] [--prepare-seed]
```

By default, `sync --manifest` downloads chunks and updates the index. Add `--activate` to attempt activation after downloading.

**Prepare a read-only seed** in a separate step after `pack`. This example includes the files tagged `core`.

```bash
casvfs_cli sync --prepare-seed --store ./seed --cdn ./cdn --meta-dir ./meta \
    --manifest 100 --tag core --key 0:env:BASE_KEY
```

`--prepare-seed` uses `--store` as the output directory. After syncing, it atomically replaces the index with a full snapshot sorted by chunk ID, then activates the complete manifest. Filters select the downloaded content and preserve CDN FileIds. Omit filters to download everything. Repeat `--key` for multiple keys.

Use a dedicated staging directory. Rerunning the command resumes downloads and retains previous chunks. Start with an empty directory for an exact subset. This option cannot be combined with `--seed` or `--patch`. Ship `local_index.bin`, `vol_*.dat` and `current_manifest.bin` only after success. On failure, committed batches remain available for retry.

`--patch` is repeatable, and several patches **form one chain** on top of the mounted version:

```bash
casvfs_cli sync --store ./s --cdn ./cdn \
                --patch ./cdn/patch/<32hex_1>.bin \
                --patch ./cdn/patch/<32hex_2>.bin --key 0:<hex>
```

The value of a chain is that **only the tail's chunks are downloaded**: a file patch1 changed and
patch2 changed again is fetched at its v102 chunks, and a file patch1 added and patch2 deleted
downloads nothing at all. A broken chain (a `base_version` that does not meet) is refused with the
step it failed at.

Both `plan` and `sync` accept `--manifest` or `--from-seed` as the patch base. Omit the base to use the mounted version. By default `sync --patch` mounts the tip for this process only. The legacy `sync --manifest … --patch … --activate` invocation also downloads and persists the base so its files remain readable after restart.

For `plan`, `sync` and `activate`, `--select-none` clears all preceding selectors. Add selectors after it to build a new selection. An empty selection skips the readiness check in `activate`. `sync --flush-bytes N` sets the batch threshold, which defaults to 64 MiB. A successful run always commits the final batch.

`plan` and `sync` share storage options. Repeat `--external-path-glob` and `--external-tag-glob` to export matching files as **plaintext** under `ext/`. Quote the patterns to avoid shell expansion.

- `--storage auto` allows reuse of external files. Chunks exclusive to matching files may live only in those files.
- `--storage volume` ignores external rules and requires volume copies.
- `--storage both` requires at least one external rule and keeps matching files as well as volume copies. Use `gc --keep-volume-copies` to retain both during collection.

```bash
casvfs_cli sync --store ./s --cdn ./cdn --manifest 101 --key 0:env:BASE_KEY \
    --external-path-glob 'video/*' --storage both --activate-persist
```

`--delay` adds an artificial pause per range, for simulating a slow link locally and interrupting
mid-flight to watch crash recovery.

### 3.4 `activate` — mount

```bash
casvfs_cli activate --store <dir> [--manifest <path|version> | --from-seed] [--patch <path>...] \
                    [--mount-only | --persist-only | --activate-persist] [--allow-locked] \
                    [--tag T...] [--file P...] [--key id:64hex...]
```

By default, `activate` and `sync --activate` persist the base and overlay patches in this process. Both commands support the following mutually exclusive modes. For `sync` use the chosen mode in place of `--activate`.

- `--mount-only` mounts for this process and leaves the writable manifest unchanged.
- `--persist-only` writes the merged tip to `current_manifest.bin` for the next startup.
- `--activate-persist` writes the merged tip and mounts it immediately.

A nonempty target normally needs at least one unlockable shard. `--allow-locked` permits fully locked targets. Supplied keys still undergo authentication.

With `--tag` / `--file`, only the selected files are checked for readiness; with neither, all of
them. **The library does not inspect the store for you** — "ready to mount" is the host's call (run
`plan` until `missing_chunks == 0`, or drive it from `is_file_ready`). That is what makes "download
core, enter the game now" possible.

A file with missing chunks does not vanish: it opens by name and `read_at` returns an error rather
than zeros.

### 3.5 `make-patch` — derive a hotfix from two releases, keylessly

```bash
casvfs_cli make-patch --from <manifestA.bin> --to <manifestB.bin> \
                      [--out <dir>] [--patch <id>] [--max-shards N]
```

**No keys required.** It deserializes both `CMNF` fmt 13 manifests, compares the `ShardKey16`
identity of every shard across all `key_id`s, carries only the changed or added shards plus the
canonical `target_pack_table`, and writes a content-addressed `CPAT` fmt 4 `patch/<32hex>.bin`
(`--patch` defaults to `1`). There are no plaintext tombstones, and both `base_manifest_blake3` and
`target_manifest_blake3` are recorded so the merge can verify byte identity. The build and merge
algorithms are described in `docs/casvfs_patch_design.md`.

### 3.6 `dump` — extract plaintext

```bash
casvfs_cli dump --store <dir> (--file <virtual path> | --file-id <id>) --out <path|-> [--key id:64hex...]
```

The output argument is required. Use `--out -` for raw bytes on stdout. For a pathless
manifest, specify the mounted version's `--file-id`.

### 3.7 `ls` — list readable files

```bash
casvfs_cli ls --store <dir> [--tag T] [--status] [--key id:64hex...]
```

By default, `ls` lists readable files in the mounted version. `ls --details` shows file IDs, key IDs, sizes, tags and available paths. `ls --manifest ./base.bin --key 0:env:BASE_KEY` lists an offline target without a store. `--status` requires a local store.

Both `ls` and `dump` accept `--manifest` or `--from-seed` and repeated `--patch` options to preview a target without replacing the writable manifest. `dump` reads locally available data only.

### 3.8 `gc` — reclaim the local store

```bash
casvfs_cli gc --store <dir> [--threshold 0.35] [--max-volumes 3] \
              [--tag T...] [--file P...] [--keep-manifest <path>...] [--key id:hex...]
```

Mark-sweep-compact. What stays alive:

| Object | Rule |
|---|---|
| files in the mounted version matching the filter | live |
| locked envelopes | All by default, independently selectable by key ID |
| envelopes that failed authentication | live wholesale, that envelope only, nothing else follows it |
| chunks referenced by an open file handle | live |
| the base release of an applied patch | live (it must still serve after a restart) |
| manifests named by `--keep-manifest` | live wholesale (pre-downloaded, unmounted, kept for rollback) |

`--no-files` selects no readable files. Repeat `--locked-key-id N` to retain only specific locked envelopes, or use `--no-locked-keys` to select none. These choices are independent. Protections such as `--keep-manifest` still apply. `--keep-seed-copies` retains live writable duplicates of seed data. `--keep-volume-copies` retains live volume copies of external data. Unreferenced copies remain collectible.

`--threshold` is the dead-chunk ratio at which a volume is compacted; `--max-volumes` caps how many
are compacted per run.

#### `scrub`

```bash
casvfs_cli scrub --store <dir> [--seed-dir <dir>] [--key id:secret] [--json]
```

End active updates first. The scan keeps healthy frames, evicts bad chunks from the writable
index and truncates only unrecoverable tails. The seed stays read-only. Supply keys to check
external copies of unlocked files. Damaged copies and copies missing verification metadata may
be removed. Release busy handles and retry a failed scan, then use `plan` and `sync` to restore
missing data.

### 3.9 `retain` — deterministic CDN collection (Mark → Verify → Sweep)

```bash
casvfs_cli retain --cdn <dir> [--meta-dir <dir>] [--apply] [--verify-hash] [--json] [--verbose]
```

`retain` collects the CDN and `gc` collects a client store; they are not aliases. Treating
`gc --apply` as CDN collection would read it as the wrong tool, so the dispatch heuristic is gone.

Every existing `release/release_vNNNN.json` and `release/<channel>/release_vNNNN.json` under
`--meta-dir` (default `--cdn`) across **all channels** forms the joint **Multi-Root GC set**
(`--channel` is intentionally rejected on `retain` so a single-channel sweep can never delete a
shared `pack/` still referenced by another channel). The three phases are strict, and **no file
mtime and no system clock is consulted** — the same directory yields the same verdict every time:

1. **Mark (Multi-Root, two tiers)** — parse every `release/release_vNNNN.json` and
   `release/<channel>/release_vNNNN.json` (a corrupt JSON in any channel, a version conflict, or an
   empty root set aborts immediately):
   - mark that channel version's `manifest/<hash>.bin` (`CMNF` fmt 13)
     and `md5/[<ch>/]manifest_vNNNN.md5.zst`;
   - mark every `patch/<hash>.bin` (`CPAT` fmt 4) named by `patches[]` and `rollup_patches[]`;
   - deserialize those manifests and patches and mark every `pack/<hash>.bin` referenced by
     `m.pack_table` and `pm.target_pack_table`.
2. **Verify** — every marked object must exist with a matching size (`pack` against `byte_size`,
   `manifest` / `patch` against their declared byte counts). With `--verify-hash`, every marked
   `manifest`, `patch` and `pack` is re-hashed streaming: the first two against their full 32-byte
   digest, `pack` against the 16 bytes encoded in its filename. **A missing, truncated or
   hash-mismatched live object returns non-zero and deletes nothing.**
3. **Sweep** — scan only files under `pack/`, `manifest/`, `patch/` and
   `md5/[<ch>/]` that match their template and are not marked (`release/` and non-template files are
   never touched). Shared packs still referenced by any live channel are preserved. Dry-run by
   default; `--apply` performs the deletions.

**Retiring an old release**:

```bash
# 1. Remove the entry points that no longer need serving (the only GC roots)
rm ./meta/release/release_v0100.json ./meta/release/release_v0101.json

# 2. Dry-run to see what would go (--json for scripts, --verbose to explain each verdict)
casvfs_cli retain --cdn ./cdn --meta-dir ./meta --verbose
casvfs_cli retain --cdn ./cdn --meta-dir ./meta --json

# 3. Delete, ideally verifying everything that stays (--verify-hash)
casvfs_cli retain --cdn ./cdn --meta-dir ./meta --apply --verify-hash
```

`--json` gives each `deletable_files[]` entry a `path`, `bytes` and `scope`:

| `scope` | Location | Safe to send to object storage |
|---|---|---|
| `cdn` | `pack/`, `manifest/`, `patch/` under `--cdn` | yes |
| `meta` | `md5/` under `--meta-dir` | usually not — these are build-machine metadata |

When `--meta-dir` and `--cdn` are separated (metadata local, only `--cdn` synced to OSS/S3), a CI
script must filter on `scope == "cdn"`, or it will send `md5/manifest_vNNNN.md5.zst`-style paths to
the bucket as well.

`deletable_bytes` is the pending total; `reclaimed_bytes` is always 0 in dry-run and the bytes
actually deleted under `--apply`.

### 3.10 `verify` — check CDN completeness

```bash
casvfs_cli verify --manifest <path|version> [--cdn <dir>] [--meta-dir <dir>] [--channel <name>]
```

For every `(pack_hash, remote_offset, comp_len)` in the manifest, checks that the content-addressed
volume `pack/<32hex>.bin` exists and is long enough to cover the range.

### 3.11 `inspect` — look at one manifest

```bash
casvfs_cli inspect --manifest <path> [--key id:hex...]
```

Prints the version, the format version, the state of each envelope (`[UNLOCKED]` /
`[LOCKED: no key]` / `[LOCKED: key present but the envelope does not open]`) and the files it could
decrypt.

### 3.12 `rebuild-index` — rebuild the index from the volumes

```bash
casvfs_cli rebuild-index --store <dir>
```

Scans each `vol_XXXX.dat`'s 44-byte frame headers and rebuilds `local_index.bin`. Every chunk is
cross-checked by BLAKE3(ciphertext) against the `chunk_id` in its header — CRC32 does not cover that
field, so relying on it alone would let mis-associated chunks into the index.

Once the writable index has 16,384 entries, ordinary commits append CRC32-protected deltas
to the v1 snapshot and checkpoint every 128 batches. Each batch syncs its volumes before the index.
Startup verifies new tail frames and truncates incomplete ones. An invalid prefix or a missing
or shortened volume triggers a full scan. An uncertain index sync blocks writes, GC and index
unloading until repair succeeds.

This command always writes a complete v1 snapshot. Run it on the writable staging directory
before shipping a read-only seed to older clients. Older clients reject seeds with deltas and
may rescan all volumes when opening a writable store containing deltas.

### 3.13 `diff-dedup` — measure reuse between two releases

```bash
casvfs_cli diff-dedup --old <dir> --new <dir> [--min N] [--avg N] [--max N]
```

Chunk-level reuse only; it produces no artifacts. Use it before a release to judge how many bytes
clients will really have to download.

### 3.14 `genkey` — derive a key

```bash
casvfs_cli genkey <label>
```

Derives 32 bytes of hex from the label through BLAKE3. Deterministic, which is convenient for tests
and local reproduction; production keys belong to a CSPRNG.

---

## 4. Typical flows

### How a client turns `release_vNNNN.json` into a route

This is host policy, not library behaviour, and it is the part most integrators write twice. The
shape that works:

```
route(current, release) -> Plan
    if current == release.version:
        return NothingToDo                       // casvfs_mounted_version(), O(1)

    // 1. Cheapest check first: does the mounted view already hash to the published content?
    //    This catches a rebuilt-but-identical release and a half-applied update.
    if casvfs_current_content_hash() == release.content_hash:
        return NothingToDo

    // 2. Collect candidate routes. A roll-up is a single hop from an older anchor; the linear
    //    chain is one hop per version. Both are already content-addressed in the release index,
    //    so pricing them costs nothing but a size sum.
    chain  = contiguous_suffix(release.patches, ending_at = release.version)
    rollup = release.rollup_patches where from <= current < to

    // 3. Pick the cheapest route whose *first* step starts at current.
    //    A route is only usable if it begins where the client actually is - otherwise the
    //    patches cannot be applied at all, no matter how small they are.
    best = argmin(total_bytes) over { rollup_steps(current) } + { chain_steps(current) }
    if best is empty:
        return FullManifest                      // no route: download the whole manifest

    // 4. The ceiling: a route costing more than the manifest is a slower download, not a
    //    smaller one. The packer applies the same rule when it decides whether to publish a
    //    roll-up, so this should rarely trigger - keep it anyway, releases can be hand-made.
    if best.total_bytes >= release.manifest.bytes:
        return FullManifest

    return PatchRoute(best)

apply(route):
    // Never trust the transport. Verify before the library ever sees the bytes.
    fetched_manifest = http_get(release.manifest.blake3 -> manifest/<32hex>.bin)
    assert blake3(fetched_manifest) == release.manifest.blake3

    for step in route.steps:
        bytes = http_get(patch_path(step.blake3))
        assert blake3(bytes) == step.blake3           // casvfs_blake3(), not your own BLAKE3
        assert step.from == target.tip_version()      // the chain must be contiguous
        casvfs_target_add_patch(target, bytes, len)   // refuses a broken chain and says why

    plan_ranges(target)      // casvfs_plan_build: only the tail's chunks are priced
    fetch_and_commit(...)
    casvfs_activate_target_persist(target)            // keyless merge, persisted atomically
    assert casvfs_mounted_version() == release.version
```

Three details that are easy to get wrong:

- **Verify with `casvfs_blake3()`**, not a second BLAKE3 implementation. `release.manifest.blake3`
  and `patches[].blake3` are exactly that function's output.
- **Anti-rollback is yours.** `activate_target_persist` deliberately does not refuse a lower
  version, so an emergency rollback works. If you want to forbid it, compare against a persisted
  high-water mark *before* activating - the library will not do it for you.
- **`begin_update_session` / `end_update_session` must pair.** A leaked session keeps the chunk
  index resident and makes `casvfs_run_gc` return `CASVFS_ERR_BUSY` forever.

### First release

```bash
casvfs_cli genkey prod-main            # gives you the salt and key0
casvfs_cli pack --in ./assets_v1 --out ./cdn --meta-dir ./meta --version 261204 \
                --salt <64hex> --key 0:<64hex>
casvfs_cli verify --manifest 261204 --cdn ./cdn --meta-dir ./meta
```

### Client's first install

```bash
casvfs_cli plan     --store ./s --manifest 261204 --cdn ./cdn --meta-dir ./meta
casvfs_cli sync     --store ./s --cdn ./cdn --meta-dir ./meta --manifest 261204 --key 0:<hex>
casvfs_cli plan     --store ./s --manifest 261204 --cdn ./cdn --meta-dir ./meta   # missing_chunks == 0
casvfs_cli activate --store ./s --manifest 261204 --cdn ./cdn --meta-dir ./meta --key 0:<hex>
```

### Core assets now, the rest while playing

```bash
casvfs_cli sync     --store ./s --cdn ./cdn --meta-dir ./meta --manifest 261204 --tag core --key 0:<hex>
casvfs_cli activate --store ./s --cdn ./cdn --meta-dir ./meta --manifest 261204 --tag core --key 0:<hex>
# Later, on demand:
casvfs_cli sync     --store ./s --cdn ./cdn --meta-dir ./meta --manifest 261204 --tag chapter_2 --key 0:<hex>
```

### Pre-download an event that is not live yet

```bash
casvfs_cli plan --store ./s --cdn ./cdn --meta-dir ./meta --manifest 261204 --locked-key-id 20101 --verbose
casvfs_cli sync --store ./s --cdn ./cdn --meta-dir ./meta --manifest 261204 --locked-key-id 20101 --key 0:<hex>
# No key for 20101 is needed: the chunks are ciphertext and the client could not read them anyway
# When the event opens, hand over the 20101 key and the files read immediately
```

### Hotfix

```bash
casvfs_cli make-patch --from ./cdn/manifest/<hash_v100>.bin --to ./cdn/manifest/<hash_v101>.bin \
                      --out ./cdn --patch 1
casvfs_cli sync --store ./s --cdn ./cdn \
                --patch ./cdn/patch/<32hex>.bin --key 0:<hex>
# The patch takes effect without activate
casvfs_cli gc   --store ./s --threshold 0.35 --max-volumes 3 --keep-manifest ./cdn/manifest/<hash_v101>.bin
```

### Collection

```bash
# CDN side: remove expired release_vNNNN.json files, dry-run, then --apply
casvfs_cli retain --cdn ./cdn --meta-dir ./meta --verbose
casvfs_cli retain --cdn ./cdn --meta-dir ./meta --apply --verify-hash
# Client side: keep core only
casvfs_cli gc     --store ./s --tag core
```

---

## 5. Read-only seed layer (`--seed`)

A store installer can ship a read-only store (say a 2 GB directory prebuilt with `sync --tag
starter`) that mounts **underneath** the writable one. `plan`, `sync`, `activate`, `gc`, `scrub`, `ls` and `dump` all
accept `--seed <dir>`.

```bash
casvfs_cli plan --store ./storage --seed ./seed_store --manifest 100 --cdn ./cdn --meta-dir ./meta
```

Chunks already in the seed are read in place. Choose the manifest with `--seed-policy`.

- `auto` is the CLI default. It prefers the seed when the writable manifest is absent, the seed is newer or an existing binding points to a different seed. Queries preview the choice. When replacing an existing writable manifest, `sync`, `gc` and `scrub` persist it.
- `writable` follows the library default and falls back to the seed only if the writable manifest is missing.
- `chunks` uses seed data without automatically mounting its manifest.

Use `ls --store ./s --seed ./seed --seed-status` to inspect the version and binding before automatic adoption. With any policy, `--from-seed` explicitly selects the seed in place of `--manifest`. To install and mount it after checking readiness, run

```bash
casvfs_cli activate --store ./s --seed ./seed --from-seed --activate-persist --key 0:env:BASE_KEY
```

**The seed directory is read-only.** No path writes, truncates, renames or deletes anything in it.
A missing or corrupt `local_index.bin`, or a `vol_XXXX.dat` it references being absent or truncated,
fails `init()` rather than being ignored — otherwise the client would silently re-download the entire
seed.

`gc` scans the writable layer and reclaims duplicate seed chunks by default.
Set `--keep-seed-copies` to retain writable copies of live seed chunks and external files.
Unreferenced copies remain eligible for collection.

## 6. Release operations

**Every CDN object is immutable; `release_vNNNN.json` is the only publishing and collection entry
point.**

Each `pack` appends new `<32hex>.bin` objects and prints them as an `Upload Files` list:

- **The upload order is deliberate**: the list holds only the immutable objects this run wrote
  (`pack/`, `manifest/`, `patch/`) and **not** `release_vNNNN.json` itself. Upload every listed
  object first, then upload `release_vNNNN.json` last — the other order lets a client discover the
  new version entry point before the objects it names exist.
- No old object is overwritten, so there is no old/new concurrent-read conflict.
- Clients always read `manifest.blake3` / `patches[].blake3` / `rollup_patches[].blake3` from
  `release_v<latest>.json` and verify them with `casvfs_blake3()`.
- Retiring a version is: delete its `release_vNNNN.json`, then run
  `casvfs_cli retain --cdn ./cdn --meta-dir ./meta --apply --verify-hash` to deterministically
  reclaim the `pack/`, `manifest/`, `patch/` and `md5/` objects nothing references.

**`verify` moves "pack is missing" forward to release time.** `verify --manifest <version|path>
--cdn <dir> [--meta-dir <dir>]` checks every volume's existence and range coverage; a non-zero exit
is the 404 a client would hit.

**Change the salt and everything resets.** `chunk_id` and `enc_key` both derive from the salt, and
all incremental dedup benefit rests on it staying fixed. Rotating the salt opens a new content line
and must be handled when no client is deployed. `--allow-salt-change` exists, but do not use it in a
normal release.
