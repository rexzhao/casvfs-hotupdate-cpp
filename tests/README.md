# Regression tests

Native tests (CMake 3.16+, C++17):

```sh
cmake -S . -B build/tests -DCMAKE_BUILD_TYPE=Debug
cmake --build build/tests --parallel
ctest --test-dir build/tests --output-on-failure
```

`casvfs_unit_and_e2e` includes multi-volume compaction, concurrent GC/commits,
concurrent reads during relocation, old open-file snapshots, and recovery from
partial/unindexed frames with a valid old index. On Windows it also exercises
atomic replacement under transient and persistent file-sharing contention.

On Linux, `casvfs_posix_durability` additionally wraps `fsync` and `rename` at
link time. It checks the persistence order and injects EINTR/EIO failures:

1. Persist each newly created directory entry before creating its children;
   do not require read access to unrelated, already-existing sandbox ancestors.
2. Fsync volume data and its parent directory before publishing the index.
3. Fsync the index temporary file, rename it, then fsync its parent directory.
4. Only after successful index persistence may GC remove an old volume.
5. Persist rollback/current/pending manifests using the same durable replacement.

A directory-sync failure after rename is an unsuccessful durability commit even
though the replacement may already be visible. After a failed current/pending
manifest replacement, VFS GC conservatively skips collection until the engine is
reopened and disk metadata is reloaded. These syscall tests are not a substitute for real power-loss testing on each supported filesystem/device.

`make test` builds and runs both suites on Linux (the `--wrap` linker options are
gated on `uname -s`); on other platforms it runs `casvfs_tests` only.

`test_manifest_v3_wire_format` pins the manifest v3 layout: a `ChunkRef` costs
exactly 41 bytes on the wire (`kChunkRefWireBytes`) plus one shared tag table per
envelope, `chunk_id`/`comp_len`/`raw_offset` are rehydrated from the download plan and
must add up to `raw_size`, identical input packs byte-identical manifests, and an
out-of-range `plan_index`, forged `plain_raw_len`, a mismatched `expected_aad`, an
undersized ciphertext blob and an older (`fmt_ver` 1 or 2) manifest are all rejected.

Step 2 adds three suites:

* `test_tag_whitelist_packing` — a whitelist plus a tag callback decide what is packed;
  unlisted files stay out, tags are sorted/de-duplicated, a resolver that returns false
  drops the file, and a duplicate / missing / escaping whitelist entry fails the run.
* `test_tag_filtered_sync_and_readiness` — core-only sync then `activate` succeeds while
  the unsubscribed file stays missing; `is_file_ready` / `file_missing_bytes` /
  `file_tags` / `list_files_by_tag` agree with the data; a single-file on-demand fill
  completes without switching versions.
* `test_subscription_gc` — unsubscribe + GC reclaims the tag's exclusive chunks, an open
  handle keeps them alive until released, pins outrank an unsubscribe, the record
  survives a restart, and a corrupted `subscriptions.bin` fails `init()` until removed.

Managed read-bounds tests (no Unity/native plugin needed):

```sh
dotnet run --project tests/unity/CasChunkStream.Tests.csproj -c Release
```

See [unity/README.md](unity/README.md) for requirements and coverage.
