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

`test_manifest_v2_wire_format` pins the manifest v2 layout: a `ChunkRef` costs
exactly 41 bytes on the wire (`kChunkRefWireBytes`), `chunk_id`/`comp_len`/`raw_offset`
are rehydrated from the download plan and must add up to `raw_size`, identical input
packs byte-identical manifests, and out-of-range `plan_index`, forged
`plain_raw_len`, a mismatched `expected_aad` and a v1 (`fmt_ver=1`) manifest are all
rejected.

Managed read-bounds tests (no Unity/native plugin needed):

```sh
dotnet run --project tests/unity/CasChunkStream.Tests.csproj -c Release
```

See [unity/README.md](unity/README.md) for requirements and coverage.
