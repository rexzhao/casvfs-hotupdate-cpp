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

`test_manifest_wire_format_holds_its_stated_sizes` pins the CMNF fmt 13 layout: a
`ChunkRef` costs exactly 9 bytes on the wire (`kChunkRefWireBytes` = `plan_pos` 4 +
`raw_len` 4 + `flags` 1), `chunk_id` / `comp_len` are rehydrated from the download plan and
must add up to `raw_size`, identical input packs byte-identical manifests, and an
out-of-range `plan_index`, a forged `plain_raw_len`, a mismatched AAD, an undersized
ciphertext blob and a superseded `fmt_ver` are all rejected.

The tag suites:

* `test_tag_whitelist_packing` — a whitelist plus a tag callback decide what is
  packed; unlisted files stay out, tags are sorted and de-duplicated, a resolver that
  returns false drops the file, and a duplicate / missing / escaping whitelist entry
  fails the run.
* `test_tag_filtered_sync_and_readiness` — core-only sync then `activate` succeeds
  while the unsubscribed file stays missing; `is_file_ready` / `file_missing_bytes` /
  `file_tags` / `list_files_by_tag` agree with the data; a single-file on-demand fill
  completes without switching versions.
* `test_gc_trims_unsubscribed_content_next_to_a_locked_envelope` — GC reclaims a tag's exclusive chunks, an open
  handle keeps them alive until released, and pins outrank a later release. There is no
  `subscriptions.bin` any more: the tag table lives inside the manifest.

## The Unity example sources

`examples/unity_csharp/` is not compiled by any C++ target, and a broken P/Invoke declaration is
invisible until something calls it: an `[DllImport]` left on a method that was given a body
(CS0601), a private `extern` whose managed name is not the exported symbol
(`EntryPointNotFoundException` at the first call), or a wrapper bound to `Lib` instead of
`LibResolved` so the iOS `__Internal` branch never applies. Three of those shipped together once.

```sh
make cs-check
```

Two passes:

* A static one that always runs and always has to pass. It reads the sources and
  `include/casvfs/casvfs_c.h` and fails on exactly those three shapes.
* A real `netstandard2.0` compile when a usable .NET SDK is present
  (`tests/unity/CasVfsExamples.CompileCheck.csproj`). Compiler diagnostics (`error CSxxxx`) fail
  the check; an SDK that cannot start in the current shell is reported as a warning instead, since
  that says nothing about the sources.

It is not part of `all` or `test`: building the C++ library must not require .NET.
