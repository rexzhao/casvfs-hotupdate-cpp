# Managed stream bounds regression tests

Run with .NET SDK 9 or later from the repository root:

```sh
dotnet run --project tests/unity/CasChunkStream.Tests.csproj -c Release
```

This dependency-free console test compiles the actual Unity adapter and exercises
its read-argument validation with unchecked arithmetic, including overflowing
`offset + count`, empty buffers, and valid boundary ranges. It does not require a
native plugin or Unity installation, and does not replace Unity integration tests.

## Native integration test

The same executable also drives the real library through the adapter's own P/Invoke
surface, so struct layouts, UTF-8 marshaling and the three-pass range slicing are covered
without a Unity runtime:

```sh
# Windows (MSVC build)
CASVFS_CLI_BIN=build/msvc/Release/casvfs_cli.exe CASVFS_LIBRARY=build/msvc/Release/casvfs.dll dotnet run --project tests/unity/CasChunkStream.Tests.csproj -c Release

# Linux
CASVFS_CLI_BIN=build/make/casvfs_cli CASVFS_LIBRARY=build/make/libcasvfs.so dotnet run --project tests/unity/CasChunkStream.Tests.csproj -c Release
```

It packs a two-file fixture with the CLI (several ranges on purpose), then:

1. plans the ranges and checks every reported chunk belongs to the range that reports it,
2. fetches each range out of the pack and commits the chunks,
3. activates the manifest,
4. streams both files back through `CasChunkStream` and compares bytes, including a seek,
5. runs GC and checks the release is still readable.

Without `CASVFS_LIBRARY` the native half is skipped and only the bounds cases run, so the
project stays buildable on a machine with no native artifacts.

This is the check that catches a broken `PlanRanges` protocol: aliasing every range onto one
chunk buffer makes it fail with "a chunk lies outside the range that reports it", which no
C++ unit test can see.
