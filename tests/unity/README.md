# Managed stream bounds regression tests

Run with .NET SDK 9 or later from the repository root:

```sh
dotnet run --project tests/unity/CasChunkStream.Tests.csproj -c Release
```

This dependency-free console test compiles the actual Unity adapter and exercises
its read-argument validation with unchecked arithmetic, including overflowing
`offset + count`, empty buffers, and valid boundary ranges. It does not require a
native plugin or Unity installation, and does not replace Unity integration tests.
