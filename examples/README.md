# Examples

Two runnable starting points. Neither is part of the build or the test suite: they exist so a
first-time integrator can see a whole round trip before reading the header.

## `minimal_c/` — end to end in plain C

Reads a manifest the CLI produced, plans against an empty store, fetches every range out of the
local pack file (standing in for your HTTP layer), merges and persists, then reads a file back.

```bash
make all
cc -std=c11 -DCASVFS_STATIC -Iinclude examples/minimal_c/main.c \
   build/make/libcasvfs.a -lzstd -lstdc++ -lm -o /tmp/minimal

CLI=./build/make/casvfs_cli
SALT=$($CLI genkey Demo)
KEY=$($CLI genkey DemoKey)
$CLI pack --in ./assets --out /tmp/demo/cdn --meta-dir /tmp/demo/meta --version 100 \
          --salt "$SALT" --key "0:$KEY"

/tmp/minimal /tmp/demo/cdn /tmp/demo/store "$(ls /tmp/demo/cdn/manifest/*.bin)" "0:$KEY" ab/scene.ab
```

Expected output ends with the mounted version, the bytes read and a content hash.

The one function to replace is `fetch_range()`. A plan hands you a content hash, not a URL —
where volumes live is a directory convention shared between the packer and the host, so render the
same `pack-path` template you packed with. The default is `pack/<32hex>.bin`.

Watch for two things this example gets right and is easy to get wrong:

- `-DCASVFS_STATIC` when linking the static library on Windows, or the header declares the entry
  points `dllimport` and the link fails.
- `casvfs_read_at` returns the byte count, not a status code. `== 0` means a zero-length read.

## `unity_csharp/` — P/Invoke and a Stream

- `CasVfsNative.cs`: the declarations a client actually uses, plus UTF-8 marshalling that works on
  .NET Standard 2.0 (which has no `UnmanagedType.LPUTF8Str`) and `LastError()` plumbing.
- `CasVfsStream.cs`: a read-only `System.IO.Stream`, enough to hand a virtual file to
  `AssetBundle.LoadFromStream`.

Drop both next to your scripts and put the native library under `Assets/Plugins/<platform>/`:
`casvfs.dll` on Windows, `libcasvfs.so` per Android ABI, `casvfs.bundle` / `libcasvfs.dylib` on
Apple platforms. iOS and consoles need the static library linked in directly; the `__Internal`
branch in the declarations covers that.

Not compiled here — no .NET SDK in this repository's toolchain — but every declaration is checked
against `casvfs_c.h` for name and return type.

A minimal update loop looks like this:

```csharp
var engine = Native.casvfs_create(Native.Utf8(storeDir), 256UL << 20, (UIntPtr)(32UL << 20));
Native.ThrowIfFailed(Native.casvfs_add_key(engine, 0, publicKey32), "add_key");

var target = Native.casvfs_target_create(manifestBytes, (UIntPtr)manifestBytes.Length);
Native.casvfs_begin_update_session(engine);
try
{
    var plan = Native.casvfs_plan_create(engine, target);
    Native.casvfs_plan_build(plan, out var ranges, out _);
    for (ulong i = 0; i < ranges; i++)
    {
        Native.casvfs_plan_get_range(plan, (UIntPtr)i, out var hashPtr, out var start, out var end);
        var hash = Marshal.PtrToStringAnsi(hashPtr);            // 32 hex characters
        var bytes = await HttpClient.GetByteArrayAsync(
            $"{cdnRoot}/pack/{hash}.bin", start, end);          // your HTTP layer
        Native.ThrowIfFailed(
            Native.casvfs_plan_commit_range(engine, plan, (UIntPtr)i, bytes, (UIntPtr)bytes.Length),
            "commit_range");
    }
    Native.ThrowIfFailed(Native.casvfs_plan_flush(engine, plan), "flush");
    Native.casvfs_plan_destroy(plan);

    // Keyless merge of base + patches, persisted byte-identically to the CDN manifest.
    Native.ThrowIfFailed(Native.casvfs_activate_target_persist(engine, target), "activate");
}
finally
{
    Native.casvfs_end_update_session(engine);   // must pair with begin, even on failure
    Native.casvfs_target_destroy(target);
}
```

`casvfs_plan_destroy` writes anything still buffered, so call it before `end_update_session`.
