# Examples

Two runnable starting points. Neither is part of the build or the test suite: they exist so a
first-time integrator can see a whole round trip before reading the header.

## `minimal_c/` — end to end in plain C

Reads a manifest the CLI produced, plans against an empty store, fetches every range out of the
local pack file (standing in for your HTTP layer), merges and persists, then reads a file back.

```bash
make all
cc -std=c11 -DCASVFS_STATIC -Iinclude examples/minimal_c/main.c \
   build/make/libcasvfs.a -pthread -lstdc++ -lm -o /tmp/minimal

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

For `Native.CreateWithAndroidSeed` on Unity 2019.4 through 2022.1, also copy
[`CasVfsBridge.java`](unity_csharp/Plugins/Android/CasVfsBridge.java) to `Assets/Plugins/Android/`
as an Android-only plugin. Ship the matching `libcasvfs.so` for each ABI. If minification is enabled,
add `-keep class com.casvfs.unity.CasVfsBridge { *; }` to the project's ProGuard rules.
Unity 2022.2 and newer use `AndroidJNI.GetJavaVM()` directly. Both branches read
`Assets/StreamingAssets/seed` from the APK through the same asset manager.

On Windows with Unity 2019.4, Android Build Support and the bundled OpenJDK installed, run
`UNITY_2019_DATA='F:/unity/Unity2019/Data' sh scripts/cs_check.sh` from the repository root
using your editor's Data path. This compiles against the Editor, Android Mono and IL2CPP
assemblies and builds the Java plugin. Without this variable the Unity-specific checks are skipped.

For native consumers, `stream.Read(dst, count)` accepts a writable `IntPtr` and advances
`Position` by the number of bytes returned. `stream.ReadAt(fileOffset, dst, count)` leaves
`Position` unchanged. Both can return fewer bytes near EOF. Keep the destination valid for at
least `count` bytes until the call returns. The stream cannot check a raw pointer's capacity.

For `NativeArray<byte>`, also copy `CasVfsNativeArrayExtensions.cs` and enable **Allow unsafe code**
in its assembly. Complete any jobs using the array before the read. With `using CasVfs;` and a
`CasVfsStream` variable, the extension methods accept a destination offset and count in bytes.

```csharp
// buffer is an existing writable NativeArray<byte> of at least 4112 bytes.
int n = stream.Read(buffer, 16, 4096);
int headerBytes = stream.ReadAt(0, buffer, 0, 16);  // preserves Position
```

To check the bindings, run `make cs-check`. For runtime checks, include
`tests/unity/StreamReadTests.cs` in the test assembly and call
`CasVfs.Tests.StreamReadTests.Run(engine, path, expected)` with an open engine and the
original bytes of a mounted file of at least 16 bytes. Unity checks include the optional extension.

A minimal update loop looks like this (needs `using System.Net.Http;`,
`using System.Net.Http.Headers;` and `using System.Runtime.InteropServices;`):

```csharp
var engine = Native.casvfs_create_with_keys(Native.Utf8(storeDir), null, 256UL << 20,
    (UIntPtr)(32UL << 20), new Native.InitialKey { KeyId = 0, Key32 = publicKey32 });
if (engine == IntPtr.Zero) throw new InvalidOperationException(Native.LastError());

var target = Native.casvfs_target_create(manifestBytes, (UIntPtr)manifestBytes.Length);
Native.ThrowIfFailed(Native.casvfs_begin_update_session(engine), "begin");
IntPtr plan = IntPtr.Zero;
try
{
    plan = Native.casvfs_plan_create(engine, target);
    // outRangeCount is a UIntPtr, so read it once into a loop-friendly type rather than comparing
    // UIntPtr against ulong (which does not compile).
    Native.casvfs_plan_build(plan, out var rangeCount, out _);
    ulong ranges = (ulong)rangeCount;
    for (ulong i = 0; i < ranges; i++)
    {
        Native.casvfs_plan_get_range(plan, (UIntPtr)i, out var hashPtr, out var start, out var end);
        var hash = Marshal.PtrToStringAnsi(hashPtr);            // 32 hex characters, ASCII
        // HttpClient.GetByteArrayAsync(string) takes no range arguments, and there is no three-
        // argument overload in .NET Standard 2.0. Ask for the range explicitly.
        var request = new HttpRequestMessage(HttpMethod.Get, $"{cdnRoot}/pack/{hash}.bin");
        request.Headers.Range = new RangeHeaderValue((long)start, (long)end);
        byte[] bytes;
        using (var response = await HttpClient.SendAsync(request))
        {
            response.EnsureSuccessStatusCode();
            bytes = await response.Content.ReadAsByteArrayAsync();
        }
        Native.ThrowIfFailed(
            Native.casvfs_plan_commit_range(engine, plan, (UIntPtr)i, bytes, (UIntPtr)bytes.Length),
            "commit_range");
    }
    Native.ThrowIfFailed(Native.casvfs_plan_flush(engine, plan), "flush");

    // Keyless merge of base + patches, persisted byte-identically to the CDN manifest.
    Native.ThrowIfFailed(Native.casvfs_activate_target_persist(engine, target), "activate");
}
finally
{
    if (plan != IntPtr.Zero) Native.casvfs_plan_destroy(plan);
    Native.casvfs_end_update_session(engine);   // must pair with begin, even on failure
    Native.casvfs_target_destroy(target);
}
```

Check `casvfs_plan_flush` before destroying the plan. Destruction discards buffered data and leaves earlier flushes intact. Destroy the plan on cancellation too, before `end_update_session`.

### Unity file paths and IDs

The stream constructor, `FileExists`, `FileSize`, `IsFileReady`, `MissingBytes`, `FileTags`,
`ExtractToFile`, `GetExternalPath`, `EnsureExternal` and `AddPlanFile` each take a `FileRef`.
String paths and uint IDs convert implicitly. ID zero is valid. `default(FileRef)` is invalid.

```csharp
FileRef file = "ab/scene_01.ab";
if (CasVfsStream.IsFileReady(engine, file))
    CasVfsStream.ExtractToFile(engine, file, destinationPath);
```

Use `ListFilePaths(engine, tag)` or `ListFileIds(engine, tag)` to filter by tag.
Omit the tag to list all visible files.

When the game owns its asset catalog, store the 32-byte mapping hash alongside its uint IDs.
Compare it with `CasVfsStream.TargetFileMappingHash(target)` before selecting downloads via
`CasVfsStream.AddPlanFile(plan, id)`. Pass the catalog hash when opening a cached ID.

```csharp
using (var stream = new CasVfsStream(engine, id, catalogMappingHash))
{
    stream.ReadAt(0, destination, length);
}
```

For path lookup with a stripped manifest, call `CasVfsStream.LoadFileIndex(engine, indexBytes)`
after mounting. This is optional and adds an in-memory name table. While activation is paused,
use `ResolveFileId(engine, path)` and `CurrentFileMappingHash(engine)` together to cache IDs.
`ListFileIds(engine)` enumerates only unlocked files. Always use the target release's IDs.

### Unity memory pressure

Keep the engine alive throughout these calls. Subscribe while the engine is active and
unsubscribe before destroying it. Choose the budget according to the working set.

```csharp
CasVfsStream.SetCacheCapacity(engine, 16u << 20);
void OnLowMemory() => CasVfsStream.TrimMemory(engine);
Application.lowMemory += OnLowMemory;
// Later, before shutdown
Application.lowMemory -= OnLowMemory;
```

`ClearReadCache(engine)` evicts decoded chunks while preserving capacity. Setting capacity
to zero disables caching. `TrimMemory(engine)` also releases idle mappings and may request
process-wide page reclamation. Avoid calling it every frame. Call `ReleaseTargetCache(target)`
when keeping a target between updates. Destroy the plan and end the session when idle to
release the local index. Dispose the target when the manifest is no longer needed.
