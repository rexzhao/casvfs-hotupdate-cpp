// Native integration test: drives the real casvfs library through the Unity adapter's own
// P/Invoke surface, with no Unity runtime involved.
//
// What it is for: the C# P/Invoke declarations, struct layouts, UTF-8 marshaling and the
// three-pass range slicing can all be wrong while the C++ unit tests stay green - the
// aliased-chunk-buffer bug was exactly that. This runs create -> plan ranges -> commit ->
// activate -> stream read/seek -> gc against a pack produced by the CLI, so a layout or
// protocol regression fails here instead of in a game build.
//
// Requirements: CASVFS_CLI_BIN pointing at casvfs_cli and CASVFS_LIBRARY at the built
// casvfs dynamic library (casvfs.dll / libcasvfs.so).
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using CasVfs.Unity;

internal static class NativeIntegration
{
    // Test-only material: the fixture is generated in this process and thrown away.
    private const string SaltHex =
        "722e00723fa81ce64a4c10b12720107397e6e5f3a03913831715d02d9e541cf9";
    private const string KeyHex =
        "d440754b23771e7178d1c0cfbbabd543134d1059fa782d598587a7ea32322b31";

    internal static void Run()
    {
        string cli = Environment.GetEnvironmentVariable("CASVFS_CLI_BIN");
        string lib = Environment.GetEnvironmentVariable("CASVFS_LIBRARY");
        if (string.IsNullOrEmpty(cli) || !File.Exists(cli))
            throw new Exception("CASVFS_CLI_BIN must point at casvfs_cli");
        if (string.IsNullOrEmpty(lib) || !File.Exists(lib))
            throw new Exception("CASVFS_LIBRARY must point at the built casvfs library");

        NativeLibrary.SetDllImportResolver(typeof(CasChunkStream).Assembly, (name, asm, path) =>
        {
            if (name != "casvfs") return IntPtr.Zero;
            return NativeLibrary.Load(lib);
        });

        string work = Path.Combine(Path.GetTempPath(), "casvfs_dotnet_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(work);
        try
        {
            Fixture fx = Fixture.Build(cli, work);
            // A non-ASCII store path: the native side takes it as LPUTF8Str, so this also
            // covers the marshaling of the storage directory itself.
            DriveStore(fx, Path.Combine(work, "存储"));
            DrivePatches(fx, Path.Combine(work, "存储_patch"));
            Console.WriteLine("[PASS] native integration: plan -> commit -> activate -> stream -> gc");
            Console.WriteLine("[PASS] patch integration: plan -> commit -> apply patch -> stream -> revert");
        }
        finally
        {
            try { Directory.Delete(work, true); } catch (IOException) { }
        }
    }

    // Runs casvfs_cli and fails the test with its output if it does not succeed. Both pipes are
    // drained concurrently: read in sequence, a chatty stderr fills its buffer while this thread
    // waits on stdout and the two deadlock.
    private static void RunCli(string cli, string[] args, string what)
    {
        var psi = new ProcessStartInfo(cli)
        {
            RedirectStandardError = true,
            RedirectStandardOutput = true,
            UseShellExecute = false,
        };
        foreach (var a in args) psi.ArgumentList.Add(a);
        using var p = Process.Start(psi) ?? throw new Exception("cannot start casvfs_cli");
        var stderrTask = p.StandardError.ReadToEndAsync();
        string stdout = p.StandardOutput.ReadToEnd();
        string stderr = stderrTask.GetAwaiter().GetResult();
        p.WaitForExit();
        if (p.ExitCode != 0)
            throw new Exception("casvfs_cli " + what + " failed: " + stderr + stdout);
    }

    private sealed class Fixture
    {
        internal byte[] Manifest = Array.Empty<byte>();
        internal string CdnDir = string.Empty;
        internal Dictionary<string, byte[]> Files = new Dictionary<string, byte[]>();
        // A hotfix layer on top of Manifest: a.bin gets new bytes, added.bin appears.
        internal byte[] Patch = Array.Empty<byte>();
        internal byte[] PatchedA = Array.Empty<byte>();
        internal byte[] AddedFile = Array.Empty<byte>();

        internal static Fixture Build(string cli, string work)
        {
            string assets = Path.Combine(work, "assets");
            string cdn = Path.Combine(work, "cdn");
            Directory.CreateDirectory(assets);
            var f = new Fixture { CdnDir = cdn };
            // Two files, each large enough to span several FastCDC chunks, plus a tag so the
            // envelope has something to classify.
            foreach (var name in new[] { "a.bin", "b.bin" })
            {
                var bytes = new byte[300 * 1024];
                new Random(name.GetHashCode()).NextBytes(bytes);
                File.WriteAllBytes(Path.Combine(assets, name), bytes);
                f.Files[name] = bytes;
            }
            string list = Path.Combine(work, "list.txt");
            File.WriteAllText(list, "a.bin = core\nb.bin = core\n");

            var psi = new ProcessStartInfo(cli)
            {
                RedirectStandardError = true,
                RedirectStandardOutput = true,
                UseShellExecute = false,
            };
            foreach (var arg in new[]
            {
                "pack", "--in", assets, "--out", cdn, "--version", "7", "--pack-mode", "base",
                "--salt", SaltHex, "--key", "0:" + KeyHex, "--file-list", list,
            })
            {
                psi.ArgumentList.Add(arg);
            }
            using (var p = Process.Start(psi) ?? throw new Exception("cannot start casvfs_cli"))
            {
                // Read both pipes concurrently. Drained in sequence, a chatty stderr would fill
                // its buffer while this thread waits on stdout and the two would deadlock.
                var stderrTask = p.StandardError.ReadToEndAsync();
                string stdout = p.StandardOutput.ReadToEnd();
                string stderr = stderrTask.GetAwaiter().GetResult();
                p.WaitForExit();
                if (p.ExitCode != 0)
                    throw new Exception("casvfs_cli pack failed: " + stderr + stdout);
            }
            f.Manifest = File.ReadAllBytes(Path.Combine(cdn, "manifest_v0007.bin"));

            // A hotfix, in the shape the model wants: two releases that differ by one changed and
            // one added file, and a patch derived from them by the CLI. Nothing is packed twice -
            // the patch references the chunks v0008's own pack already holds.
            string v8assets = Path.Combine(work, "assets_v8");
            Directory.CreateDirectory(v8assets);
            var patchedA = new byte[120 * 1024];
            new Random(4242).NextBytes(patchedA);
            File.WriteAllBytes(Path.Combine(v8assets, "a.bin"), patchedA);
            var added = new byte[64 * 1024];
            new Random(9999).NextBytes(added);
            File.WriteAllBytes(Path.Combine(v8assets, "added.bin"), added);
            // b.bin is unchanged, so it must come through the patch untouched.
            File.WriteAllBytes(Path.Combine(v8assets, "b.bin"), f.Files["b.bin"]);
            f.PatchedA = patchedA;
            f.AddedFile = added;

            string v8list = Path.Combine(work, "v8_list.txt");
            File.WriteAllText(v8list, "a.bin = core\nb.bin = core\nadded.bin = core\n");
            RunCli(cli, new[]
            {
                "pack", "--in", v8assets, "--out", cdn, "--version", "8", "--pack-mode", "base",
                "--pack-id", "8", "--salt", SaltHex, "--key", "0:" + KeyHex,
                "--file-list", v8list,
            }, "pack v8");

            RunCli(cli, new[]
            {
                "make-patch",
                "--from", Path.Combine(cdn, "manifest_v0007.bin"),
                "--to", Path.Combine(cdn, "manifest_v0008.bin"),
                "--patch", "3", "--key", "0:" + KeyHex,
            }, "make-patch");
            f.Patch = File.ReadAllBytes(Path.Combine(cdn, "patch_v0007_p0003.bin"));

            return f;
        }
    }

    // The hotfix path through the same P/Invoke surface: plan the patch's ranges, commit them,
    // apply it, read the patched bytes, then revert and read the release bytes back. Done on a
    // fresh store so the two tests cannot mask each other's state.
    private static void DrivePatches(Fixture fx, string storeDir)
    {
        IntPtr engine = NativeMethods.casvfs_create(NativeMethods.Utf8(storeDir), 0, 0);
        if (engine == IntPtr.Zero) throw new Exception("casvfs_create failed");
        try
        {
            var key = Convert.FromHexString(KeyHex);
            int rc = NativeMethods.casvfs_add_key(engine, 0, key, 1);
            if (rc != 0) throw new Exception("casvfs_add_key failed: " + rc);

            // 1. The release. Same three-step flow as DriveStore, without the streaming detail.
            CasVfsRange[] baseRanges = CasVfsLists.PlanRanges(engine, fx.Manifest, null, null, true, 0, 4 * 1024 * 1024);
            CommitRanges(engine, fx.CdnDir, baseRanges);
            rc = NativeMethods.casvfs_activate_manifest(
                engine, fx.Manifest, (UIntPtr)(ulong)fx.Manifest.Length, 1);
            if (rc != 0) throw new Exception("activate release failed: " + rc);

            // 2. The patch. It is planned with its own entry point because its envelopes carry
            //    the patch AAD, which the manifest entry point would reject.
            CasVfsRange[] patchRanges = CasVfsLists.PlanPatchRanges(engine, fx.Patch);
            CommitRanges(engine, fx.CdnDir, patchRanges);

            // 3. Apply, then read the changed and the added file.
            CasVfsLists.ApplyPatch(engine, fx.Patch);
            CasVfsLists.GetCurrentPatch(engine, out uint baseVersion, out uint patchId);
            if (baseVersion != 7) throw new Exception("patch base version lost: " + baseVersion);
            if (patchId != 3) throw new Exception("the applied patch is not reported as 3");

            ReadAndCompare(engine, "a.bin", fx.PatchedA, "the patched file did not serve the hotfix bytes");
            ReadAndCompare(engine, "added.bin", fx.AddedFile, "the file added by the patch is missing");
            ReadAndCompare(engine, "b.bin", fx.Files["b.bin"], "an untouched file changed");

            // 4. Reverting restores the release exactly.
            CasVfsLists.RevertPatch(engine);
            CasVfsLists.GetCurrentPatch(engine, out baseVersion, out patchId);
            if (baseVersion != 0 || patchId != 0)
                throw new Exception("reverting did not clear the applied patch");
            ReadAndCompare(engine, "a.bin", fx.Files["a.bin"], "clearing did not restore a.bin");
        }
        finally
        {
            NativeMethods.casvfs_destroy(engine);
        }
    }

    // Streams one file through CasChunkStream and compares it byte for byte.
    private static void ReadAndCompare(IntPtr engine, string path, byte[] expected, string what)
    {
        using (var s = new CasChunkStream(engine, path))
        {
            if (s.Length != expected.Length)
                throw new Exception(what + ": length " + s.Length + " != " + expected.Length);
            var got = new byte[expected.Length];
            int read = 0;
            while (read < got.Length)
            {
                int n = s.Read(got, read, got.Length - read);
                if (n <= 0) throw new Exception(what + ": short read");
                read += n;
            }
            for (int i = 0; i < got.Length; ++i)
            {
                if (got[i] != expected[i])
                    throw new Exception(what + ": byte " + i + " differs");
            }
        }
    }

    // Commits every chunk of a plan straight from the local CDN pack file, which is what a host's
    // downloader does with the bytes it fetched.
    private static void CommitRanges(IntPtr engine, string cdnDir, CasVfsRange[] ranges)
    {
        var payloads = new List<(byte[] Id, byte[] Cipher)>();
        foreach (var r in ranges)
        {
            string packPath = Path.Combine(cdnDir,
                "cdn_pack_v" + r.RemotePackId.ToString("D4") + ".bin");
            byte[] pack = File.ReadAllBytes(packPath);
            foreach (var c in r.Chunks)
            {
                int start = checked((int)c.RemoteOffset);
                var cipher = new byte[c.CompLen];
                Buffer.BlockCopy(pack, start, cipher, 0, cipher.Length);
                payloads.Add((c.ChunkId, cipher));
            }
        }
        if (payloads.Count == 0) return;

        // The ABI takes a struct array whose Ciphertext is a raw pointer, so each payload is
        // pinned for the duration of the call and released in the finally block.
        var handles = new List<IntPtr>();
        var inputs = new CasVfsChunkInput[payloads.Count];
        try
        {
            for (int i = 0; i < payloads.Count; ++i)
            {
                IntPtr mem = Marshal.AllocHGlobal(payloads[i].Cipher.Length);
                Marshal.Copy(payloads[i].Cipher, 0, mem, payloads[i].Cipher.Length);
                handles.Add(mem);
                inputs[i] = new CasVfsChunkInput
                {
                    ChunkId = payloads[i].Id,
                    Ciphertext = mem,
                    CompLen = (uint)payloads[i].Cipher.Length,
                };
            }
            int rc = NativeMethods.casvfs_commit_chunks(engine, inputs, (UIntPtr)inputs.Length,
                                                        null, UIntPtr.Zero);
            if (rc != 0) throw new Exception("commit chunks failed: " + rc);
        }
        finally
        {
            foreach (IntPtr mem in handles) Marshal.FreeHGlobal(mem);
        }
    }

    private static void DriveStore(Fixture fx, string storeDir)
    {
        IntPtr engine = NativeMethods.casvfs_create(NativeMethods.Utf8(storeDir), 0, 0);
        if (engine == IntPtr.Zero) throw new Exception("casvfs_create failed");
        try
        {
            var key = Convert.FromHexString(KeyHex);
            int rc = NativeMethods.casvfs_add_key(engine, 0, key, 1);
            if (rc != 0) throw new Exception("casvfs_add_key failed: " + rc);

            // Deliberately force several ranges (gap 0, small range cap) so the per-range
            // chunk slicing is actually exercised.
            CasVfsRange[] ranges = CasVfsLists.PlanRanges(engine, fx.Manifest, null, null, true, 0, 64 * 1024);
            if (ranges.Length == 0) throw new Exception("plan produced no ranges");
            if (ranges.Length < 2) throw new Exception("fixture should produce several ranges");
            foreach (var r in ranges)
            {
                if (r.Chunks.Length == 0) throw new Exception("a range carries no chunks");
                foreach (var c in r.Chunks)
                {
                    if (c.RemotePackId != r.RemotePackId)
                        throw new Exception("a chunk is reported under a foreign pack id");
                    if (c.RemoteOffset < r.StartOffset || c.RemoteOffset + c.CompLen - 1 > r.EndOffset)
                        throw new Exception("a chunk lies outside the range that reports it");
                    if (c.ChunkId == null || c.ChunkId.Length != 32)
                        throw new Exception("a chunk id was not marshaled");
                }
            }

            // Fetch every range out of the pack file and commit the chunks.
            var payloads = new List<(byte[] Id, byte[] Bytes)>();
            foreach (var r in ranges)
            {
                string pack = Path.Combine(fx.CdnDir, "cdn_pack_v" + r.RemotePackId.ToString("D4") + ".bin");
                byte[] all = File.ReadAllBytes(pack);
                foreach (var c in r.Chunks)
                {
                    var slice = new byte[c.CompLen];
                    Array.Copy(all, (long)c.RemoteOffset, slice, 0, c.CompLen);
                    payloads.Add((c.ChunkId, slice));
                }
            }

            var handles = new List<IntPtr>();
            var inputs = new CasVfsChunkInput[payloads.Count];
            try
            {
                for (int i = 0; i < payloads.Count; i++)
                {
                    IntPtr mem = Marshal.AllocHGlobal(payloads[i].Bytes.Length);
                    Marshal.Copy(payloads[i].Bytes, 0, mem, payloads[i].Bytes.Length);
                    handles.Add(mem);
                    inputs[i] = new CasVfsChunkInput
                    {
                        ChunkId = payloads[i].Id,
                        Ciphertext = mem,
                        CompLen = (uint)payloads[i].Bytes.Length,
                    };
                }
                rc = NativeMethods.casvfs_commit_chunks(engine, inputs, (UIntPtr)inputs.Length,
                                                        null, UIntPtr.Zero);
                if (rc != 0) throw new Exception("casvfs_commit_chunks failed: " + rc);
            }
            finally
            {
                foreach (IntPtr mem in handles) Marshal.FreeHGlobal(mem);
            }

            rc = NativeMethods.casvfs_activate_manifest(
                engine, fx.Manifest, (UIntPtr)fx.Manifest.Length, 1);
            if (rc != 0) throw new Exception("casvfs_activate_manifest failed: " + rc);

            // Stream the files back through the adapter and compare byte for byte, including
            // a seek, which is what Unity's AssetBundle loader does.
            foreach (var kv in fx.Files)
            {
                using (var stream = new CasChunkStream(engine, kv.Key))
                {
                    var got = new byte[kv.Value.Length];
                    int total = 0;
                    while (total < got.Length)
                    {
                        int n = stream.Read(got, total, got.Length - total);
                        if (n <= 0) break;
                        total += n;
                    }
                    if (total != kv.Value.Length)
                        throw new Exception($"{kv.Key}: read {total} of {kv.Value.Length} bytes");
                    if (!got.AsSpan().SequenceEqual(kv.Value))
                        throw new Exception($"{kv.Key}: bytes differ after streaming");

                    stream.Seek(1234, SeekOrigin.Begin);
                    var tail = new byte[4096];
                    int read = stream.Read(tail, 0, tail.Length);
                    if (read != tail.Length)
                        throw new Exception($"{kv.Key}: seek read {read} of {tail.Length}");
                    if (!tail.AsSpan().SequenceEqual(kv.Value.AsSpan(1234, tail.Length)))
                        throw new Exception($"{kv.Key}: bytes differ after seek");
                }
            }

            // GC has to leave the mounted release readable.
            rc = NativeMethods.casvfs_run_gc(engine, 0.0, 1, out CasVfsGcStats stats);
            if (rc != 0) throw new Exception("casvfs_run_gc failed: " + rc);
            // The out-parameter is the one place where a C# struct layout mistake shows up as
            // garbage rather than an error code: one volume exists, so it must be counted.
            if (stats.VolumesScanned < 1)
                throw new Exception("casvfs_gc_stats_t was not marshaled (VolumesScanned=0)");
            using (var stream = new CasChunkStream(engine, "a.bin"))
            {
                var probe = new byte[64];
                if (stream.Read(probe, 0, probe.Length) != probe.Length)
                    throw new Exception("the release stopped being readable after gc");
            }
        }
        finally
        {
            NativeMethods.casvfs_destroy(engine);
        }
    }
}
