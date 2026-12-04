// Unity 2019+ C# Thin Adapter for CasVfs Native Core
// Directly feeds AssetBundle.LoadFromStream / AssetBundle.LoadFromStreamAsync
// with zero plaintext disk materialization and thread-safe native streaming.

using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;

namespace CasVfs.Unity
{
    [StructLayout(LayoutKind.Sequential)]
    public struct CasVfsGcStats
    {
        public uint VolumesScanned;
        public uint VolumesDeleted;
        public uint VolumesCompacted;
        public ulong BytesReclaimed;
        public ulong BytesRelocated;
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct CasVfsRangeChunk
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
        public byte[] ChunkId;
        public uint RemotePackId;
        public ulong RemoteOffset;
        public uint CompLen;
    }

    // The native side writes into a caller-allocated array per range, so the two-pass read
    // (sizing, then fill) has to pin both arrays. Marshal.AllocHGlobal is used rather than a
    // managed [Out] array because the chunk pointer lives inside each range entry.
    [StructLayout(LayoutKind.Sequential)]
    public struct CasVfsRangeRequestNative
    {
        public uint RemotePackId;
        public ulong StartOffset;
        public ulong EndOffset;
        public uint ChunkCount;
        public IntPtr Chunks;
        public uint ChunksCapacity;
    }

    public sealed class CasVfsRange
    {
        public uint RemotePackId;
        public ulong StartOffset;
        public ulong EndOffset;
        public CasVfsRangeChunk[] Chunks = Array.Empty<CasVfsRangeChunk>();
    }

    [StructLayout(LayoutKind.Sequential)]
    public struct CasVfsChunkInput
    {
        [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
        public byte[] ChunkId;
        public IntPtr Ciphertext;
        public uint CompLen;
    }

    public static class NativeMethods
    {
#if UNITY_IOS && !UNITY_EDITOR
        private const string LibName = "__Internal";
#else
        private const string LibName = "casvfs";
#endif

        // Unity 2019 defaults to .NET Standard 2.0, whose UnmanagedType has no LPUTF8Str
        // (added in .NET Standard 2.1 / .NET Framework 4.7), so a [MarshalAs(LPUTF8Str)]
        // declaration does not compile there at all. Every string parameter is therefore
        // passed as a UTF-8 byte array with an explicit terminator, which marshals to the
        // same const char* the native side reads. null stays null: several calls use a null
        // buffer to ask the native side for the required size.
        public static byte[] Utf8(string value)
        {
            if (value == null) return null;
            var bytes = new byte[System.Text.Encoding.UTF8.GetByteCount(value) + 1];
            System.Text.Encoding.UTF8.GetBytes(value, 0, value.Length, bytes, 0);
            return bytes;
        }

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr casvfs_version();

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr casvfs_codec_name();

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr casvfs_create(
            [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U1)] byte[] storageDir,
            ulong maxVolumeSizeBytes,
            UIntPtr lruCacheBytes);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern void casvfs_destroy(IntPtr engine);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_add_key(IntPtr engine, uint keyId, byte[] key32);

        // persistKeyring == 0 keeps the key in memory only: it never reaches
        // keyring.bin and dies with the engine, so the host must supply it again
        // after a restart. Useful for a release key delivered by a server response.
        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_add_key_ex(
            IntPtr engine, uint keyId, byte[] key32, int persistKeyring);

        // Drops the key from memory and from keyring.bin (the file is deleted once
        // no keys remain). Files behind that envelope disappear again; removing an
        // unknown key returns CASVFS_OK, so cleanup paths can be idempotent.
        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_remove_key(IntPtr engine, uint keyId);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_activate_manifest_bytes(
            IntPtr engine, byte[] manifestBytes, UIntPtr manifestLen, int persistAtomic);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_activate_manifest_file(
            IntPtr engine,
            [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U1)] byte[] manifestPath,
            int persistAtomic);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_register_pending_manifest_bytes(
            IntPtr engine, byte[] manifestBytes, UIntPtr manifestLen);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern void casvfs_clear_pending_manifests(IntPtr engine);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_plan_ranges(
            IntPtr engine,
            byte[] manifestBytes,
            UIntPtr manifestLen,
            ulong maxGapBytes,
            ulong maxRangeBytes,
            IntPtr outRequests,
            UIntPtr maxRequests,
            out UIntPtr outTotalRequests,
            out UIntPtr outTotalChunks);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_plan_shard_ranges_bytes(
            IntPtr engine,
            byte[] rootBytes,
            UIntPtr rootLen,
            [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U1)] byte[] shardId,
            [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U1)] byte[] tagsNl,
            [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U1)] byte[] filesNl,
            int includeAllWhenEmpty,
            ulong maxGapBytes,
            ulong maxRangeBytes,
            IntPtr outRequests,
            UIntPtr maxRequests,
            out UIntPtr outTotalRequests,
            out UIntPtr outTotalChunks);

        // ---- Patch hotfix stack ----
        //
        // The native side takes an array of patch images, because a stack is the general case
        // and one patch is just count == 1. Managed wrappers below marshal byte[][] into the
        // pointer array the ABI expects.

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_plan_patches_ranges_bytes(
            IntPtr engine,
            IntPtr[] patchBufs,
            UIntPtr[] patchLens,
            UIntPtr patchCount,
            [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U1)] byte[] tagsNl,
            [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U1)] byte[] filesNl,
            int includeAllWhenEmpty,
            ulong maxGapBytes,
            ulong maxRangeBytes,
            IntPtr outRequests,
            UIntPtr maxRequests,
            out UIntPtr outTotalRequests,
            out UIntPtr outTotalChunks);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_register_pending_patches_bytes(
            IntPtr engine, IntPtr[] patchBufs, UIntPtr[] patchLens, UIntPtr patchCount);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_activate_patches_bytes(
            IntPtr engine, IntPtr[] patchBufs, UIntPtr[] patchLens, UIntPtr patchCount,
            int persistAtomic);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_clear_patches(IntPtr engine, int persistAtomic);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_current_patches_info(
            IntPtr engine, out uint outBaseVersion, uint[] outPatchIds, UIntPtr cap,
            out UIntPtr outCount);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_plan_prefetch_shards_bytes(
            IntPtr engine,
            byte[] rootBytes,
            UIntPtr rootLen,
            byte[] outList,
            UIntPtr outCap,
            out UIntPtr outLen);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_register_pending_root_bytes(
            IntPtr engine,
            byte[] rootBytes,
            UIntPtr rootLen,
            [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U1)] byte[] shardIdsNl);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_current_root_bytes(
            IntPtr engine, byte[] buf, UIntPtr cap, out UIntPtr outLen);

        // Tag/path filtered planning. tagsNl / filesNl are '\n'-separated lists; null or
        // "" means "none". They are a union. With both empty, includeAllWhenEmpty decides
        // whether the whole plan is synced (also reaching chunks behind locked
        // envelopes) or nothing is. Only files inside an openable envelope are
        // addressable by tag or path.
        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_plan_ranges_filtered(
            IntPtr engine,
            byte[] manifestBytes,
            UIntPtr manifestLen,
            [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U1)] byte[] tagsNl,
            [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U1)] byte[] filesNl,
            int includeAllWhenEmpty,
            ulong maxGapBytes,
            ulong maxRangeBytes,
            IntPtr outRequests,
            UIntPtr maxRequests,
            out UIntPtr outTotalRequests,
            out UIntPtr outTotalChunks);

        // 1 = ready, 0 = not ready or not visible (locked envelope / unknown path),
        // negative = CASVFS_ERR_*.
        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_is_file_ready(
            IntPtr engine, [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U1)] byte[] virtualPath);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_file_missing_bytes(
            IntPtr engine,
            [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U1)] byte[] virtualPath,
            out ulong outBytes);

        // List accessors share one buffer contract: pass buf == null / cap == 0 to learn
        // the required size (outLen, excluding the NUL), then allocate outLen + 1 bytes.
        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_file_tags(
            IntPtr engine,
            [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U1)] byte[] virtualPath,
            byte[] buf,
            UIntPtr cap,
            out UIntPtr outLen);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_subscribed_tags(
            IntPtr engine, byte[] buf, UIntPtr cap, out UIntPtr outLen);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_pinned_files(
            IntPtr engine, byte[] buf, UIntPtr cap, out UIntPtr outLen);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_list_files_by_tag(
            IntPtr engine,
            [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U1)] byte[] tag,
            byte[] buf,
            UIntPtr cap,
            out UIntPtr outLen);

        // Subscription management. Each call persists subscriptions.bin before touching
        // memory, so a CASVFS_ERR_IO leaves both unchanged; all are idempotent.
        // casvfs_unsubscribe_tag("core") returns CASVFS_ERR_INVALID_ARG on purpose.
        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_subscribe_tag(
            IntPtr engine, [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U1)] byte[] tag);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_unsubscribe_tag(
            IntPtr engine, [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U1)] byte[] tag);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_pin_file(
            IntPtr engine, [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U1)] byte[] virtualPath);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_unpin_file(
            IntPtr engine, [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U1)] byte[] virtualPath);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_commit_chunks(
            IntPtr engine,
            [In] CasVfsChunkInput[] chunks,
            UIntPtr chunkCount,
            byte[] optionalManifestBytes,
            UIntPtr optionalManifestLen);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr casvfs_open(
            IntPtr engine,
            [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U1)] byte[] virtualPath);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern ulong casvfs_file_size(IntPtr file);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern long casvfs_read_at(
            IntPtr engine, IntPtr file, ulong pos, IntPtr dst, UIntPtr len);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern void casvfs_close(IntPtr file);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_extract_to_file(
            IntPtr engine,
            [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U1)] byte[] virtualPath,
            [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U1)] byte[] destPath);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_run_gc(
            IntPtr engine, double compactionThreshold, uint maxVolumes, out CasVfsGcStats stats);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_rebuild_index(IntPtr engine);

        // Sharded releases (Step 3). A root manifest is passed as its published bytes; the
        // native side parses and validates it, so nothing here has to model the structure.
        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_plan_shards_bytes(
            IntPtr engine,
            byte[] rootBytes,
            UIntPtr rootLen,
            int includeAll,
            byte[] outList,
            UIntPtr outCap,
            out UIntPtr outLen);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_activate_root_bytes(
            IntPtr engine, byte[] rootBytes, UIntPtr rootLen, int persistAtomic);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_set_download_profile(
            IntPtr engine,
            byte[] rootBytes,
            UIntPtr rootLen,
            [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U1)] byte[] profileName);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_subscribe_prefetch_shard(
            IntPtr engine, [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U1)] byte[] shardId);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_unsubscribe_prefetch_shard(
            IntPtr engine, [MarshalAs(UnmanagedType.LPArray, ArraySubType = UnmanagedType.U1)] byte[] shardId);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_prefetch_shards(
            IntPtr engine, byte[] buf, UIntPtr cap, out UIntPtr outLen);
    }

    /// <summary>
    /// Managed helpers over the '\n'-separated list accessors. Every native list call
    /// takes a sizing pass first, so these never guess a buffer size.
    /// </summary>
    public static class CasVfsLists
    {
        private delegate int RangePlanCall(IntPtr requests, UIntPtr maxRequests,
                                           out UIntPtr totalRequests, out UIntPtr totalChunks);

        // The two-pass pinned-buffer dance, shared by the monolithic and per-shard planners:
        // sizing pass, allocate both native arrays, fill, then copy into managed objects.
        // maxGapBytes is literal - 0 merges only byte-adjacent chunks, ulong.MaxValue removes
        // the limit - and it is the native side that applies it.
        // Three passes, because the native side writes each range's chunks at *that range's*
        // Chunks pointer:
        //   1. sizing: totals only.
        //   2. headers and per-range chunk counts, with no chunk buffer attached.
        //   3. each range gets its own slice of one flat buffer (prefix sums of the counts
        //      from pass 2), and the data is filled into it.
        // Handing every range the same base pointer - which this used to do - makes range i
        // overwrite range 0's chunks, and reading them back with a single running cursor then
        // mixes ranges together.
        private static CasVfsRange[] PlanRangesCore(RangePlanCall call)
        {
            Check(call(IntPtr.Zero, UIntPtr.Zero, out UIntPtr totalRanges, out UIntPtr totalChunks));
            int rangeCount = checked((int)totalRanges.ToUInt64());
            if (rangeCount == 0) return Array.Empty<CasVfsRange>();

            int rangeSize = Marshal.SizeOf<CasVfsRangeRequestNative>();
            int chunkSize = Marshal.SizeOf<CasVfsRangeChunk>();
            IntPtr ranges = Marshal.AllocHGlobal(rangeSize * rangeCount);
            try
            {
                SeedRanges(ranges, rangeCount, rangeSize, IntPtr.Zero, 0u);
                Check(call(ranges, (UIntPtr)rangeCount, out totalRanges, out totalChunks));

                // The store can change between calls (a concurrent commit or GC). Fewer
                // ranges would leave the tail of the array holding pass-1 seed entries that
                // were never written, and reading those back hands out uninitialised heap
                // memory; more ranges would be silently dropped. Shrink and reject the
                // growth case rather than returning a plan that does not describe the store.
                int pass2Ranges = checked((int)totalRanges.ToUInt64());
                if (pass2Ranges == 0) return Array.Empty<CasVfsRange>();
                if (pass2Ranges > rangeCount)
                {
                    throw new InvalidOperationException(
                        "range plan grew between the sizing and header passes; retry the plan");
                }
                rangeCount = pass2Ranges;

                int chunkCount = checked((int)totalChunks.ToUInt64());
                IntPtr chunks = chunkCount > 0
                    ? Marshal.AllocHGlobal(chunkSize * chunkCount)
                    : IntPtr.Zero;
                try
                {
                    // Slice the buffer by the counts just reported, so every range owns a
                    // disjoint region and its ChunksCapacity is exactly what it may write.
                    var counts = new int[rangeCount];
                    int offset = 0;
                    for (int i = 0; i < rangeCount; i++)
                    {
                        var native = Marshal.PtrToStructure<CasVfsRangeRequestNative>(
                            ranges + i * rangeSize);
                        counts[i] = checked((int)native.ChunkCount);
                        if (offset + counts[i] > chunkCount)
                        {
                            throw new InvalidOperationException(
                                "range plan grew between the sizing and fill passes");
                        }
                        var seeded = native;
                        seeded.Chunks = counts[i] > 0
                            ? chunks + offset * chunkSize
                            : IntPtr.Zero;
                        seeded.ChunksCapacity = (uint)counts[i];
                        Marshal.StructureToPtr(seeded, ranges + i * rangeSize, false);
                        offset += counts[i];
                    }

                    Check(call(ranges, (UIntPtr)rangeCount, out totalRanges, out totalChunks));

                    int filledRanges = checked((int)totalRanges.ToUInt64());
                    if (filledRanges > rangeCount)
                    {
                        throw new InvalidOperationException(
                            "range plan grew while being filled; retry the plan");
                    }
                    var result = new CasVfsRange[filledRanges];
                    for (int i = 0; i < filledRanges; i++)
                    {
                        var native = Marshal.PtrToStructure<CasVfsRangeRequestNative>(
                            ranges + i * rangeSize);
                        // A concurrent change could have grown this range since pass 2; never
                        // read past the slice that was allocated for it.
                        int count = (int)native.ChunkCount;
                        if (count > counts[i])
                        {
                            throw new InvalidOperationException(
                                "range plan changed while being filled; retry the plan");
                        }
                        var chunksOut = new CasVfsRangeChunk[count];
                        for (int c = 0; c < count; c++)
                        {
                            chunksOut[c] = Marshal.PtrToStructure<CasVfsRangeChunk>(
                                native.Chunks + c * chunkSize);
                        }
                        result[i] = new CasVfsRange
                        {
                            RemotePackId = native.RemotePackId,
                            StartOffset = native.StartOffset,
                            EndOffset = native.EndOffset,
                            Chunks = chunksOut,
                        };
                    }
                    return result;
                }
                finally
                {
                    if (chunks != IntPtr.Zero) Marshal.FreeHGlobal(chunks);
                }
            }
            finally
            {
                Marshal.FreeHGlobal(ranges);
            }
        }

        private static void SeedRanges(IntPtr ranges, int count, int rangeSize, IntPtr chunks,
                                       uint chunksCapacity)
        {
            for (int i = 0; i < count; i++)
            {
                var seed = new CasVfsRangeRequestNative
                {
                    Chunks = chunks,
                    ChunksCapacity = chunksCapacity,
                };
                Marshal.StructureToPtr(seed, ranges + i * rangeSize, false);
            }
        }

        public static CasVfsRange[] PlanRanges(IntPtr engine, byte[] manifestBytes,
                                               ulong maxGapBytes = 64UL * 1024UL,
                                               ulong maxRangeBytes = 4UL * 1024UL * 1024UL)
        {
            return PlanRangesCore((IntPtr reqs, UIntPtr cap, out UIntPtr totalRanges, out UIntPtr totalChunks) =>
                NativeMethods.casvfs_plan_ranges(engine, manifestBytes,
                                                 (UIntPtr)manifestBytes.Length, maxGapBytes,
                                                 maxRangeBytes, reqs, cap, out totalRanges,
                                                 out totalChunks));
        }

        // Data plan of one shard: the shard id is what lets the native side apply the
        // shard-bound envelope AAD, so this is not interchangeable with PlanRanges().
        public static CasVfsRange[] PlanShardRanges(IntPtr engine, byte[] rootBytes,
                                                    string shardId, string tagsNl = null,
                                                    string filesNl = null,
                                                    bool includeAllWhenEmpty = true,
                                                    ulong maxGapBytes = 64UL * 1024UL,
                                                    ulong maxRangeBytes = 4UL * 1024UL * 1024UL)
        {
            return PlanRangesCore((IntPtr reqs, UIntPtr cap, out UIntPtr totalRanges, out UIntPtr totalChunks) =>
                NativeMethods.casvfs_plan_shard_ranges_bytes(
                    engine, rootBytes, (UIntPtr)rootBytes.Length, NativeMethods.Utf8(shardId), NativeMethods.Utf8(tagsNl), NativeMethods.Utf8(filesNl),
                    includeAllWhenEmpty ? 1 : 0, maxGapBytes, maxRangeBytes, reqs, cap,
                    out totalRanges, out totalChunks));
        }

        // ---- Patch hotfix stack ----

        // Pins each patch image for the duration of the call. Marshal.AllocHGlobal copies, so the
        // managed arrays can be collected while native code still reads them otherwise.
        private sealed class PinnedPatches : IDisposable
        {
            public IntPtr[] Bufs { get; private set; }
            public UIntPtr[] Lens { get; private set; }

            public PinnedPatches(byte[][] patches)
            {
                int n = patches == null ? 0 : patches.Length;
                Bufs = new IntPtr[n];
                Lens = new UIntPtr[n];
                for (int i = 0; i < n; ++i)
                {
                    if (patches[i] == null || patches[i].Length == 0)
                        throw new ArgumentException("patch " + i + " is empty");
                    Bufs[i] = Marshal.AllocHGlobal(patches[i].Length);
                    Marshal.Copy(patches[i], 0, Bufs[i], patches[i].Length);
                    Lens[i] = (UIntPtr)(ulong)patches[i].Length;
                }
            }

            public void Dispose()
            {
                for (int i = 0; i < Bufs.Length; ++i)
                {
                    if (Bufs[i] != IntPtr.Zero) Marshal.FreeHGlobal(Bufs[i]);
                    Bufs[i] = IntPtr.Zero;
                }
            }
        }

        // What a stack still needs. Same three-step shape as PlanRangesCore: probe for sizes,
        // allocate, then read the result.
        public static CasVfsRange[] PlanPatchRanges(IntPtr engine, byte[][] patches,
                                                    string tagsNl = null, string filesNl = null,
                                                    bool includeAllWhenEmpty = true,
                                                    ulong maxGapBytes = 64UL * 1024UL,
                                                    ulong maxRangeBytes = 4UL * 1024UL * 1024UL)
        {
            if (patches == null || patches.Length == 0) return Array.Empty<CasVfsRange>();
            using (var pinned = new PinnedPatches(patches))
            {
                return PlanRangesCore((IntPtr reqs, UIntPtr cap, out UIntPtr totalRanges,
                                       out UIntPtr totalChunks) =>
                    NativeMethods.casvfs_plan_patches_ranges_bytes(
                        engine, pinned.Bufs, pinned.Lens, (UIntPtr)(ulong)patches.Length,
                        NativeMethods.Utf8(tagsNl), NativeMethods.Utf8(filesNl),
                        includeAllWhenEmpty ? 1 : 0, maxGapBytes, maxRangeBytes, reqs, cap,
                        out totalRanges, out totalChunks));
            }
        }

        public static void RegisterPendingPatches(IntPtr engine, byte[][] patches)
        {
            if (patches == null || patches.Length == 0)
                throw new ArgumentException("patches is empty");
            using (var pinned = new PinnedPatches(patches))
            {
                Check(NativeMethods.casvfs_register_pending_patches_bytes(
                    engine, pinned.Bufs, pinned.Lens, (UIntPtr)(ulong)patches.Length));
            }
        }

        // Mounts the stack in one step. An empty array is the declared "no hotfix" state, which
        // is the same thing ClearPatches() does - reached through the same call, so a host does
        // not need two code paths depending on what the server sent.
        public static void ActivatePatches(IntPtr engine, byte[][] patches,
                                           bool persistAtomic = true)
        {
            if (patches == null || patches.Length == 0)
            {
                Check(NativeMethods.casvfs_clear_patches(engine, persistAtomic ? 1 : 0));
                return;
            }
            using (var pinned = new PinnedPatches(patches))
            {
                Check(NativeMethods.casvfs_activate_patches_bytes(
                    engine, pinned.Bufs, pinned.Lens, (UIntPtr)(ulong)patches.Length,
                    persistAtomic ? 1 : 0));
            }
        }

        public static void ClearPatches(IntPtr engine, bool persistAtomic = true)
        {
            Check(NativeMethods.casvfs_clear_patches(engine, persistAtomic ? 1 : 0));
        }

        // The mounted stack, in coverage order. Patch ids are identifiers, not sequence numbers:
        // callers must not compare them to decide which is newer.
        public static uint[] GetCurrentPatches(IntPtr engine, out uint baseVersion)
        {
            Check(NativeMethods.casvfs_current_patches_info(
                engine, out baseVersion, null, UIntPtr.Zero, out UIntPtr count));
            int n = checked((int)count.ToUInt64());
            if (n == 0) return Array.Empty<uint>();
            var ids = new uint[n];
            Check(NativeMethods.casvfs_current_patches_info(
                engine, out baseVersion, ids, (UIntPtr)(ulong)ids.Length, out count));
            int got = checked((int)count.ToUInt64());
            if (got == n) return ids;
            var trimmed = new uint[got];
            Array.Copy(ids, trimmed, got);
            return trimmed;
        }

        private static string[] Decode(byte[] buffer, UIntPtr length)
        {
            int n = checked((int)length.ToUInt64());
            if (n == 0) return Array.Empty<string>();
            return System.Text.Encoding.UTF8.GetString(buffer, 0, n).Split('\n');
        }

        public static string[] GetSubscribedTags(IntPtr engine)
        {
            Check(NativeMethods.casvfs_subscribed_tags(engine, null, UIntPtr.Zero, out UIntPtr len));
            var buf = new byte[(int)len.ToUInt64() + 1];
            Check(NativeMethods.casvfs_subscribed_tags(engine, buf, (UIntPtr)buf.Length, out len));
            return Decode(buf, len);
        }

        public static string[] GetPinnedFiles(IntPtr engine)
        {
            Check(NativeMethods.casvfs_pinned_files(engine, null, UIntPtr.Zero, out UIntPtr len));
            var buf = new byte[(int)len.ToUInt64() + 1];
            Check(NativeMethods.casvfs_pinned_files(engine, buf, (UIntPtr)buf.Length, out len));
            return Decode(buf, len);
        }

        public static string[] GetFileTags(IntPtr engine, string virtualPath)
        {
            Check(NativeMethods.casvfs_file_tags(engine, NativeMethods.Utf8(virtualPath), null, UIntPtr.Zero, out UIntPtr len));
            var buf = new byte[(int)len.ToUInt64() + 1];
            Check(NativeMethods.casvfs_file_tags(engine, NativeMethods.Utf8(virtualPath), buf, (UIntPtr)buf.Length, out len));
            return Decode(buf, len);
        }

        public static string[] GetFilesByTag(IntPtr engine, string tag)
        {
            Check(NativeMethods.casvfs_list_files_by_tag(engine, NativeMethods.Utf8(tag), null, UIntPtr.Zero, out UIntPtr len));
            var buf = new byte[(int)len.ToUInt64() + 1];
            Check(NativeMethods.casvfs_list_files_by_tag(engine, NativeMethods.Utf8(tag), buf, (UIntPtr)buf.Length, out len));
            return Decode(buf, len);
        }

        // One shard this install needs. The native side answers with tab-separated lines so
        // the parse stays here instead of leaking a struct layout across the ABI.
        public sealed class ShardPlanEntry
        {
            public string ShardId = string.Empty;
            public uint KeyId;
            public uint RemotePackId;
            public ulong RemoteOffset;
            public uint CompressedLen;
            public byte[] ChunkId = Array.Empty<byte>();
            public override string ToString() =>
                $"{ShardId} (key {KeyId}, pack {RemotePackId}@{RemoteOffset}, {CompressedLen} B)";
        }

        private delegate int ShardPlanCall(byte[] buf, UIntPtr cap, out UIntPtr len);

        // Two-pass read of any shard list. Sized first, then filled, and retried once if the
        // fill racing a concurrent change reports a bigger size than the buffer.
        private static ShardPlanEntry[] ReadShardPlan(ShardPlanCall call)
        {
            for (int attempt = 0; attempt < 2; attempt++)
            {
                Check(call(null, UIntPtr.Zero, out UIntPtr len));
                var buf = new byte[(int)len.ToUInt64() + 1];
                int code = call(buf, (UIntPtr)buf.Length, out len);
                // -1 is CASVFS_ERR_INVALID_ARG: the buffer shrank under us, so retry once.
                if (code == -1 && attempt == 0) continue;
                Check(code);
                var lines = Decode(buf, len);
                if (lines.Length == 1 && lines[0].Length == 0) return Array.Empty<ShardPlanEntry>();
                var entries = new ShardPlanEntry[lines.Length];
                for (int i = 0; i < lines.Length; i++)
                {
                    var parts = lines[i].Split('\t');
                    // id, key_id, pack_id, offset, comp_len, blake3 hex
                    if (parts.Length != 6)
                        throw new InvalidOperationException($"Malformed shard plan line: {lines[i]}");
                    var ci = System.Globalization.CultureInfo.InvariantCulture;
                    entries[i] = new ShardPlanEntry
                    {
                        ShardId = parts[0],
                        KeyId = uint.Parse(parts[1], ci),
                        RemotePackId = uint.Parse(parts[2], ci),
                        RemoteOffset = ulong.Parse(parts[3], ci),
                        CompressedLen = uint.Parse(parts[4], ci),
                        ChunkId = HexToBytes(parts[5]),
                    };
                }
                return entries;
            }
            throw new InvalidOperationException("shard plan changed while being read");
        }

        private static byte[] HexToBytes(string hex)
        {
            if (hex.Length % 2 != 0)
                throw new InvalidOperationException($"Malformed hex: {hex}");
            var bytes = new byte[hex.Length / 2];
            for (int i = 0; i < bytes.Length; i++)
                bytes[i] = Convert.ToByte(hex.Substring(i * 2, 2), 16);
            return bytes;
        }

        public static ShardPlanEntry[] PlanShards(IntPtr engine, byte[] rootBytes, bool includeAll)
        {
            return ReadShardPlan((byte[] buf, UIntPtr cap, out UIntPtr len) =>
                NativeMethods.casvfs_plan_shards_bytes(
                    engine, rootBytes, (UIntPtr)rootBytes.Length, includeAll ? 1 : 0, buf, cap,
                    out len));
        }

        public static ShardPlanEntry[] PlanPrefetchShards(IntPtr engine, byte[] rootBytes)
        {
            return ReadShardPlan((byte[] buf, UIntPtr cap, out UIntPtr len) =>
                NativeMethods.casvfs_plan_prefetch_shards_bytes(
                    engine, rootBytes, (UIntPtr)rootBytes.Length, buf, cap, out len));
        }

        public static void RegisterPendingRoot(IntPtr engine, byte[] rootBytes,
                                               string[] shardIds)
        {
            Check(NativeMethods.casvfs_register_pending_root_bytes(
                engine, rootBytes, (UIntPtr)rootBytes.Length,
                NativeMethods.Utf8(shardIds == null ? string.Empty : string.Join("\n", shardIds))));
        }

        // Root of the mounted release, or null when it is monolithic.
        public static byte[] GetCurrentRoot(IntPtr engine)
        {
            Check(NativeMethods.casvfs_current_root_bytes(engine, null, UIntPtr.Zero,
                                                          out UIntPtr len));
            int n = checked((int)len.ToUInt64());
            if (n == 0) return null;
            var buf = new byte[n];
            Check(NativeMethods.casvfs_current_root_bytes(engine, buf, (UIntPtr)buf.Length,
                                                          out len));
            return buf;
        }


        // Mounts a sharded release. Every planned shard's payload must already be committed
        // as a chunk; otherwise this throws instead of publishing a version with no files.
        public static void ActivateRoot(IntPtr engine, byte[] rootBytes, bool persistAtomic = true)
        {
            Check(NativeMethods.casvfs_activate_root_bytes(
                engine, rootBytes, (UIntPtr)rootBytes.Length, persistAtomic ? 1 : 0));
        }

        public static void SetDownloadProfile(IntPtr engine, byte[] rootBytes, string profileName)
        {
            Check(NativeMethods.casvfs_set_download_profile(
                engine, rootBytes, (UIntPtr)rootBytes.Length, NativeMethods.Utf8(profileName)));
        }

        public static void SubscribePrefetchShard(IntPtr engine, string shardId)
        {
            Check(NativeMethods.casvfs_subscribe_prefetch_shard(engine, NativeMethods.Utf8(shardId)));
        }

        public static void UnsubscribePrefetchShard(IntPtr engine, string shardId)
        {
            Check(NativeMethods.casvfs_unsubscribe_prefetch_shard(engine, NativeMethods.Utf8(shardId)));
        }

        public static string[] GetPrefetchShards(IntPtr engine)
        {
            Check(NativeMethods.casvfs_prefetch_shards(engine, null, UIntPtr.Zero, out UIntPtr len));
            var buf = new byte[(int)len.ToUInt64() + 1];
            Check(NativeMethods.casvfs_prefetch_shards(engine, buf, (UIntPtr)buf.Length, out len));
            return Decode(buf, len);
        }

        private static void Check(int code)
        {
            if (code != 0) throw new IOException($"CasVfs list call failed with error code {code}");
        }
    }

    /// <summary>
    /// Thin System.IO.Stream wrapper over CasVfs native file handles.
    /// Notes for Unity 2019:
    /// 1. AssetBundles MUST be built with UncompressedAssetBundle (or LZ4); never LZMA.
    /// 2. Unity invokes Seek/Read from background loading threads; no Unity main-thread APIs are called here.
    /// 3. Reads past EOF gracefully clamp and return 0 at EOF (never throws EndOfStreamException).
    /// 4. Keep this stream alive until AssetBundle.Unload() is called.
    /// </summary>
    public sealed class CasChunkStream : Stream
    {
        private readonly object _syncRoot = new object();
        private readonly IntPtr _engine;
        private IntPtr _file;
        private readonly long _length;
        private long _position;
        private bool _disposed;

        public CasChunkStream(IntPtr engine, string virtualPath)
        {
            if (engine == IntPtr.Zero) throw new ArgumentNullException(nameof(engine));
            _engine = engine;
            _file = NativeMethods.casvfs_open(_engine, NativeMethods.Utf8(virtualPath));
            if (_file == IntPtr.Zero)
            {
                throw new FileNotFoundException($"Virtual file not found in CasVfs: {virtualPath}", virtualPath);
            }
            _length = checked((long)NativeMethods.casvfs_file_size(_file));
            _position = 0;
        }

        ~CasChunkStream()
        {
            Dispose(false);
        }

        public override bool CanRead => !_disposed;
        public override bool CanSeek => !_disposed;
        public override bool CanWrite => false;
        public override long Length => _length;

        public override long Position
        {
            get
            {
                lock (_syncRoot)
                {
                    if (_disposed) throw new ObjectDisposedException(nameof(CasChunkStream));
                    return _position;
                }
            }
            set => Seek(value, SeekOrigin.Begin);
        }

        // Kept separate so native-pointer bounds can be tested without loading a plugin.
        internal static void ValidateReadArguments(byte[] buffer, int offset, int count)
        {
            if (buffer == null) throw new ArgumentNullException(nameof(buffer));
            // Validate offset first so subtraction cannot underflow. Adding offset
            // and count can overflow and pass an out-of-array pointer to native code.
            if (offset < 0 || count < 0 ||
                offset > buffer.Length || count > buffer.Length - offset)
                throw new ArgumentOutOfRangeException();
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            ValidateReadArguments(buffer, offset, count);

            lock (_syncRoot)
            {
                if (_disposed) throw new ObjectDisposedException(nameof(CasChunkStream));
                if (count == 0 || _position >= _length)
                {
                    return 0; // Graceful EOF without throwing EndOfStreamException
                }

                GCHandle pin = GCHandle.Alloc(buffer, GCHandleType.Pinned);
                try
                {
                    IntPtr dstPtr = IntPtr.Add(pin.AddrOfPinnedObject(), offset);
                    long read = NativeMethods.casvfs_read_at(
                        _engine, _file, (ulong)_position, dstPtr, (UIntPtr)count);
                    if (read < 0)
                    {
                        throw new IOException($"casvfs_read_at failed with error code {read}");
                    }
                    _position += read;
                    return (int)read;
                }
                finally
                {
                    pin.Free();
                }
            }
        }

        public override long Seek(long offset, SeekOrigin origin)
        {
            lock (_syncRoot)
            {
                if (_disposed) throw new ObjectDisposedException(nameof(CasChunkStream));
                long next;
                switch (origin)
                {
                    case SeekOrigin.Begin:   next = offset; break;
                    case SeekOrigin.Current: next = _position + offset; break;
                    case SeekOrigin.End:     next = _length + offset; break;
                    default: throw new ArgumentOutOfRangeException(nameof(origin));
                }
                if (next < 0) throw new IOException("Cannot seek before beginning of stream.");
                _position = next;
                return _position;
            }
        }

        public override void Flush() { }
        public override void SetLength(long value) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            lock (_syncRoot)
            {
                if (!_disposed)
                {
                    if (_file != IntPtr.Zero)
                    {
                        NativeMethods.casvfs_close(_file);
                        _file = IntPtr.Zero;
                    }
                    _disposed = true;
                }
            }
            if (disposing)
            {
                GC.SuppressFinalize(this);
            }
            base.Dispose(disposing);
        }
    }
}
