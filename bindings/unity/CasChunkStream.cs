// Unity 2019+ C# Thin Adapter for CasVfs Native Core
// Directly feeds AssetBundle.LoadFromStream / AssetBundle.LoadFromStreamAsync
// with zero plaintext disk materialization and thread-safe native streaming.

using System;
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
    public struct CasVfsRangeRequest
    {
        public uint RemotePackId;
        public ulong StartOffset;
        public ulong EndOffset;
        public uint ChunkCount;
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

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr casvfs_version();

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr casvfs_codec_name();

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr casvfs_create(
            [MarshalAs(UnmanagedType.LPUTF8Str)] string storageDir,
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
            [MarshalAs(UnmanagedType.LPUTF8Str)] string manifestPath,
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
            [Out] CasVfsRangeRequest[] outRequests,
            UIntPtr maxRequests,
            out UIntPtr outTotalRequests);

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
            [MarshalAs(UnmanagedType.LPUTF8Str)] string tagsNl,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string filesNl,
            int includeAllWhenEmpty,
            ulong maxGapBytes,
            ulong maxRangeBytes,
            [Out] CasVfsRangeRequest[] outRequests,
            UIntPtr maxRequests,
            out UIntPtr outTotalRequests);

        // 1 = ready, 0 = not ready or not visible (locked envelope / unknown path),
        // negative = CASVFS_ERR_*.
        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_is_file_ready(
            IntPtr engine, [MarshalAs(UnmanagedType.LPUTF8Str)] string virtualPath);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_file_missing_bytes(
            IntPtr engine,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string virtualPath,
            out ulong outBytes);

        // List accessors share one buffer contract: pass buf == null / cap == 0 to learn
        // the required size (outLen, excluding the NUL), then allocate outLen + 1 bytes.
        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_file_tags(
            IntPtr engine,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string virtualPath,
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
            [MarshalAs(UnmanagedType.LPUTF8Str)] string tag,
            byte[] buf,
            UIntPtr cap,
            out UIntPtr outLen);

        // Subscription management. Each call persists subscriptions.bin before touching
        // memory, so a CASVFS_ERR_IO leaves both unchanged; all are idempotent.
        // casvfs_unsubscribe_tag("core") returns CASVFS_ERR_INVALID_ARG on purpose.
        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_subscribe_tag(
            IntPtr engine, [MarshalAs(UnmanagedType.LPUTF8Str)] string tag);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_unsubscribe_tag(
            IntPtr engine, [MarshalAs(UnmanagedType.LPUTF8Str)] string tag);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_pin_file(
            IntPtr engine, [MarshalAs(UnmanagedType.LPUTF8Str)] string virtualPath);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_unpin_file(
            IntPtr engine, [MarshalAs(UnmanagedType.LPUTF8Str)] string virtualPath);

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
            [MarshalAs(UnmanagedType.LPUTF8Str)] string virtualPath);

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
            [MarshalAs(UnmanagedType.LPUTF8Str)] string virtualPath,
            [MarshalAs(UnmanagedType.LPUTF8Str)] string destPath);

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
            [MarshalAs(UnmanagedType.LPUTF8Str)] string profileName);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_subscribe_prefetch_shard(
            IntPtr engine, [MarshalAs(UnmanagedType.LPUTF8Str)] string shardId);

        [DllImport(LibName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_unsubscribe_prefetch_shard(
            IntPtr engine, [MarshalAs(UnmanagedType.LPUTF8Str)] string shardId);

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
            Check(NativeMethods.casvfs_file_tags(engine, virtualPath, null, UIntPtr.Zero, out UIntPtr len));
            var buf = new byte[(int)len.ToUInt64() + 1];
            Check(NativeMethods.casvfs_file_tags(engine, virtualPath, buf, (UIntPtr)buf.Length, out len));
            return Decode(buf, len);
        }

        public static string[] GetFilesByTag(IntPtr engine, string tag)
        {
            Check(NativeMethods.casvfs_list_files_by_tag(engine, tag, null, UIntPtr.Zero, out UIntPtr len));
            var buf = new byte[(int)len.ToUInt64() + 1];
            Check(NativeMethods.casvfs_list_files_by_tag(engine, tag, buf, (UIntPtr)buf.Length, out len));
            return Decode(buf, len);
        }

        // One shard this install needs. The native side answers with tab-separated lines, so
        // the parse stays here instead of leaking a struct layout across the ABI.
        public sealed class ShardPlanEntry
        {
            public string ShardId = string.Empty;
            public uint KeyId;
            public uint CompressedLen;
            public override string ToString() =>
                $"{ShardId} (key {KeyId}, {CompressedLen} B)";
        }

        public static ShardPlanEntry[] PlanShards(IntPtr engine, byte[] rootBytes, bool includeAll)
        {
            Check(NativeMethods.casvfs_plan_shards_bytes(
                engine, rootBytes, (UIntPtr)rootBytes.Length, includeAll ? 1 : 0,
                null, UIntPtr.Zero, out UIntPtr len));
            var buf = new byte[(int)len.ToUInt64() + 1];
            Check(NativeMethods.casvfs_plan_shards_bytes(
                engine, rootBytes, (UIntPtr)rootBytes.Length, includeAll ? 1 : 0,
                buf, (UIntPtr)buf.Length, out len));
            var lines = Decode(buf, len);
            if (lines.Length == 1 && lines[0].Length == 0) return Array.Empty<ShardPlanEntry>();
            var entries = new ShardPlanEntry[lines.Length];
            for (int i = 0; i < lines.Length; i++)
            {
                var parts = lines[i].Split('\t');
                if (parts.Length != 3)
                    throw new InvalidOperationException($"Malformed shard plan line: {lines[i]}");
                entries[i] = new ShardPlanEntry
                {
                    ShardId = parts[0],
                    KeyId = uint.Parse(parts[1], System.Globalization.CultureInfo.InvariantCulture),
                    CompressedLen = uint.Parse(parts[2], System.Globalization.CultureInfo.InvariantCulture),
                };
            }
            return entries;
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
                engine, rootBytes, (UIntPtr)rootBytes.Length, profileName));
        }

        public static void SubscribePrefetchShard(IntPtr engine, string shardId)
        {
            Check(NativeMethods.casvfs_subscribe_prefetch_shard(engine, shardId));
        }

        public static void UnsubscribePrefetchShard(IntPtr engine, string shardId)
        {
            Check(NativeMethods.casvfs_unsubscribe_prefetch_shard(engine, shardId));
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
            _file = NativeMethods.casvfs_open(_engine, virtualPath);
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
