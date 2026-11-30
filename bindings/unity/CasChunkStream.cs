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
