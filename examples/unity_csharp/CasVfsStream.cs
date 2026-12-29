// A read-only System.IO.Stream over a virtual file, so casvfs can feed AssetBundle.LoadFromStream
// and anything else that wants a Stream.
//
// The whole point is that the file never has to exist on disk: reads go through the engine, which
// pulls the bytes out of content-addressed chunks in the local store.
//
// The stream owns the file handle. Finish outstanding reads and dispose the stream
// before destroying the caller-owned engine.

using System;
using System.IO;
using System.Runtime.InteropServices;

namespace CasVfs
{
    public sealed class CasVfsStream : Stream
    {
        private readonly IntPtr _engine;
        private sealed class FileHandle : SafeHandle
        {
            public FileHandle() : base(IntPtr.Zero, true) { }
            public override bool IsInvalid => handle == IntPtr.Zero;
            public void Initialize(IntPtr file) => SetHandle(file);
            protected override bool ReleaseHandle()
            {
                Native.casvfs_close(handle);
                return true;
            }
        }

        private readonly FileHandle _file = new FileHandle();
        private readonly long _length;
        private readonly string _path;
        private long _position;
        private volatile bool _disposed;

        /// <summary>
        /// Opens <paramref name="virtualPath"/> and wraps it. Throws CasVfsException when the path
        /// is unknown or its envelope is locked.
        /// </summary>
        public CasVfsStream(IntPtr engine, string virtualPath)
            : this(engine, virtualPath ?? throw new ArgumentNullException(nameof(virtualPath)), 0, null) { }

        /// <summary>Pass a cached mapping hash to reject stale IDs atomically during open.</summary>
        public CasVfsStream(IntPtr engine, uint fileId, byte[] expectedMapping = null)
            : this(engine, null, fileId, expectedMapping) { }

        private CasVfsStream(IntPtr engine, string path, uint id, byte[] mapping)
        {
            if (engine == IntPtr.Zero) throw new ArgumentNullException(nameof(engine));
            if (mapping != null && mapping.Length != 32) throw new ArgumentException("Expected 32 bytes.", nameof(mapping));
            _engine = engine;
            _path = path;
            _fileId = id;
            var file = path != null ? Native.casvfs_open_by_path(engine, Native.Utf8(path))
                : mapping == null ? Native.casvfs_open_by_id(engine, id)
                : Native.casvfs_open_by_id_checked(engine, id, mapping);
            _file.Initialize(file);
            if (_file.IsInvalid)
                throw new CasVfsException(Native.ERR_NOT_FOUND, "cannot open '" + Name + "': " + Native.LastError());
            var size = Native.casvfs_file_size(file);
            if (size > long.MaxValue)
            {
                _file.Dispose();
                throw new CasVfsException(Native.ERR_CORRUPT, "file '" + Name + "' exceeds Stream size");
            }
            _length = (long)size;
        }

        private readonly uint _fileId;
        private string Name => _path ?? ("FileId " + _fileId);

        public static void SetCacheCapacity(IntPtr engine, uint bytes) =>
            Native.ThrowIfFailed(Native.casvfs_set_cache_capacity(engine, (UIntPtr)bytes), "set_cache_capacity");

        public static void ClearReadCache(IntPtr engine) =>
            Native.ThrowIfFailed(Native.casvfs_clear_read_cache(engine), "clear_read_cache");

        /// <summary>For memory pressure. May ask the process allocator to return unused pages.</summary>
        public static void TrimMemory(IntPtr engine) =>
            Native.ThrowIfFailed(Native.casvfs_trim_memory(engine), "trim_memory");

        public static void ReleaseTargetCache(IntPtr target) =>
            Native.casvfs_target_release_cache(target);

        public static void LoadFileIndex(IntPtr engine, byte[] index)
        {
            if (index == null) throw new ArgumentNullException(nameof(index));
            Native.ThrowIfFailed(Native.casvfs_load_file_index(engine, index, (UIntPtr)index.Length), "load_file_index");
        }

        public static byte[] CurrentFileMappingHash(IntPtr engine)
        {
            var hash = new byte[32];
            Native.ThrowIfFailed(Native.casvfs_current_file_mapping_hash(engine, hash), "current_file_mapping_hash");
            return hash;
        }

        public static byte[] TargetFileMappingHash(IntPtr target)
        {
            var hash = new byte[32];
            Native.ThrowIfFailed(Native.casvfs_target_file_mapping_hash(target, hash), "target_file_mapping_hash");
            return hash;
        }

        public static uint ResolveFileId(IntPtr engine, string path)
        {
            Native.ThrowIfFailed(Native.casvfs_resolve_file_id(engine, Native.Utf8(path), out var id), "resolve_file_id");
            return id;
        }

        public static uint[] ListFileIds(IntPtr engine, string tag = null)
        {
            var name = Native.Utf8(tag);
            Native.ThrowIfFailed(Native.casvfs_list_file_ids(engine, name, null, UIntPtr.Zero, out var count), "list_file_ids");
            var ids = new uint[checked((int)count.ToUInt64())];
            if (ids.Length == 0) return ids;
            Native.ThrowIfFailed(Native.casvfs_list_file_ids(engine, name, ids, count, out var n), "list_file_ids");
            if (n != count) Array.Resize(ref ids, checked((int)n.ToUInt64()));
            return ids;
        }

        public static string[] ListFilePaths(IntPtr engine, string tag = null) =>
            SplitList(Query(engine, Native.Utf8(tag), Native.casvfs_list_file_paths));

        private static bool ReadFlag(int rc, string operation)
        {
            if (rc < 0) Native.ThrowIfFailed(rc, operation);
            return rc == 1;
        }

        public static bool FileExists(IntPtr engine, string virtualPath) =>
            ReadFlag(Native.casvfs_file_exists_by_path(engine, Native.Utf8(virtualPath)), "file_exists_by_path");

        public static bool FileExists(IntPtr engine, uint id) =>
            ReadFlag(Native.casvfs_file_exists_by_id(engine, id), "file_exists_by_id");

        public static ulong FileSize(IntPtr engine, string virtualPath)
        {
            Native.ThrowIfFailed(Native.casvfs_file_size_by_path(engine, Native.Utf8(virtualPath), out var size), "file_size_by_path");
            return size;
        }

        public static ulong FileSize(IntPtr engine, uint id)
        {
            Native.ThrowIfFailed(Native.casvfs_file_size_by_id(engine, id, out var size), "file_size_by_id");
            return size;
        }

        public static bool IsFileReady(IntPtr engine, string virtualPath) =>
            ReadFlag(Native.casvfs_is_file_ready_by_path(engine, Native.Utf8(virtualPath)), "is_file_ready_by_path");

        public static bool IsFileReady(IntPtr engine, uint id) =>
            ReadFlag(Native.casvfs_is_file_ready_by_id(engine, id), "is_file_ready_by_id");

        public static ulong MissingBytes(IntPtr engine, string virtualPath)
        {
            Native.ThrowIfFailed(Native.casvfs_file_missing_bytes_by_path(engine, Native.Utf8(virtualPath), out var size), "file_missing_bytes_by_path");
            return size;
        }

        public static ulong MissingBytes(IntPtr engine, uint id)
        {
            Native.ThrowIfFailed(Native.casvfs_file_missing_bytes_by_id(engine, id, out var size), "file_missing_bytes_by_id");
            return size;
        }

        public static void AddPlanFile(IntPtr plan, string virtualPath) =>
            Native.ThrowIfFailed(Native.casvfs_plan_add_file_by_path(plan, Native.Utf8(virtualPath)), "plan_add_file_by_path");

        public static void AddPlanFile(IntPtr plan, uint id) =>
            Native.ThrowIfFailed(Native.casvfs_plan_add_file_by_id(plan, id), "plan_add_file_by_id");

        public static void ExtractToFile(IntPtr engine, string virtualPath, string destination) =>
            Native.ThrowIfFailed(Native.casvfs_extract_to_file_by_path(engine, Native.Utf8(virtualPath), Native.Utf8(destination)), "extract_to_file_by_path");

        public static void ExtractToFile(IntPtr engine, uint id, string destination) =>
            Native.ThrowIfFailed(Native.casvfs_extract_to_file_by_id(engine, id, Native.Utf8(destination)), "extract_to_file_by_id");

        private delegate int StringQuery<T>(IntPtr engine, T key, byte[] buf, UIntPtr cap, out UIntPtr length);

        private static string Query<T>(IntPtr engine, T key, StringQuery<T> query)
        {
            Native.ThrowIfFailed(query(engine, key, null, UIntPtr.Zero, out var size), "file query");
            var bytes = new byte[checked((int)size.ToUInt64() + 1)];
            Native.ThrowIfFailed(query(engine, key, bytes, (UIntPtr)bytes.Length, out size), "file query");
            return System.Text.Encoding.UTF8.GetString(bytes, 0, checked((int)size.ToUInt64()));
        }

        private static string[] SplitList(string text) =>
            text.Split(new[] { '\n' }, StringSplitOptions.RemoveEmptyEntries);

        public static string EnsureExternal(IntPtr engine, string virtualPath) =>
            Query(engine, Native.Utf8(virtualPath), Native.casvfs_ensure_external_by_path);

        public static string EnsureExternal(IntPtr engine, uint id) =>
            Query(engine, id, Native.casvfs_ensure_external_by_id);

        public static string GetExternalPath(IntPtr engine, string virtualPath) =>
            Query(engine, Native.Utf8(virtualPath), Native.casvfs_get_external_path_by_path);

        public static string GetExternalPath(IntPtr engine, uint id) =>
            Query(engine, id, Native.casvfs_get_external_path_by_id);

        public static string[] FileTags(IntPtr engine, string virtualPath) =>
            SplitList(Query(engine, Native.Utf8(virtualPath), Native.casvfs_file_tags_by_path));

        public static string[] FileTags(IntPtr engine, uint id) =>
            SplitList(Query(engine, id, Native.casvfs_file_tags_by_id));

        public override bool CanRead => !_disposed;
        public override bool CanSeek => !_disposed;
        public override bool CanWrite => false;
        public override long Length
        {
            get
            {
                ThrowIfDisposed();
                return _length;
            }
        }

        public override long Position
        {
            get
            {
                ThrowIfDisposed();
                return _position;
            }
            set
            {
                ThrowIfDisposed();
                if (value < 0) throw new ArgumentOutOfRangeException(nameof(value));
                _position = value;
            }
        }

        public override int Read(byte[] buffer, int offset, int count)
        {
            ThrowIfDisposed();
            if (buffer == null) throw new ArgumentNullException(nameof(buffer));
            if (offset < 0 || count < 0 || offset > buffer.Length - count)
                throw new ArgumentOutOfRangeException(nameof(count));

            if (count == 0 || _position >= _length) return 0;

            var pin = GCHandle.Alloc(buffer, GCHandleType.Pinned);
            try
            {
                return Read(IntPtr.Add(pin.AddrOfPinnedObject(), offset), count);
            }
            finally
            {
                pin.Free();
            }
        }

        /// <summary>Reads into caller-owned memory and advances Position by the bytes read.</summary>
        /// <remarks>Keep dst writable for count bytes until this call returns.</remarks>
        public int Read(IntPtr dst, int count)
        {
            var got = ReadAt(_position, dst, count);
            _position += got;
            return got;
        }

        /// <summary>Reads at an absolute file offset without changing Position. Returns zero at EOF.</summary>
        /// <remarks>Keep dst writable for count bytes until this call returns. No pointer is retained.</remarks>
        public int ReadAt(long position, IntPtr dst, int count)
        {
            ThrowIfDisposed();
            if (position < 0) throw new ArgumentOutOfRangeException(nameof(position));
            if (count < 0) throw new ArgumentOutOfRangeException(nameof(count));
            if (count == 0) return 0;
            if (dst == IntPtr.Zero) throw new ArgumentNullException(nameof(dst));
            if (position >= _length) return 0;

            var want = Math.Min(count, _length - position);
            long got;
            bool acquired = false;
            try
            {
                // Hold a reference across P/Invoke even if another thread disposes the stream.
                _file.DangerousAddRef(ref acquired);
                got = Native.casvfs_read_at(_engine, _file.DangerousGetHandle(), (ulong)position,
                                            dst, (UIntPtr)(ulong)want);
            }
            finally
            {
                if (acquired) _file.DangerousRelease();
            }
            if (got < 0)
            {
                throw new CasVfsException((int)got,
                    "read '" + Name + "' at " + position + ": " + Native.LastError());
            }
            return (int)got;
        }

        public override long Seek(long offset, SeekOrigin origin)
        {
            ThrowIfDisposed();
            long target;
            switch (origin)
            {
                case SeekOrigin.Begin: target = offset; break;
                case SeekOrigin.Current: target = _position + offset; break;
                case SeekOrigin.End: target = _length + offset; break;
                default: throw new ArgumentOutOfRangeException(nameof(origin));
            }
            if (target < 0) throw new IOException("seek before the beginning of '" + Name + "'");
            _position = target;
            return _position;
        }

        public override void Flush() { }

        public override void SetLength(long value) =>
            throw new NotSupportedException("casvfs streams are read-only");

        public override void Write(byte[] buffer, int offset, int count) =>
            throw new NotSupportedException("casvfs streams are read-only");

        protected override void Dispose(bool disposing)
        {
            _disposed = true;
            _file.Dispose();
            base.Dispose(disposing);
        }

        private void ThrowIfDisposed()
        {
            if (_disposed) throw new ObjectDisposedException(nameof(CasVfsStream));
        }
    }
}
