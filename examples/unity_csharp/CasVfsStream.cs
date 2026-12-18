// A read-only System.IO.Stream over a virtual file, so casvfs can feed AssetBundle.LoadFromStream
// and anything else that wants a Stream.
//
// The whole point is that the file never has to exist on disk: reads go through the engine, which
// pulls the bytes out of content-addressed chunks in the local store.
//
// Ownership: this Stream owns neither the engine nor the file handle's lifetime beyond its own
// Dispose - dispose the Stream before destroying the engine.

using System;
using System.IO;
using System.Runtime.InteropServices;

namespace CasVfs
{
    public sealed class CasVfsStream : Stream
    {
        private readonly IntPtr _engine;
        private readonly IntPtr _file;
        private readonly long _length;
        private readonly string _path;
        private long _position;
        private bool _disposed;

        /// <summary>
        /// Opens <paramref name="virtualPath"/> and wraps it. Throws CasVfsException when the path
        /// is unknown or its envelope is locked - check IsFileReady first to distinguish.
        /// </summary>
        public CasVfsStream(IntPtr engine, string virtualPath)
        {
            if (engine == IntPtr.Zero) throw new ArgumentNullException(nameof(engine));
            _engine = engine;
            _path = virtualPath;

            var pathBytes = Native.Utf8(virtualPath);
            _file = Native.casvfs_open(engine, pathBytes);
            if (_file == IntPtr.Zero)
            {
                throw new CasVfsException(Native.ERR_NOT_FOUND,
                    "cannot open '" + virtualPath + "': " + Native.LastError());
            }
            var size = Native.casvfs_file_size(_file);
            if (size > long.MaxValue) throw new CasVfsException(Native.ERR_CORRUPT,
                "file '" + virtualPath + "' reports " + size + " bytes, beyond what a Stream can address");
            _length = (long)size;
        }

        /// <summary>True when every chunk the file needs is already in the store.</summary>
        /// <remarks>
        /// This entry point answers with 1 for ready and 0 for not ready, not with CASVFS_OK.
        /// Comparing against Native.OK inverted the answer for every caller.
        /// </remarks>
        public static bool IsFileReady(IntPtr engine, string virtualPath)
        {
            int rc = Native.casvfs_is_file_ready(engine, Native.Utf8(virtualPath));
            if (rc < 0) throw new CasVfsException(rc, "casvfs_is_file_ready failed");
            return rc == 1;
        }

        /// <summary>How many bytes this file is still missing, or 0 when it is complete.</summary>
        public static ulong MissingBytes(IntPtr engine, string virtualPath)
        {
            int rc = Native.casvfs_file_missing_bytes(engine, Native.Utf8(virtualPath), out var missing);
            // Without this the caller cannot tell "nothing missing" from "the call failed", and an
            // out parameter left untouched by a failure reads as a complete file.
            if (rc < 0) throw new CasVfsException(rc, "casvfs_file_missing_bytes failed");
            return missing;
        }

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
            var got = Native.casvfs_read_at(_engine, _file, (ulong)position, dst, (UIntPtr)(ulong)want);
            if (got < 0)
            {
                throw new CasVfsException((int)got,
                    "read '" + _path + "' at " + position + ": " + Native.LastError());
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
            if (target < 0) throw new IOException("seek before the beginning of '" + _path + "'");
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
            if (!_disposed)
            {
                Native.casvfs_close(_file);
                _disposed = true;
            }
            base.Dispose(disposing);
        }

        private void ThrowIfDisposed()
        {
            if (_disposed) throw new ObjectDisposedException(nameof(CasVfsStream));
        }
    }
}
