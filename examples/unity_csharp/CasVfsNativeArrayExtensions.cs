// Optional Unity binding. Enable unsafe code in the assembly containing this file.
#if UNITY_2018_1_OR_NEWER
using System;
using Unity.Collections;
using Unity.Collections.LowLevel.Unsafe;

namespace CasVfs
{
    public static class CasVfsNativeArrayExtensions
    {
        /// <summary>Reads into buffer starting at offset and advances the stream position.</summary>
        public static int Read(this CasVfsStream stream, NativeArray<byte> buffer, int offset, int count)
        {
            if (stream == null) throw new ArgumentNullException(nameof(stream));
            return stream.Read(Destination(buffer, offset, count), count);
        }

        /// <summary>Reads at file position into buffer[offset..] without moving the stream position.</summary>
        public static int ReadAt(this CasVfsStream stream, long position, NativeArray<byte> buffer,
            int offset, int count)
        {
            if (stream == null) throw new ArgumentNullException(nameof(stream));
            return stream.ReadAt(position, Destination(buffer, offset, count), count);
        }

        private static unsafe IntPtr Destination(NativeArray<byte> buffer, int offset, int count)
        {
            if (!buffer.IsCreated) throw new ArgumentException("Buffer is not created.", nameof(buffer));
            if (offset < 0 || offset > buffer.Length) throw new ArgumentOutOfRangeException(nameof(offset));
            if (count < 0 || count > buffer.Length - offset) throw new ArgumentOutOfRangeException(nameof(count));
            return count == 0 ? IntPtr.Zero : IntPtr.Add((IntPtr)buffer.GetUnsafePtr(), offset);
        }
    }
}
#endif
