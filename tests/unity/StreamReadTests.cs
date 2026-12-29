using System;
using System.Runtime.InteropServices;
#if UNITY_2018_1_OR_NEWER
using Unity.Collections;
#endif

namespace CasVfs.Tests
{
    // Run with a mounted file of at least 16 bytes and its original contents.
    public static class StreamReadTests
    {
        private static void Check(bool ok)
        {
            if (!ok) throw new Exception("Unexpected stream read result");
        }

        private static void Throws<T>(Action action) where T : Exception
        {
            try { action(); }
            catch (T) { return; }
            throw new Exception("Expected " + typeof(T).Name);
        }

#if UNITY_ANDROID && !UNITY_EDITOR
        // A plaintext, named file in StreamingAssets/seed with an empty writable store.
        public static void RunAndroidSeed(string storageDir, string path, byte[] expected)
        {
            var engine = Native.CreateWithAndroidSeed(storageDir, "seed", 0, UIntPtr.Zero,
                new Native.ReadOptions());
            if (engine == IntPtr.Zero) throw new Exception(Native.LastError());
            try { RunById(engine, path, expected); }
            finally { Native.casvfs_destroy(engine); }
        }
#endif

        public static void RunById(IntPtr engine, string path, byte[] expected)
        {
            var hash = CasVfsStream.CurrentFileMappingHash(engine);
            var id = CasVfsStream.ResolveFileId(engine, path);
            foreach (var file in new FileRef[] { path, id })
            {
                Check(CasVfsStream.FileExists(engine, file) && CasVfsStream.IsFileReady(engine, file));
                Check(CasVfsStream.FileSize(engine, file) == (ulong)expected.Length);
                Check(CasVfsStream.MissingBytes(engine, file) == 0);
                using (var stream = new CasVfsStream(engine, file))
                    Check(stream.Length == expected.Length);
            }
            Check(Array.IndexOf(CasVfsStream.ListFilePaths(engine), path) >= 0);
            Check(Array.IndexOf(CasVfsStream.ListFileIds(engine), id) >= 0);
            Check(string.Join("\n", CasVfsStream.FileTags(engine, path)) ==
                  string.Join("\n", CasVfsStream.FileTags(engine, id)));
            Throws<ArgumentNullException>(() => new CasVfsStream(engine, (string)null).Dispose());
            Throws<ArgumentException>(() => CasVfsStream.FileExists(engine, default(FileRef)));
            Throws<ArgumentException>(() => new CasVfsStream(engine, path, hash).Dispose());
            Throws<ArgumentException>(() => new CasVfsStream(engine, id, new byte[31]).Dispose());
            using (var stream = new CasVfsStream(engine, id, hash))
            {
                CasVfsStream.SetCacheCapacity(engine, 0);
                CasVfsStream.ClearReadCache(engine);
                CasVfsStream.TrimMemory(engine);
                CasVfsStream.SetCacheCapacity(engine, 16u << 20);
                var bytes = new byte[expected.Length];
                Check(stream.Read(bytes, 0, bytes.Length) == bytes.Length);
                for (int i = 0; i < bytes.Length; ++i) Check(bytes[i] == expected[i]);
            }
            hash[0] ^= 1;
            Throws<CasVfsException>(() => new CasVfsStream(engine, id, hash).Dispose());
        }

        public static void Run(IntPtr engine, string path, byte[] expected)
        {
            var stream = new CasVfsStream(engine, path);
            using (stream)
            {
                Check(stream.Length == expected.Length && expected.Length >= 16);
                var bytes = new byte[10];
                Check(stream.Read(bytes, 1, 8) == 8 && stream.Position == 8);
                for (int i = 0; i < 8; ++i) Check(bytes[i + 1] == expected[i]);
                Check(bytes[0] == 0 && bytes[9] == 0);
                Throws<ArgumentOutOfRangeException>(() => { _ = stream.Read(bytes, int.MaxValue, 1); });

                var mem = Marshal.AllocHGlobal(10);
                try
                {
                    var dst = IntPtr.Add(mem, 1);
                    Marshal.WriteByte(mem, 0, 123);
                    Marshal.WriteByte(mem, 9, 234);
                    stream.Position = 3;
                    Check(stream.Read(dst, 8) == 8 && stream.Position == 11);
                    for (int i = 0; i < 8; ++i) Check(Marshal.ReadByte(dst, i) == expected[3 + i]);
                    Check(stream.ReadAt(stream.Length - 2, dst, 8) == 2 && stream.Position == 11);
                    Check(Marshal.ReadByte(dst) == expected[expected.Length - 2]);
                    Check(Marshal.ReadByte(dst, 2) == expected[5]);
                    Check(Marshal.ReadByte(mem) == 123 && Marshal.ReadByte(mem, 9) == 234);
                    Check(stream.ReadAt(long.MaxValue, dst, 8) == 0 && stream.Position == 11);
                    Check(stream.Read(IntPtr.Zero, 0) == 0 && stream.Position == 11);
                    Throws<ArgumentNullException>(() => stream.Read(IntPtr.Zero, 1));
                    Throws<ArgumentOutOfRangeException>(() => stream.ReadAt(-1, dst, 1));
                    Throws<ArgumentOutOfRangeException>(() => stream.Read(dst, -1));
                    Check(stream.Position == 11);
                    stream.Position = stream.Length - 1;
                    Check(stream.Read(dst, 8) == 1 && stream.Read(dst, 8) == 0);
                    Check(stream.Position == stream.Length);
                }
                finally { Marshal.FreeHGlobal(mem); }

#if UNITY_2018_1_OR_NEWER
                var buffer = new NativeArray<byte>(10, Allocator.Temp);
                try
                {
                    buffer[0] = 123;
                    buffer[9] = 234;
                    stream.Position = 2;
                    Check(stream.Read(buffer, 1, 8) == 8 && stream.Position == 10);
                    for (int i = 0; i < 8; ++i) Check(buffer[i + 1] == expected[i + 2]);
                    Check(stream.ReadAt(7, buffer, 1, 8) == 8 && stream.Position == 10);
                    for (int i = 0; i < 8; ++i) Check(buffer[i + 1] == expected[i + 7]);
                    Check(buffer[0] == 123 && buffer[9] == 234);
                    Check(stream.Read(buffer, 10, 0) == 0);
                    Throws<ArgumentOutOfRangeException>(() => stream.Read(buffer, -1, 1));
                    Throws<ArgumentOutOfRangeException>(() => stream.ReadAt(0, buffer, 1, int.MaxValue));
                    Throws<ArgumentException>(() => stream.Read(default(NativeArray<byte>), 0, 1));
                }
                finally { buffer.Dispose(); }
#endif
            }
            var shared = new CasVfsStream(engine, path);
            var ptr = Marshal.AllocHGlobal(1);
            try
            {
                System.Threading.Tasks.Parallel.Invoke(
                    () => {
                        try { Check(shared.ReadAt(0, ptr, 1) == 1 && Marshal.ReadByte(ptr) == expected[0]); }
                        catch (ObjectDisposedException) { }
                    },
                    shared.Dispose, shared.Dispose);
                Check(!shared.CanRead);
            }
            finally { Marshal.FreeHGlobal(ptr); }
            Throws<ObjectDisposedException>(() => stream.Read(IntPtr.Zero, 0));
            Throws<ObjectDisposedException>(() => stream.ReadAt(0, IntPtr.Zero, 0));
        }
    }
}
