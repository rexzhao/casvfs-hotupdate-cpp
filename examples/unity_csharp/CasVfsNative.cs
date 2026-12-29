// P/Invoke declarations for casvfs, trimmed to what a Unity client actually calls.
//
// Two things about this binding are not obvious and cost an afternoon each if you guess:
//
//   1. .NET Standard 2.0 has no UnmanagedType.LPUTF8Str, so every `const char*` is declared as a
//      byte[] and marshalled by hand through Utf8(). The array must be NUL-terminated.
//   2. casvfs_read_at returns the byte count (>= 0, 0 at EOF), not an error flag. A `== 0` check
//      reads as "success" only for a zero-length read.
//
// Drop this file and CasVfsStream.cs next to your Unity scripts, and place casvfs.dll (Windows),
// libcasvfs.so (Android) or casvfs.bundle / libcasvfs.dylib (Apple) under Assets/Plugins/<platform>.

using System;
using System.Runtime.InteropServices;
using System.Text;

namespace CasVfs
{
    internal static class Native
    {
        private const string Lib = "casvfs";

        // Android loads .so files from the APK; iOS and consoles need static linking, where the
        // DllImport attribute is ignored and the symbols must be linked in directly.
#if UNITY_IOS && !UNITY_EDITOR
        private const string LibResolved = "__Internal";
#else
        private const string LibResolved = Lib;
#endif

        public const int OK = 0;
        public const int ERR_INVALID_ARG = -1;
        public const int ERR_IO = -2;
        public const int ERR_NOT_FOUND = -3;
        public const int ERR_CRYPTO = -4;
        public const int ERR_CORRUPT = -5;
        public const int ERR_INTERNAL = -6;
        public const int ERR_BUSY = -7;
        public const int ERR_CANCELLED = -8;

        // ---- strings -----------------------------------------------------------------------

        /// <summary>UTF-8, NUL-terminated. Keep the returned array alive for the duration of the call.</summary>
        public static byte[] Utf8(string s)
        {
            if (s == null) return null;
            var len = Encoding.UTF8.GetByteCount(s);
            var bytes = new byte[len + 1];
            Encoding.UTF8.GetBytes(s, 0, s.Length, bytes, 0);
            bytes[len] = 0;
            return bytes;
        }

        /// <summary>Rejects a byte[] too short for a fixed-size native buffer.</summary>
        internal static void RequireBytes(byte[] buf, int need, string name)
        {
            if (buf == null) throw new ArgumentNullException(name);
            if (buf.Length < need) throw new ArgumentException($"must be at least {need} bytes", name);
        }

        /// <summary>The reason the last call on this thread failed, or an empty string.</summary>
        /// <remarks>
        /// Read as UTF-8 rather than through Marshal.PtrToStringAnsi: that decodes with the process
        /// ANSI code page, so a message naming a Chinese storage path arrives as mojibake - or as
        /// U+FFFD - on any machine whose locale does not match the text. The library always emits
        /// UTF-8, and .NET Standard 2.0 has no built-in UTF-8 marshalling to use instead.
        /// </remarks>
        public static string LastError()
        {
            IntPtr p = casvfs_last_error();
            if (p == IntPtr.Zero) return string.Empty;

            int length = 0;
            while (Marshal.ReadByte(p, length) != 0) length++;
            if (length == 0) return string.Empty;

            var bytes = new byte[length];
            Marshal.Copy(p, bytes, 0, length);
            return Encoding.UTF8.GetString(bytes);
        }

        public static void ThrowIfFailed(int rc, string what)
        {
            if (rc == OK) return;
            var why = LastError();
            throw new CasVfsException(rc, string.IsNullOrEmpty(why) ? what : what + ": " + why);
        }

        // ---- engine ------------------------------------------------------------------------

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr casvfs_create(byte[] storageDir, ulong maxVolumeBytes, UIntPtr cacheBytes);

        [StructLayout(LayoutKind.Sequential)]
        public struct InitialKey
        {
            public uint KeyId;
            [MarshalAs(UnmanagedType.ByValArray, SizeConst = 32)]
            public byte[] Key32;
        }

        public enum ReadBackend { Auto, Pread, Mmap }
        // Parallel trades peak memory for faster startup. Serial uses no mount worker.
        public enum MountMode { Balanced, Parallel, Serial }

        [StructLayout(LayoutKind.Sequential)]
        public struct ReadOptions
        {
            public ReadBackend Backend;
            public UIntPtr MmapWindowBytes;
            public UIntPtr MmapCacheBytes;
            internal IntPtr AndroidJavaVm;
            internal IntPtr AndroidAssetManager;
            public MountMode Mount;
            public bool SeedChunksOnly;
        }

        // Exact casvfs_read_options_t layout. Mount is a separate native argument.
        [StructLayout(LayoutKind.Sequential)]
        private struct NativeReadOptions
        {
            public ReadBackend Backend;
            public UIntPtr MmapWindowBytes;
            public UIntPtr MmapCacheBytes;
            public IntPtr AndroidJavaVm;
            public IntPtr AndroidAssetManager;
            public int SeedChunksOnly;
        }

        public static IntPtr casvfs_create_with_options(byte[] storageDir, byte[] seedDir,
            ulong maxVolumeBytes, UIntPtr cacheBytes, ReadOptions options, params InitialKey[] keys)
        {
            if (keys == null) throw new ArgumentNullException(nameof(keys));
            foreach (var key in keys) RequireBytes(key.Key32, 32, nameof(keys));
            var native = new NativeReadOptions
            {
                Backend = options.Backend,
                MmapWindowBytes = options.MmapWindowBytes,
                MmapCacheBytes = options.MmapCacheBytes,
                AndroidJavaVm = options.AndroidJavaVm,
                AndroidAssetManager = options.AndroidAssetManager,
                SeedChunksOnly = options.SeedChunksOnly ? 1 : 0
            };
            return casvfs_create_with_options_native(storageDir, seedDir, maxVolumeBytes,
                cacheBytes, keys, (UIntPtr)keys.Length, ref native, options.Mount);
        }

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl, EntryPoint = "casvfs_create_with_mount_mode")]
        private static extern IntPtr casvfs_create_with_options_native(byte[] storageDir, byte[] seedDir,
            ulong maxVolumeBytes, UIntPtr cacheBytes, [In] InitialKey[] keys, UIntPtr keyCount,
            ref NativeReadOptions options, MountMode mountMode);

#if UNITY_ANDROID && !UNITY_EDITOR
        // For Assets/StreamingAssets/seed pass "seed", without the jar URL or assets/ prefix.
        public static IntPtr CreateWithAndroidSeed(string storageDir, string seedDir,
            ulong maxVolumeBytes, UIntPtr cacheBytes, ReadOptions options, params InitialKey[] keys)
        {
            using (var player = new UnityEngine.AndroidJavaClass("com.unity3d.player.UnityPlayer"))
            using (var activity = player.GetStatic<UnityEngine.AndroidJavaObject>("currentActivity"))
            using (var assets = activity.Call<UnityEngine.AndroidJavaObject>("getAssets"))
            {
#if UNITY_2022_2_OR_NEWER
                options.AndroidJavaVm = UnityEngine.AndroidJNI.GetJavaVM();
#else
                using (var bridge = new UnityEngine.AndroidJavaClass("com.casvfs.unity.CasVfsBridge"))
                    options.AndroidJavaVm = new IntPtr(bridge.CallStatic<long>("getJavaVM"));
#endif
                options.AndroidAssetManager = assets.GetRawObject();
                return casvfs_create_with_options(Utf8(storageDir), Utf8(seedDir), maxVolumeBytes,
                    cacheBytes, options, keys);
            }
        }
#endif

        public static IntPtr casvfs_create_with_keys(byte[] storageDir, byte[] seedDir,
            ulong maxVolumeBytes, UIntPtr cacheBytes, params InitialKey[] keys)
        {
            if (keys == null) throw new ArgumentNullException(nameof(keys));
            foreach (var key in keys) RequireBytes(key.Key32, 32, nameof(keys));
            return casvfs_create_with_keys_native(storageDir, seedDir, maxVolumeBytes,
                cacheBytes, keys, (UIntPtr)keys.Length);
        }

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl, EntryPoint = "casvfs_create_with_keys")]
        private static extern IntPtr casvfs_create_with_keys_native(byte[] storageDir, byte[] seedDir,
            ulong maxVolumeBytes, UIntPtr cacheBytes, [In] InitialKey[] keys, UIntPtr keyCount);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern void casvfs_destroy(IntPtr engine);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int casvfs_set_cache_capacity(IntPtr engine, UIntPtr bytes);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int casvfs_clear_read_cache(IntPtr engine);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int casvfs_trim_memory(IntPtr engine);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern void casvfs_target_release_cache(IntPtr target);

        // Fixed-size byte[] arguments are checked before the call. The native side writes exactly
        // the declared number of bytes, so a short array is not a clean failure at the boundary -
        // it is an overwrite of whatever follows it in the GC heap.
        public static int casvfs_add_key(IntPtr engine, uint keyId, byte[] key32)
        {
            RequireBytes(key32, 32, nameof(key32));
            return casvfs_add_key_native(engine, keyId, key32);
        }

        // EntryPoint is required, not optional: P/Invoke looks up the managed method name by
        // default, and the C ABI exports casvfs_add_key, not casvfs_add_key_native.
        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl,
            EntryPoint = "casvfs_add_key")]
        private static extern int casvfs_add_key_native(IntPtr engine, uint keyId, byte[] key32);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_remove_key(IntPtr engine, uint keyId);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr casvfs_last_error();

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern uint casvfs_mounted_version(IntPtr engine);

        public static int casvfs_current_content_hash(IntPtr engine, byte[] outHash32)
        {
            RequireBytes(outHash32, 32, nameof(outHash32));
            return casvfs_current_content_hash_native(engine, outHash32);
        }

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl,
            EntryPoint = "casvfs_current_content_hash")]
        private static extern int casvfs_current_content_hash_native(IntPtr engine, byte[] outHash32);

        // ---- target ------------------------------------------------------------------------

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr casvfs_target_create(byte[] manifestBytes, UIntPtr manifestLen);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr casvfs_target_from_mounted(IntPtr engine);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_target_add_patch(IntPtr target, byte[] patchBytes, UIntPtr patchLen);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern void casvfs_target_destroy(IntPtr target);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern uint casvfs_target_tip_version(IntPtr target);

        // Two-call sizing: call with null / 0 to learn the length, then allocate and call again.
        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_target_manifest(IntPtr target, byte[] outBuf, UIntPtr cap, out UIntPtr outLen);

        // Pointers are borrowed for one callback. Path is null for pathless manifests.
        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        public delegate int TargetFileVisitor(IntPtr context, uint fileId, uint keyId,
            IntPtr path, ulong size, IntPtr tags, UIntPtr tagCount);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_target_visit_files(IntPtr engine, IntPtr target,
            TargetFileVisitor visit, IntPtr context);

        // ---- update session and plan --------------------------------------------------------

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_begin_update_session(IntPtr engine);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_end_update_session(IntPtr engine);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr casvfs_plan_create(IntPtr engine, IntPtr target);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_plan_select_none(IntPtr plan);

        public enum Storage { Auto, VolumeOnly, Both }

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_plan_set_storage(IntPtr plan, Storage storage);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_plan_add_locked_key_id(IntPtr plan, uint keyId);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_plan_add_external_tag_glob(IntPtr plan, byte[] glob);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_plan_add_external_path_glob(IntPtr plan, byte[] glob);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_plan_add_tag(IntPtr plan, byte[] tag);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_plan_exclude_tag(IntPtr plan, byte[] tag);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int casvfs_plan_add_file_by_path(IntPtr plan, byte[] virtualPath);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int casvfs_plan_add_file_by_id(IntPtr plan, uint id);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_plan_build(IntPtr plan, out UIntPtr outRangeCount, out ulong outTotalBytes);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_plan_get_range(IntPtr plan, UIntPtr index,
                                                       out IntPtr outPackHash,
                                                       out ulong outStart, out ulong outEnd);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_plan_commit_range(IntPtr engine, IntPtr plan, UIntPtr index,
                                                          byte[] bytes, UIntPtr len);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_plan_flush(IntPtr engine, IntPtr plan);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern void casvfs_plan_destroy(IntPtr plan);

        // Arrays must remain pinned for the call. String arrays contain UTF-8 pointers.
        [StructLayout(LayoutKind.Sequential)]
        public struct GcOptions
        {
            public IntPtr Tags;
            public UIntPtr TagCount;
            public IntPtr ExcludeTags;
            public UIntPtr ExcludeTagCount;
            public IntPtr Files;
            public UIntPtr FileCount;
            public IntPtr FileIds;
            public UIntPtr FileIdCount;
            public IntPtr LockedKeyIds;
            public UIntPtr LockedKeyCount;
            public int SelectFiles, SelectLockedKeys, KeepSeedCopies, KeepVolumeCopies;
        }

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_run_gc(IntPtr engine, double threshold, uint maxVolumes,
            ref GcOptions options, IntPtr manifests, IntPtr lengths, UIntPtr count, IntPtr stats);

        // ---- activation --------------------------------------------------------------------

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr casvfs_target_from_seed(IntPtr engine);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_seed_binding_changed(IntPtr engine);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_mount_target(IntPtr engine, IntPtr target);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_persist_target(IntPtr engine, IntPtr target);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_activate_target(IntPtr engine, IntPtr target);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_activate_target_persist(IntPtr engine, IntPtr target);

        // ---- reading -----------------------------------------------------------------------

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int casvfs_load_file_index(IntPtr engine, byte[] data, UIntPtr len);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int casvfs_current_file_mapping_hash(IntPtr engine, [Out] byte[] hash32);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int casvfs_target_file_mapping_hash(IntPtr target, [Out] byte[] hash32);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int casvfs_resolve_file_id(IntPtr engine, byte[] path, out uint id);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr casvfs_open_by_path(IntPtr engine, byte[] virtualPath);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr casvfs_open_by_id(IntPtr engine, uint id);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr casvfs_open_by_id_checked(IntPtr engine, uint id, byte[] hash32);

        // uint64_t on the C side. A virtual file is bounded by the store, so it always fits a long,
        // but declare it honestly and convert at the call site.
        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern ulong casvfs_file_size(IntPtr file);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern long casvfs_read_at(IntPtr engine, IntPtr file, ulong pos, byte[] dst, UIntPtr len);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern long casvfs_read_at(IntPtr engine, IntPtr file, ulong pos, IntPtr dst, UIntPtr len);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern void casvfs_close(IntPtr file);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int casvfs_file_exists_by_path(IntPtr engine, byte[] virtualPath);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int casvfs_file_exists_by_id(IntPtr engine, uint id);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int casvfs_file_size_by_path(IntPtr engine, byte[] virtualPath, out ulong size);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int casvfs_file_size_by_id(IntPtr engine, uint id, out ulong size);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int casvfs_is_file_ready_by_path(IntPtr engine, byte[] virtualPath);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int casvfs_is_file_ready_by_id(IntPtr engine, uint id);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int casvfs_file_missing_bytes_by_path(IntPtr engine, byte[] virtualPath, out ulong bytes);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int casvfs_file_missing_bytes_by_id(IntPtr engine, uint id, out ulong bytes);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int casvfs_extract_to_file_by_path(IntPtr engine, byte[] virtualPath, byte[] destination);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int casvfs_extract_to_file_by_id(IntPtr engine, uint id, byte[] destination);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int casvfs_get_external_path_by_path(IntPtr engine, byte[] virtualPath, [Out] byte[] buf, UIntPtr cap, out UIntPtr len);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int casvfs_get_external_path_by_id(IntPtr engine, uint id, [Out] byte[] buf, UIntPtr cap, out UIntPtr len);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int casvfs_ensure_external_by_path(IntPtr engine, byte[] virtualPath, [Out] byte[] buf, UIntPtr cap, out UIntPtr len);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int casvfs_ensure_external_by_id(IntPtr engine, uint id, [Out] byte[] buf, UIntPtr cap, out UIntPtr len);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int casvfs_file_tags_by_path(IntPtr engine, byte[] virtualPath, [Out] byte[] buf, UIntPtr cap, out UIntPtr len);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int casvfs_file_tags_by_id(IntPtr engine, uint id, [Out] byte[] buf, UIntPtr cap, out UIntPtr len);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int casvfs_list_file_paths(IntPtr engine, byte[] tag, [Out] byte[] buf, UIntPtr cap, out UIntPtr len);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int casvfs_list_file_ids(IntPtr engine, byte[] tag, [Out] uint[] ids, UIntPtr cap, out UIntPtr count);

        public static int casvfs_blake3(byte[] data, UIntPtr len, byte[] outHash32)
        {
            RequireBytes(outHash32, 32, nameof(outHash32));
            // `len` is the caller's claim about `data`; a claim longer than the array would read
            // past its end, so the two are made to agree here.
            ulong claim = (ulong)len;
            if (data == null)
            {
                if (claim != 0) throw new ArgumentNullException(nameof(data));
            }
            else if (claim > (ulong)data.Length)
            {
                throw new ArgumentException("len exceeds data.Length", nameof(len));
            }
            return casvfs_blake3_native(data, len, outHash32);
        }

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl,
            EntryPoint = "casvfs_blake3")]
        private static extern int casvfs_blake3_native(byte[] data, UIntPtr len, byte[] outHash32);
    }

    public sealed class CasVfsException : Exception
    {
        public int Code { get; }

        public CasVfsException(int code, string message) : base(message)
        {
            Code = code;
        }
    }
}
