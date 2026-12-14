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

        /// <summary>The reason the last call on this thread failed, or an empty string.</summary>
        public static string LastError()
        {
            var p = casvfs_last_error();
            return p == IntPtr.Zero ? string.Empty : Marshal.PtrToStringAnsi(p) ?? string.Empty;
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

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern void casvfs_destroy(IntPtr engine);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_add_key(IntPtr engine, uint keyId, byte[] key32);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_remove_key(IntPtr engine, uint keyId);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr casvfs_last_error();

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern uint casvfs_mounted_version(IntPtr engine);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_current_content_hash(IntPtr engine, byte[] outHash32);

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

        // ---- update session and plan --------------------------------------------------------

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_begin_update_session(IntPtr engine);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_end_update_session(IntPtr engine);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr casvfs_plan_create(IntPtr engine, IntPtr target);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_plan_add_tag(IntPtr plan, byte[] tag);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_plan_exclude_tag(IntPtr plan, byte[] tag);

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

        // ---- activation --------------------------------------------------------------------

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_activate_target(IntPtr engine, IntPtr target);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_activate_target_persist(IntPtr engine, IntPtr target);

        // ---- reading -----------------------------------------------------------------------

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern IntPtr casvfs_open(IntPtr engine, byte[] virtualPath);

        // uint64_t on the C side. A virtual file is bounded by the store, so it always fits a long,
        // but declare it honestly and convert at the call site.
        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern ulong casvfs_file_size(IntPtr file);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern long casvfs_read_at(IntPtr engine, IntPtr file, ulong pos, byte[] dst, UIntPtr len);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern void casvfs_close(IntPtr file);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_is_file_ready(IntPtr engine, byte[] virtualPath);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_file_missing_bytes(IntPtr engine, byte[] virtualPath, out ulong outMissing);

        [DllImport(LibResolved, CallingConvention = CallingConvention.Cdecl)]
        public static extern int casvfs_blake3(byte[] data, UIntPtr len, byte[] outHash32);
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
