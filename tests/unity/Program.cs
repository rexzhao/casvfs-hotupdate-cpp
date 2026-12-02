using System;
using CasVfs.Unity;

internal static class Program
{
    private static void Throws<T>(Action action) where T : Exception
    {
        try { action(); }
        catch (T) { return; }
        throw new Exception("Expected " + typeof(T).Name);
    }

    private static void Main()
    {
        byte[] buffer = new byte[16];
        Throws<ArgumentNullException>(() => CasChunkStream.ValidateReadArguments(null, 0, 0));
        Throws<ArgumentOutOfRangeException>(() => CasChunkStream.ValidateReadArguments(buffer, -1, 1));
        Throws<ArgumentOutOfRangeException>(() => CasChunkStream.ValidateReadArguments(buffer, 0, -1));
        Throws<ArgumentOutOfRangeException>(() => CasChunkStream.ValidateReadArguments(buffer, 17, 0));
        Throws<ArgumentOutOfRangeException>(() => CasChunkStream.ValidateReadArguments(buffer, 16, 1));
        Throws<ArgumentOutOfRangeException>(() => CasChunkStream.ValidateReadArguments(buffer, 0, 17));
        // All three sums overflow in an unchecked build; none may reach native code.
        Throws<ArgumentOutOfRangeException>(() => CasChunkStream.ValidateReadArguments(buffer, int.MaxValue, 1));
        Throws<ArgumentOutOfRangeException>(() => CasChunkStream.ValidateReadArguments(buffer, 1, int.MaxValue));
        Throws<ArgumentOutOfRangeException>(() => CasChunkStream.ValidateReadArguments(buffer, int.MaxValue, int.MaxValue));
        CasChunkStream.ValidateReadArguments(buffer, 0, 16);
        CasChunkStream.ValidateReadArguments(buffer, 4, 12);
        CasChunkStream.ValidateReadArguments(buffer, 16, 0);
        CasChunkStream.ValidateReadArguments(Array.Empty<byte>(), 0, 0);
        Console.WriteLine("[PASS] CasChunkStream read bounds (13 cases, unchecked arithmetic)");

        // The native half runs only when pointed at a build; the bounds cases above stay
        // runnable without any native artifact.
        if (!string.IsNullOrEmpty(Environment.GetEnvironmentVariable("CASVFS_LIBRARY")))
        {
            NativeIntegration.Run();
        }
        else
        {
            Console.WriteLine("[SKIP] native integration (set CASVFS_LIBRARY)");
        }
    }
}
