package com.casvfs.unity;

// Older Unity players do not expose AndroidJNI.GetJavaVM().
public final class CasVfsBridge {
    static { System.loadLibrary("casvfs"); }

    private CasVfsBridge() {}

    public static native long getJavaVM();
}
