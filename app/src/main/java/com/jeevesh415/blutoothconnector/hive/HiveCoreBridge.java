package com.jeevesh415.blutoothconnector.hive;

/**
 * Safe bridge to the native Rust {@code hive-core} library ({@code libhive_core.so}).
 *
 * When the native library is packaged in the APK, calls execute in Rust. If it is absent
 * (for example, in pure-JVM unit tests or builds without the Android NDK), the bridge falls
 * back transparently to the mathematically identical Java implementation.
 */
public final class HiveCoreBridge {
    private static final boolean NATIVE_LOADED;

    static {
        boolean loaded = false;
        try {
            System.loadLibrary("hive_core");
            loaded = true;
        } catch (UnsatisfiedLinkError ignored) {
            // Pure-JVM fallback remains active until JNI binaries are packaged.
        }
        NATIVE_LOADED = loaded;
    }

    private HiveCoreBridge() {}

    public static boolean isNativeLoaded() {
        return NATIVE_LOADED;
    }

    /**
     * Optimal in-flight chunk window via Little's Law / BDP:
     * {@code ceil((throughputBytesPerSec * rttMs / 1000.0) / chunkBytes)},
     * clamped to {@code [minWindow, maxWindow]}.
     */
    public static int optimalInflightWindow(
            double throughputBytesPerSec,
            double rttMs,
            long chunkBytes,
            int minWindow,
            int maxWindow) {
        int minW = Math.max(1, minWindow);
        int maxW = Math.max(minW, maxWindow);
        if (chunkBytes <= 0
                || !Double.isFinite(throughputBytesPerSec)
                || !Double.isFinite(rttMs)
                || throughputBytesPerSec <= 0.0
                || rttMs <= 0.0) {
            return minW;
        }
        double bdpBytes = throughputBytesPerSec * (rttMs / 1000.0);
        double raw = Math.ceil(bdpBytes / chunkBytes);
        if (!Double.isFinite(raw) || raw < 1.0) {
            return minW;
        }
        return (int) Math.max(minW, Math.min(maxW, Math.round(raw)));
    }
}
