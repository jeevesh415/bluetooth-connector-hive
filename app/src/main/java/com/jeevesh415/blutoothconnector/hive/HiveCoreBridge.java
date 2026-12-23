package com.jeevesh415.blutoothconnector.hive;

/**
 * Pure-Java mirror of the core math in {@code hive-core} (Rust).
 *
 * Android does not currently package {@code libhive_core.so} with JNI bindings, so this
 * class executes the mathematically equivalent Java implementation directly.
 */
public final class HiveCoreBridge {
    private HiveCoreBridge() {}

    /**
     * Optimal in-flight chunk window via Little's Law / BDP:
     * {@code ceil((throughputBytesPerSec * rttMs / 1000.0) / chunkBytes)},
     * clamped to {@code [minWindow, maxWindow]}.
     * Matches {@code hive_core::math::optimal_inflight_window}.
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
        if (!Double.isFinite(bdpBytes)) {
            return maxW;
        }
        double raw = Math.ceil(bdpBytes / chunkBytes);
        if (!Double.isFinite(raw)) {
            return maxW;
        }
        if (raw < 1.0) {
            return minW;
        }
        if (raw >= maxW) {
            return maxW;
        }
        return (int) Math.max(minW, Math.round(raw));
    }
}
