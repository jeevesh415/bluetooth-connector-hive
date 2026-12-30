package com.jeevesh415.blutoothconnector.hive;

/**
 * Bridge to the memory-safe Rust {@code hive-core} engine ({@code libhive_core.so})
 * with an exact pure-Java parity fallback when running without packaged native libraries
 * (for example, local JVM unit tests).
 */
public final class HiveCoreBridge {
    private static final double PLANCK_H = 6.626_070_15e-34;
    private static final double SPEED_OF_LIGHT = 299_792_458.0;
    private static final double ELEMENTARY_CHARGE = 1.602_176_634e-19;
    private static final double LN_2 = Math.log(2.0);
    private static final boolean NATIVE_LOADED;

    static {
        boolean loaded = false;
        try {
            System.loadLibrary("hive_core");
            loaded = true;
        } catch (UnsatisfiedLinkError | SecurityException ignored) {
            loaded = false;
        }
        NATIVE_LOADED = loaded;
    }

    private HiveCoreBridge() {}

    /** True when the native Rust {@code libhive_core.so} library is loaded. */
    public static boolean isNativeLoaded() {
        return NATIVE_LOADED;
    }

    private static native int nativeOptimalInflightWindow(
            double throughputBytesPerSec,
            double rttMs,
            long chunkBytes,
            int minWindow,
            int maxWindow);

    private static native double nativePhotonEnergyEv(double freqHz);

    private static native double nativeFsplDb(double distanceM, double freqHz);

    private static native double nativeShannonCapacityBps(double bandwidthHz, double snrDb);

    private static native int nativeFecParity(int dataShards, double lossRate);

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
        if (NATIVE_LOADED) {
            return nativeOptimalInflightWindow(
                    throughputBytesPerSec, rttMs, chunkBytes, minWindow, maxWindow);
        }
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

    /** Photon energy in electron-volts: {@code E = h * f / e}. */
    public static double photonEnergyEv(double freqHz) {
        if (NATIVE_LOADED) {
            return nativePhotonEnergyEv(freqHz);
        }
        if (!Double.isFinite(freqHz) || freqHz <= 0.0) return 0.0;
        double ev = (PLANCK_H * freqHz) / ELEMENTARY_CHARGE;
        return Double.isFinite(ev) ? ev : 0.0;
    }

    /** Friis free-space path loss in dB: {@code 20 * log10(4π d f / c)}. */
    public static double fsplDb(double distanceM, double freqHz) {
        if (NATIVE_LOADED) {
            return nativeFsplDb(distanceM, freqHz);
        }
        if (!Double.isFinite(distanceM) || !Double.isFinite(freqHz)
                || distanceM <= 0.0 || freqHz <= 0.0) {
            return 0.0;
        }
        double logRatio = Math.log10(4.0 * Math.PI)
                + Math.log10(distanceM)
                + Math.log10(freqHz)
                - Math.log10(SPEED_OF_LIGHT);
        if (!Double.isFinite(logRatio)) return Double.POSITIVE_INFINITY;
        if (logRatio <= 0.0) return 0.0;
        double loss = 20.0 * logRatio;
        return Double.isFinite(loss) ? Math.max(0.0, loss) : Double.POSITIVE_INFINITY;
    }

    /** Shannon-Hartley theoretical capacity bound in bits/sec: {@code B * log2(1 + SNR)}. */
    public static double shannonCapacityBps(double bandwidthHz, double snrDb) {
        if (NATIVE_LOADED) {
            return nativeShannonCapacityBps(bandwidthHz, snrDb);
        }
        if (!Double.isFinite(bandwidthHz) || bandwidthHz <= 0.0 || !Double.isFinite(snrDb)) {
            return 0.0;
        }
        double clampedDb = Math.max(-120.0, Math.min(120.0, snrDb));
        double snrLin = Math.pow(10.0, clampedDb / 10.0);
        if (!Double.isFinite(snrLin) || snrLin <= 0.0) return 0.0;
        double cap = bandwidthHz * (Math.log1p(snrLin) / LN_2);
        return (Double.isFinite(cap) && cap >= 0.0) ? cap : 0.0;
    }

    /** Adaptive FEC parity shards matching {@code hive_core::math::recommended_fec_parity}. */
    public static int recommendedFecParity(int dataShards, double lossRate) {
        if (NATIVE_LOADED) {
            return nativeFecParity(dataShards, lossRate);
        }
        if (dataShards <= 0 || !Double.isFinite(lossRate) || lossRate <= 0.0) {
            return 0;
        }
        double p = Math.min(0.49, lossRate);
        double z = 2.33;
        for (int m = 1; m <= dataShards; m++) {
            double n = (double) dataShards + m;
            double mu = n * p;
            double sigma = Math.sqrt(n * p * (1.0 - p));
            if (m >= mu + z * sigma) {
                return m;
            }
        }
        return dataShards;
    }
}
