package com.jeevesh415.blutoothconnector.coordinator;

/**
 * Frozen Java mirror of {@code coordinator-abi-v1} ({@code hive-core/src/policy.rs}).
 *
 * Keeps transport telemetry, decision policies, the simulator, and future neural
 * models locked to a single versioned ABI without ever touching security or UI code.
 */
public final class CoordinatorTypes {
    public static final int ABI_VERSION = 1;
    public static final int NUM_LINKS = 4;
    public static final int LINK_FEATURES = 9;
    public static final int GLOBAL_FEATURES = 8;
    public static final int INPUT_DIM = NUM_LINKS * LINK_FEATURES + GLOBAL_FEATURES; // 44
    public static final int OUTPUT_DIM = 12;

    private CoordinatorTypes() {}

    public enum LinkSlot {
        BT_RFCOMM(0, "bt-rfcomm"),
        BT_L2CAP(1, "bt-l2cap"),
        WIFI_DIRECT(2, "wifi-direct"),
        WIFI_AWARE(3, "wifi-aware");

        public final int index;
        public final String id;

        LinkSlot(int index, String id) {
            this.index = index;
            this.id = id;
        }

        public static LinkSlot fromTransport(String transport) {
            if (transport == null) return null;
            switch (transport) {
                case "bluetooth-rfcomm":
                case "bt-rfcomm":
                    return BT_RFCOMM;
                case "bluetooth-le-l2cap":
                case "bt-l2cap":
                    return BT_L2CAP;
                case "wifi-direct":
                    return WIFI_DIRECT;
                case "wifi-aware":
                    return WIFI_AWARE;
                default:
                    return null;
            }
        }
    }

    /** Partial, possibly missing/stale link telemetry. Missing readings MUST be null. */
    public static final class LinkObservation {
        public final boolean reportedUp;
        public final Float rttMs;
        public final Float jitterMs;
        public final Float lossRate;
        public final Float throughputBps;
        public final Float rssiDbm;
        public final Float queueUtil;
        public final float failureEwma;
        public final float timeSinceAckMs;

        public LinkObservation(
                boolean reportedUp,
                Float rttMs,
                Float jitterMs,
                Float lossRate,
                Float throughputBps,
                Float rssiDbm,
                Float queueUtil,
                float failureEwma,
                float timeSinceAckMs) {
            this.reportedUp = reportedUp;
            this.rttMs = rttMs;
            this.jitterMs = jitterMs;
            this.lossRate = lossRate;
            this.throughputBps = throughputBps;
            this.rssiDbm = rssiDbm;
            this.queueUtil = queueUtil;
            this.failureEwma = failureEwma;
            this.timeSinceAckMs = timeSinceAckMs;
        }

        public static LinkObservation unknown(boolean reportedUp) {
            return new LinkObservation(reportedUp, null, null, null, null, null, null, 0f, 0f);
        }

        public boolean isSuspectedDead() {
            return !reportedUp
                    || !Float.isFinite(failureEwma)
                    || failureEwma >= 0.98f
                    || !Float.isFinite(timeSinceAckMs)
                    || timeSinceAckMs >= 3500.0f;
        }
    }

    public static final class GlobalObservation {
        public final boolean screenOn;
        public final float batteryFrac;
        public final float thermalLevel;
        public final boolean videoActive;
        public final float bulkBacklogNorm;
        public final float controlUrgency;
        public final float missingTelemetryFrac;
        public final float clockSkewMs;

        public GlobalObservation(
                boolean screenOn,
                float batteryFrac,
                float thermalLevel,
                boolean videoActive,
                float bulkBacklogNorm,
                float controlUrgency,
                float missingTelemetryFrac,
                float clockSkewMs) {
            this.screenOn = screenOn;
            this.batteryFrac = batteryFrac;
            this.thermalLevel = thermalLevel;
            this.videoActive = videoActive;
            this.bulkBacklogNorm = bulkBacklogNorm;
            this.controlUrgency = controlUrgency;
            this.missingTelemetryFrac = missingTelemetryFrac;
            this.clockSkewMs = clockSkewMs;
        }
    }

    public static final class TelemetrySnapshot {
        public final long timestampMs;
        public final LinkObservation[] links;
        public final GlobalObservation global;

        public TelemetrySnapshot(
                long timestampMs,
                LinkObservation[] links,
                GlobalObservation global) {
            if (links == null || links.length != NUM_LINKS) {
                throw new IllegalArgumentException("Expected exactly " + NUM_LINKS + " links");
            }
            if (global == null) throw new IllegalArgumentException("global");
            this.timestampMs = timestampMs;
            this.links = links.clone();
            this.global = global;
        }
    }

    /** Safe, clamped decision emitted after {@link SafetyShield#apply(float[], TelemetrySnapshot)}. */
    public static final class CoordinatorAction {
        public final float[] bulkWeights;
        public final int controlPath;
        public final float[] controlProbs;
        public final float windowMultiplier;
        public final float fecBoost;
        public final float videoBitrateScale;
        public final float probeRate;
        public final boolean shieldIntervened;

        public CoordinatorAction(
                float[] bulkWeights,
                int controlPath,
                float[] controlProbs,
                float windowMultiplier,
                float fecBoost,
                float videoBitrateScale,
                float probeRate,
                boolean shieldIntervened) {
            this.bulkWeights = bulkWeights.clone();
            this.controlPath = controlPath;
            this.controlProbs = controlProbs.clone();
            this.windowMultiplier = windowMultiplier;
            this.fecBoost = fecBoost;
            this.videoBitrateScale = videoBitrateScale;
            this.probeRate = probeRate;
            this.shieldIntervened = shieldIntervened;
        }
    }

    private static float clamp(float v, float lo, float hi) {
        return Math.max(lo, Math.min(hi, v));
    }

    private static float sigmoid(float x) {
        if (!Float.isFinite(x)) return 0.5f;
        float xc = clamp(x, -20.0f, 20.0f);
        return (float) (1.0 / (1.0 + Math.exp(-xc)));
    }

    private static float norm(Float val, float lo, float hi, float fallback, boolean[] okOut) {
        if (val != null && Float.isFinite(val)) {
            okOut[0] = true;
            return clamp((val - lo) / (hi - lo), 0.0f, 1.0f);
        }
        okOut[0] = false;
        return fallback;
    }

    /** Encodes a {@link TelemetrySnapshot} identically to {@code hive_core::policy::encode_features}. */
    public static float[] encodeFeatures(TelemetrySnapshot snapshot) {
        float[] x = new float[INPUT_DIM];
        boolean[] ok = new boolean[1];
        for (int i = 0; i < NUM_LINKS; i++) {
            LinkObservation obs = snapshot.links[i] == null
                    ? LinkObservation.unknown(false)
                    : snapshot.links[i];
            int base = i * LINK_FEATURES;
            int presentCount = 0;

            float rttN = norm(obs.rttMs, 0.0f, 500.0f, 0.5f, ok);
            if (ok[0]) presentCount++;
            float jitN = norm(obs.jitterMs, 0.0f, 200.0f, 0.5f, ok);
            if (ok[0]) presentCount++;
            float lossN = norm(obs.lossRate, 0.0f, 0.6f, 0.2f, ok);
            if (ok[0]) presentCount++;
            Float rateLog = (obs.throughputBps != null && Float.isFinite(obs.throughputBps) && obs.throughputBps > 0.0f)
                    ? (float) Math.log10(obs.throughputBps + 1.0)
                    : null;
            float rateN = norm(rateLog, 4.0f, 9.0f, 0.2f, ok);
            if (ok[0]) presentCount++;
            float rssiN = norm(obs.rssiDbm, -100.0f, -35.0f, 0.5f, ok);
            if (ok[0]) presentCount++;
            float qN = norm(obs.queueUtil, 0.0f, 1.0f, 0.3f, ok);
            if (ok[0]) presentCount++;

            float failN = Float.isFinite(obs.failureEwma) ? clamp(obs.failureEwma, 0.0f, 1.0f) : 0.5f;
            float ackStaleness = Float.isFinite(obs.timeSinceAckMs)
                    ? clamp(obs.timeSinceAckMs / 4000.0f, 0.0f, 1.0f)
                    : 1.0f;

            x[base] = obs.reportedUp ? 1.0f : 0.0f;
            x[base + 1] = rttN;
            x[base + 2] = jitN;
            x[base + 3] = lossN;
            x[base + 4] = rateN;
            x[base + 5] = rssiN;
            x[base + 6] = qN;
            x[base + 7] = Math.max(failN, ackStaleness * 0.9f);
            x[base + 8] = presentCount / 6.0f;
        }

        GlobalObservation g = snapshot.global;
        int gb = NUM_LINKS * LINK_FEATURES;
        x[gb] = g.screenOn ? 1.0f : 0.0f;
        x[gb + 1] = Float.isFinite(g.batteryFrac) ? clamp(g.batteryFrac, 0.0f, 1.0f) : 0.5f;
        x[gb + 2] = Float.isFinite(g.thermalLevel) ? clamp(g.thermalLevel, 0.0f, 1.0f) : 0.0f;
        x[gb + 3] = g.videoActive ? 1.0f : 0.0f;
        x[gb + 4] = Float.isFinite(g.bulkBacklogNorm) ? clamp(g.bulkBacklogNorm, 0.0f, 1.0f) : 0.0f;
        x[gb + 5] = Float.isFinite(g.controlUrgency) ? clamp(g.controlUrgency, 0.0f, 1.0f) : 0.5f;
        x[gb + 6] = Float.isFinite(g.missingTelemetryFrac) ? clamp(g.missingTelemetryFrac, 0.0f, 1.0f) : 0.0f;
        x[gb + 7] = Float.isFinite(g.clockSkewMs) ? clamp(Math.abs(g.clockSkewMs) / 500.0f, 0.0f, 1.0f) : 0.0f;
        return x;
    }

    /** Hard deterministic safety shield matching {@code hive_core::policy::SafetyShield}. */
    public static final class SafetyShield {
        private SafetyShield() {}

        public static CoordinatorAction apply(float[] raw, TelemetrySnapshot snapshot) {
            boolean[] live = new boolean[NUM_LINKS];
            boolean anyLive = false;
            boolean intervened = (raw == null || raw.length != OUTPUT_DIM);
            for (int i = 0; i < NUM_LINKS; i++) {
                LinkObservation obs = snapshot.links[i];
                live[i] = obs != null && !obs.isSuspectedDead();
                anyLive |= live[i];
            }

            if (!anyLive) {
                return new CoordinatorAction(
                        new float[]{1f, 0f, 0f, 0f},
                        0,
                        new float[]{1f, 0f, 0f, 0f},
                        0.5f,
                        0.25f,
                        0.2f,
                        1.0f,
                        true);
            }

            float[] bulkLogits = new float[NUM_LINKS];
            float[] ctrlLogits = new float[NUM_LINKS];
            for (int i = 0; i < NUM_LINKS; i++) {
                if (!live[i]) {
                    bulkLogits[i] = Float.NEGATIVE_INFINITY;
                    ctrlLogits[i] = Float.NEGATIVE_INFINITY;
                } else {
                    float b = (raw != null && raw.length == OUTPUT_DIM) ? raw[i] : 0f;
                    float c = (raw != null && raw.length == OUTPUT_DIM) ? raw[4 + i] : 0f;
                    if (!Float.isFinite(b)) { intervened = true; b = 0f; }
                    if (!Float.isFinite(c)) { intervened = true; c = 0f; }
                    bulkLogits[i] = clamp(b, -12f, 12f);
                    ctrlLogits[i] = clamp(c, -12f, 12f);
                }
            }

            float[] bulkWeights = maskedSoftmax(bulkLogits, live);
            float[] ctrlProbs = maskedSoftmax(ctrlLogits, live);

            int ctrlPath = 0;
            float best = -1f;
            for (int i = 0; i < NUM_LINKS; i++) {
                if (live[i] && ctrlProbs[i] > best) {
                    best = ctrlProbs[i];
                    ctrlPath = i;
                }
            }

            float winRaw = (raw != null && raw.length == OUTPUT_DIM) ? raw[8] : 0f;
            float fecRaw = (raw != null && raw.length == OUTPUT_DIM) ? raw[9] : -4f;
            float vidRaw = (raw != null && raw.length == OUTPUT_DIM) ? raw[10] : 4f;
            float prbRaw = (raw != null && raw.length == OUTPUT_DIM) ? raw[11] : -2f;
            if (!Float.isFinite(winRaw) || !Float.isFinite(fecRaw)
                    || !Float.isFinite(vidRaw) || !Float.isFinite(prbRaw)) {
                intervened = true;
            }

            return new CoordinatorAction(
                    bulkWeights,
                    ctrlPath,
                    ctrlProbs,
                    0.5f + 1.5f * sigmoid(winRaw),
                    0.35f * sigmoid(fecRaw),
                    0.2f + 0.8f * sigmoid(vidRaw),
                    sigmoid(prbRaw),
                    intervened);
        }

        private static float[] maskedSoftmax(float[] logits, boolean[] mask) {
            float max = Float.NEGATIVE_INFINITY;
            int count = 0;
            for (int i = 0; i < NUM_LINKS; i++) {
                if (mask[i]) {
                    max = Math.max(max, logits[i]);
                    count++;
                }
            }
            float[] out = new float[NUM_LINKS];
            if (count == 0 || !Float.isFinite(max)) {
                out[0] = 1f;
                return out;
            }
            float sum = 0f;
            for (int i = 0; i < NUM_LINKS; i++) {
                if (mask[i]) {
                    float e = (float) Math.exp(logits[i] - max);
                    out[i] = e;
                    sum += e;
                }
            }
            if (sum <= 0f || !Float.isFinite(sum)) {
                for (int i = 0; i < NUM_LINKS; i++) {
                    if (mask[i]) out[i] = 1f / count;
                }
                return out;
            }
            for (int i = 0; i < NUM_LINKS; i++) {
                out[i] /= sum;
            }
            return out;
        }
    }
}
