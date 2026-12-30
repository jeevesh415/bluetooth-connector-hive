package com.jeevesh415.blutoothconnector.coordinator;

import com.jeevesh415.blutoothconnector.coordinator.CoordinatorTypes.CoordinatorAction;
import com.jeevesh415.blutoothconnector.coordinator.CoordinatorTypes.LinkObservation;
import com.jeevesh415.blutoothconnector.coordinator.CoordinatorTypes.LinkSlot;
import com.jeevesh415.blutoothconnector.coordinator.CoordinatorTypes.SafetyShield;
import com.jeevesh415.blutoothconnector.coordinator.CoordinatorTypes.TelemetrySnapshot;
import com.jeevesh415.blutoothconnector.transport.SpectralPathScheduler;

/**
 * Default deterministic coordinator wrapping the existing {@link SpectralPathScheduler}
 * behind {@link SafetyShield}. Guarantees zero regression while enabling drop-in model
 * replacement later.
 */
public final class HeuristicCoordinatorPolicy implements CoordinatorPolicy {
    // Aligned to the same scale as (log10(max(1, bytes/s)) - 4.0) * 2.2:
    // BT Classic ~200 KB/s (2.86), BLE L2CAP ~350 KB/s (3.39), Wi-Fi Direct ~30 MB/s (7.65), Aware ~20 MB/s (7.26).
    private static final float[] PRIOR_BULK = {2.6f, 3.1f, 7.2f, 6.8f};
    private static final float[] PRIOR_CTRL = {1.5f, 0.8f, 1.3f, 0.7f};

    private final SpectralPathScheduler scheduler;
    private int lastControlPath = 0;

    public HeuristicCoordinatorPolicy(SpectralPathScheduler scheduler) {
        this.scheduler = scheduler;
    }

    public SpectralPathScheduler scheduler() {
        return scheduler;
    }

    @Override public String name() {
        return "heuristic-spectral-v2";
    }

    @Override public CoordinatorAction decide(TelemetrySnapshot snapshot) {
        int prevCtrl;
        synchronized (this) {
            prevCtrl = lastControlPath;
        }
        float[] raw = new float[CoordinatorTypes.OUTPUT_DIM];
        float maxLoss = 0f;
        boolean anyHighRisk = false;

        for (int i = 0; i < CoordinatorTypes.NUM_LINKS; i++) {
            LinkObservation obs = snapshot.links[i];
            if (obs == null || obs.isSuspectedDead()) {
                raw[i] = -12f;
                raw[4 + i] = -12f;
                continue;
            }
            boolean fastBlackhole = obs.timeSinceAckMs >= 500f && obs.failureEwma >= 0.35f;
            boolean fresh = obs.timeSinceAckMs < 1000f && obs.failureEwma < 0.55f && !fastBlackhole;

            float loss = (obs.lossRate != null && Float.isFinite(obs.lossRate))
                    ? Math.max(0f, Math.min(1f, obs.lossRate))
                    : 0.02f;
            maxLoss = Math.max(maxLoss, loss);

            if (!fresh) {
                anyHighRisk = true;
                // Keep demotion ordered above SafetyShield's -12f clamp so worst links stay ranked below recovering ones.
                float clampedFail = Float.isFinite(obs.failureEwma)
                        ? Math.max(0f, Math.min(1f, obs.failureEwma))
                        : 1f;
                float clampedAge = Float.isFinite(obs.timeSinceAckMs)
                        ? Math.min(3500f, Math.max(0f, obs.timeSinceAckMs))
                        : 3500f;
                float demote = -6.0f - 4.0f * clampedFail - 1.9f * (clampedAge / 3500f);
                raw[i] = demote;
                raw[4 + i] = demote;
                continue;
            }

            float rateScore = (obs.throughputBps != null
                    && Float.isFinite(obs.throughputBps)
                    && obs.throughputBps > 0f)
                    ? Math.max(0f, Math.min(11f, ((float) Math.log10(Math.max(1.0, obs.throughputBps)) - 4.0f) * 2.2f))
                    : PRIOR_BULK[i];
            float rttMs = (obs.rttMs != null && Float.isFinite(obs.rttMs))
                    ? Math.max(0f, Math.min(1000f, obs.rttMs))
                    : 50f;
            float qUtil = (obs.queueUtil != null && Float.isFinite(obs.queueUtil))
                    ? Math.max(0f, Math.min(1f, obs.queueUtil))
                    : 0f;
            if (obs.failureEwma > 0.35f) {
                anyHighRisk = true;
            }
            float failPenalty = 4.5f * obs.failureEwma;
            float hysteresis = (i == prevCtrl && obs.timeSinceAckMs < 500f && obs.failureEwma <= 0.25f)
                    ? 0.85f
                    : 0f;

            raw[i] = rateScore - 0.008f * rttMs - 3.5f * loss - failPenalty;
            raw[4 + i] = PRIOR_CTRL[i] - 0.03f * rttMs - 2.0f * qUtil - 4.0f * loss - failPenalty + hysteresis;
        }

        float thermal = Float.isFinite(snapshot.global.thermalLevel) ? snapshot.global.thermalLevel : 0f;
        raw[8] = anyHighRisk ? -0.8f : 0.6f; // window multiplier (~0.9x on risk, ~1.47x healthy)
        raw[9] = maxLoss > 0.08f ? 1.6f : -2.2f; // FEC boost on burst loss
        raw[10] = thermal >= 0.62f ? -0.5f : 2.5f; // proactive thermal bitrate clamp before 0.70 limit
        raw[11] = anyHighRisk ? 2.0f : -2.0f; // probe harder when links look unhealthy
        CoordinatorAction action = SafetyShield.apply(raw, snapshot);
        synchronized (this) {
            lastControlPath = action.controlPath;
        }
        return action;
    }

    @Override public void reset() {
        synchronized (this) {
            lastControlPath = 0;
        }
    }
}
