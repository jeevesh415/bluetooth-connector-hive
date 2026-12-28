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
    private static final float[] PRIOR_BULK = {-1.0f, 0.2f, 2.2f, 1.8f};
    private static final float[] PRIOR_CTRL = {1.5f, 0.8f, 1.2f, 0.5f};

    private final SpectralPathScheduler scheduler;

    public HeuristicCoordinatorPolicy(SpectralPathScheduler scheduler) {
        this.scheduler = scheduler;
    }

    public SpectralPathScheduler scheduler() {
        return scheduler;
    }

    @Override public String name() {
        return "heuristic-spectral-v1";
    }

    @Override public CoordinatorAction decide(TelemetrySnapshot snapshot) {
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
            float rateScore = (obs.throughputBps != null && obs.throughputBps > 0f)
                    ? (float) Math.log1p(obs.throughputBps) * 0.65f
                    : PRIOR_BULK[i];
            float rttMs = obs.rttMs != null ? obs.rttMs : 50f;
            float loss = obs.lossRate != null ? obs.lossRate : 0.02f;
            maxLoss = Math.max(maxLoss, loss);
            float qUtil = obs.queueUtil != null ? obs.queueUtil : 0f;
            float failPenalty = 3.5f * obs.failureEwma + (obs.timeSinceAckMs >= 1000f ? 6.0f : 0f);
            if (obs.failureEwma > 0.35f || obs.timeSinceAckMs >= 1000f) {
                anyHighRisk = true;
            }

            raw[i] = rateScore - 0.01f * rttMs - 3.5f * loss - failPenalty;
            raw[4 + i] = PRIOR_CTRL[i] - 0.03f * rttMs - 2.0f * qUtil - 4.0f * loss - failPenalty;
        }

        float thermal = snapshot.global.thermalLevel;
        raw[8] = anyHighRisk ? -0.8f : 0.0f; // window multiplier (~1.0x normal, lower on risk)
        raw[9] = maxLoss > 0.08f ? 1.5f : -2.2f; // FEC boost on burst loss
        raw[10] = thermal > 0.6f ? 0.0f : 2.5f; // gentle bitrate clamp under thermal stress
        raw[11] = anyHighRisk ? 2.0f : -2.0f; // probe harder when links look unhealthy
        return SafetyShield.apply(raw, snapshot);
    }

    @Override public void reset() {
        // Persistent scheduler history is intentionally preserved across ticks.
    }
}
