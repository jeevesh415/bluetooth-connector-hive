package com.jeevesh415.blutoothconnector.coordinator;

import com.jeevesh415.blutoothconnector.coordinator.CoordinatorTypes.CoordinatorAction;
import com.jeevesh415.blutoothconnector.coordinator.CoordinatorTypes.GlobalObservation;
import com.jeevesh415.blutoothconnector.coordinator.CoordinatorTypes.LinkObservation;
import com.jeevesh415.blutoothconnector.coordinator.CoordinatorTypes.SafetyShield;
import com.jeevesh415.blutoothconnector.coordinator.CoordinatorTypes.TelemetrySnapshot;
import com.jeevesh415.blutoothconnector.transport.SpectralPathScheduler;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class CoordinatorContractTest {
    private static GlobalObservation defaultGlobal() {
        return new GlobalObservation(true, 0.8f, 0.1f, false, 0.5f, 0.5f, 0.25f, 20.0f);
    }

    @Test
    public void abiDimensionsAndFeatureEncodingAreBounded() {
        assertEquals(1, CoordinatorTypes.ABI_VERSION);
        assertEquals(44, CoordinatorTypes.INPUT_DIM);
        assertEquals(12, CoordinatorTypes.OUTPUT_DIM);

        LinkObservation[] links = new LinkObservation[CoordinatorTypes.NUM_LINKS];
        for (int i = 0; i < links.length; i++) {
            links[i] = LinkObservation.unknown(i == 0);
        }
        links[2] = new LinkObservation(true, 25f, 5f, 0.02f, 50_000_000f, -55f, 0.3f, 0.1f, 200f);

        float[] x = CoordinatorTypes.encodeFeatures(new TelemetrySnapshot(1000L, links, defaultGlobal()));
        assertEquals(44, x.length);
        for (float v : x) {
            assertTrue(Float.isFinite(v) && v >= 0.0f && v <= 1.0f);
        }
        // Link 2 has all 6 optional signals present -> obs_mask = 1.0
        assertEquals(1.0f, x[2 * 9 + 8], 1e-5f);
        // Link 0 has all 6 missing -> obs_mask = 0.0
        assertEquals(0.0f, x[8], 1e-5f);
    }

    @Test
    public void safetyShieldBlocksNanAndForcesFallbackOnAllDead() {
        LinkObservation[] dead = new LinkObservation[CoordinatorTypes.NUM_LINKS];
        for (int i = 0; i < dead.length; i++) dead[i] = LinkObservation.unknown(false);
        float[] nans = new float[CoordinatorTypes.OUTPUT_DIM];
        for (int i = 0; i < nans.length; i++) nans[i] = Float.NaN;

        CoordinatorAction a = SafetyShield.apply(nans, new TelemetrySnapshot(0L, dead, defaultGlobal()));
        assertTrue(a.shieldIntervened);
        assertEquals(0, a.controlPath);
        assertEquals(1.0f, a.bulkWeights[0], 1e-6f);
        assertEquals(0.0f, a.bulkWeights[2], 1e-6f);
        assertEquals(1.0f, a.probeRate, 1e-6f);
    }

    @Test
    public void heuristicPolicyAvoidsBlackHoledLink() {
        LinkObservation[] links = new LinkObservation[CoordinatorTypes.NUM_LINKS];
        links[0] = new LinkObservation(true, 45f, 8f, 0.01f, 150_000f, -60f, 0.1f, 0.05f, 100f);
        links[1] = LinkObservation.unknown(false);
        // Link 2 claims up, but silent ack >= 3500ms -> suspected black-hole!
        links[2] = new LinkObservation(true, 10f, 1f, 0.0f, 80_000_000f, -45f, 0.0f, 0.0f, 4000f);
        links[3] = LinkObservation.unknown(false);

        HeuristicCoordinatorPolicy policy = new HeuristicCoordinatorPolicy(new SpectralPathScheduler());
        CoordinatorAction act = policy.decide(new TelemetrySnapshot(1L, links, defaultGlobal()));
        assertEquals(0, act.controlPath);
        assertEquals(0.0f, act.bulkWeights[2], 1e-6f);
        assertEquals(1.0f, act.bulkWeights[0], 1e-6f);
    }

    @Test
    public void nanHealthTimersFailClosed() {
        LinkObservation[] links = new LinkObservation[CoordinatorTypes.NUM_LINKS];
        links[0] = new LinkObservation(true, 40f, 5f, 0.01f, 150_000f, -60f, 0.1f, 0.05f, 100f);
        links[1] = LinkObservation.unknown(false);
        links[2] = new LinkObservation(true, 10f, 1f, 0.0f, 80_000_000f, -45f, 0.0f, Float.NaN, 100f);
        links[3] = new LinkObservation(true, 12f, 2f, 0.0f, 50_000_000f, -50f, 0.0f, 0.0f, Float.POSITIVE_INFINITY);

        float[] raw = new float[CoordinatorTypes.OUTPUT_DIM];
        raw[2] = 10f;
        raw[6] = 10f;
        raw[8] = Float.NaN;
        CoordinatorAction act = SafetyShield.apply(raw, new TelemetrySnapshot(2L, links, defaultGlobal()));
        assertTrue(act.shieldIntervened);
        assertEquals(0, act.controlPath);
        assertEquals(0.0f, act.bulkWeights[2], 1e-6f);
        assertEquals(0.0f, act.bulkWeights[3], 1e-6f);
        assertEquals(1.0f, act.bulkWeights[0], 1e-6f);
    }
}
