package com.jeevesh415.blutoothconnector.transport;

import org.junit.Test;

import java.util.List;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public final class SpectralPathSchedulerTest {
    @Test public void allocationsFormProbabilityDistribution() {
        SpectralPathScheduler scheduler = new SpectralPathScheduler();
        scheduler.path("wifi", "wifi-lan").observe(5_000_000, 8);
        scheduler.path("bt", "bluetooth-rfcomm").observe(500_000, 40);

        List<SpectralPathScheduler.Allocation> allocations = scheduler.allocate();
        assertEquals(2, allocations.size());

        double sum = 0;
        for (SpectralPathScheduler.Allocation allocation : allocations) {
            assertTrue(allocation.fraction >= 0.0);
            sum += allocation.fraction;
        }
        assertEquals(1.0, sum, 1e-9);
    }

    @Test public void recommendedWindowScalesWithRateAndRtt() {
        SpectralPathScheduler scheduler = new SpectralPathScheduler();
        SpectralPathScheduler.Path fast = scheduler.path("wifi-direct", "wifi-direct");
        fast.observe(100_000_000, 20);
        assertEquals(2, fast.recommendedWindow(1_048_576L, 1, 32));

        SpectralPathScheduler.Path slow = scheduler.path("bt", "bluetooth-rfcomm");
        slow.observe(200_000, 50);
        assertEquals(1, slow.recommendedWindow(1_048_576L, 1, 32));
    }

    @Test public void smoothPathOutranksNoisyPathAtSameAverageRate() {
        SpectralPathScheduler scheduler = new SpectralPathScheduler();
        SpectralPathScheduler.Path smooth = scheduler.path("smooth", "wifi-direct");
        SpectralPathScheduler.Path noisy = scheduler.path("noisy", "wifi-direct");

        for (int i = 0; i < 32; i++) {
            double smoothRate = 10_000_000 + Math.sin(2.0 * Math.PI * i / 32.0) * 1_000_000;
            double noisyRate = 10_000_000 + ((i % 2 == 0) ? 1_000_000 : -1_000_000);
            smooth.observe(smoothRate, 15);
            noisy.observe(noisyRate, 15);
        }

        List<SpectralPathScheduler.Allocation> allocations = scheduler.allocate();
        assertEquals("smooth", allocations.get(0).pathId);
        assertTrue(allocations.get(0).fraction > allocations.get(1).fraction);
    }

    @Test public void extremeMagnitudeAndNonFiniteValuesStayBounded() {
        SpectralPathScheduler scheduler = new SpectralPathScheduler();
        SpectralPathScheduler.Path huge = scheduler.path("huge", "wifi-direct");
        for (int i = 0; i < 32; i++) {
            huge.observe(i % 2 == 0 ? 1e200 : 1e199, 10);
        }
        huge.observe(Double.NaN, Double.POSITIVE_INFINITY);
        List<SpectralPathScheduler.Allocation> allocations = scheduler.allocate();
        assertEquals(1, allocations.size());
        assertTrue(Double.isFinite(allocations.get(0).fraction));
        assertEquals(1.0, allocations.get(0).fraction, 1e-9);
    }
}
