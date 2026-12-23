package com.jeevesh415.blutoothconnector.transport;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Adaptive path scheduler with a small spectral model.
 *
 * The scheduler is deliberately application-layer: it allocates work among
 * paths exposed by Android and cannot create PHY bandwidth or path independence.
 */
public final class SpectralPathScheduler {
    public static final class Path {
        public final String id;
        public final String kind;
        private final Deque<Double> rate = new ArrayDeque<>();
        private final Deque<Double> rtt = new ArrayDeque<>();
        private double ewmaRate;
        private double ewmaRtt = 50.0;
        private boolean hasRtt;
        private double failureEwma;

        public Path(String id, String kind) {
            this.id = id;
            this.kind = kind == null ? "unknown" : kind;
        }

        public synchronized void observe(
                double bytesPerSecond, double rttMs) {
            boolean observed = false;
            if (Double.isFinite(bytesPerSecond) && bytesPerSecond > 0) {
                ewmaRate = ewmaRate == 0
                        ? bytesPerSecond
                        : 0.2 * bytesPerSecond + 0.8 * ewmaRate;
                push(rate, bytesPerSecond);
                observed = true;
            }
            if (Double.isFinite(rttMs) && rttMs >= 0) {
                ewmaRtt = !hasRtt
                        ? rttMs
                        : 0.2 * rttMs + 0.8 * ewmaRtt;
                hasRtt = true;
                push(rtt, rttMs);
                observed = true;
            }
            if (observed) {
                failureEwma *= 0.70;
            }
        }

        public synchronized void observeFailure() {
            failureEwma = 0.35 + 0.65 * failureEwma;
        }

        public synchronized double failureRateEstimate() {
            return failureEwma;
        }

        private static void push(Deque<Double> q, double value) {
            q.addLast(value);
            while (q.size() > 32) {
                q.removeFirst();
            }
        }

        private synchronized double instability() {
            return spectralHighFrequencyEnergy(rate)
                    + 0.25 * spectralHighFrequencyEnergy(rtt);
        }

        private static double spectralHighFrequencyEnergy(Deque<Double> values) {
            int n = values.size();
            if (n < 6) return 0.0;

            Double[] x = values.toArray(new Double[0]);
            double mean = 0.0;
            for (double v : x) mean += v;
            mean /= n;

            double denom = n - 1;
            double[] windowed = new double[n];
            for (int t = 0; t < n; t++) {
                double w = 0.5 * (1.0 - Math.cos(2.0 * Math.PI * t / denom));
                windowed[t] = (x[t] - mean) * w;
            }

            int maxBin = n / 2;
            if (maxBin <= 2) return 0.0;
            int highStart = Math.max(2, maxBin / 2);

            double total = 0.0;
            double high = 0.0;

            for (int k = 1; k <= maxBin; k++) {
                double re = 0.0;
                double im = 0.0;
                double step = 2.0 * Math.PI * k / n;
                for (int t = 0; t < n; t++) {
                    double angle = step * t;
                    re += windowed[t] * Math.cos(angle);
                    im -= windowed[t] * Math.sin(angle);
                }

                double energy = (re * re + im * im) / (n * n);
                total += energy;
                if (k >= highStart) high += energy;
            }

            return total <= 1e-18 ? 0.0 : Math.min(1.0, Math.max(0.0, high / total));
        }

        public synchronized int recommendedWindow(
                long chunkBytes, int minWindow, int maxWindow) {
            return com.jeevesh415.blutoothconnector.hive.HiveCoreBridge
                    .optimalInflightWindow(ewmaRate, ewmaRtt, chunkBytes, minWindow, maxWindow);
        }

        synchronized double utility() {
            double rateScore = Math.log1p(Math.max(0, ewmaRate));
            double latencyPenalty = Math.log1p(Math.max(0, ewmaRtt));
            double instabilityPenalty = 0.8 * instability();
            double failurePenalty = 1.5 * failureEwma;
            double u = rateScore - 0.35 * latencyPenalty - instabilityPenalty - failurePenalty;
            return Double.isFinite(u) ? u : -1.0e9;
        }
    }

    public static final class Allocation {
        public final String pathId;
        public final double fraction;

        Allocation(String pathId, double fraction) {
            this.pathId = pathId;
            this.fraction = fraction;
        }
    }

    private final Map<String, Path> paths = new HashMap<>();

    public synchronized Path path(String id, String kind) {
        if (id == null || id.isEmpty()) {
            throw new IllegalArgumentException("path id");
        }
        return paths.computeIfAbsent(id, ignored -> new Path(id, kind));
    }

    public synchronized List<Allocation> allocate() {
        if (paths.isEmpty()) {
            return new ArrayList<>();
        }

        Map<Path, Double> utilities = new HashMap<>(paths.size());
        double max = Double.NEGATIVE_INFINITY;
        for (Path path : paths.values()) {
            double u = path.utility();
            utilities.put(path, u);
            max = Math.max(max, u);
        }

        double denominator = 0.0;
        Map<Path, Double> weights = new HashMap<>(paths.size());
        for (Map.Entry<Path, Double> entry : utilities.entrySet()) {
            double weight = Math.exp(Math.max(-20.0, Math.min(20.0, entry.getValue() - max)));
            weights.put(entry.getKey(), weight);
            denominator += weight;
        }

        List<Path> sorted = new ArrayList<>(utilities.keySet());
        sorted.sort((a, b) -> Double.compare(utilities.get(b), utilities.get(a)));

        List<Allocation> result = new ArrayList<>(sorted.size());
        for (Path path : sorted) {
            result.add(new Allocation(
                    path.id,
                    denominator == 0.0 ? 0.0 : weights.get(path) / denominator));
        }
        return result;
    }
}
