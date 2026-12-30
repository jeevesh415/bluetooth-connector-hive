package com.jeevesh415.blutoothconnector.coordinator;

import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.os.BatteryManager;
import android.os.Build;
import android.os.PowerManager;

import com.jeevesh415.blutoothconnector.coordinator.CoordinatorTypes.GlobalObservation;
import com.jeevesh415.blutoothconnector.coordinator.CoordinatorTypes.LinkObservation;
import com.jeevesh415.blutoothconnector.coordinator.CoordinatorTypes.LinkSlot;
import com.jeevesh415.blutoothconnector.coordinator.CoordinatorTypes.TelemetrySnapshot;

import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.LongSupplier;

/**
 * Persistent per-peer telemetry aggregator owned by {@code ConnectionService}.
 *
 * Emits immutable {@link TelemetrySnapshot} frames matching {@code coordinator-abi-v1}
 * without blocking socket TX/RX threads. Uses a monotonic clock so NTP jumps cannot
 * trigger false blackouts or mask stale links.
 */
public final class HiveTelemetryHub {
    private static final class LinkState {
        boolean up;
        Float rttMs;
        Float jitterMs;
        Float lossRate;
        Float throughputBps;
        Float rssiDbm;
        Float queueUtil;
        float failureEwma;
        long lastAckMonoMs;
        boolean hasAck;
    }

    private final Context context;
    private final LongSupplier monoClockMs;
    private final Map<String, LinkState[]> peers = new ConcurrentHashMap<>();
    private volatile boolean videoActive;
    private volatile float bulkBacklogNorm;
    private volatile float controlUrgency;
    private volatile float clockSkewMs;

    public HiveTelemetryHub(Context context) {
        this(context, () -> System.nanoTime() / 1_000_000L);
    }

    HiveTelemetryHub(Context context, LongSupplier monoClockMs) {
        this.context = context == null ? null : context.getApplicationContext();
        this.monoClockMs = monoClockMs;
    }

    private LinkState[] peerLinks(String peerAddress) {
        String key = (peerAddress == null || peerAddress.isEmpty()) ? "_default" : peerAddress;
        return peers.computeIfAbsent(key, ignored -> {
            LinkState[] arr = new LinkState[CoordinatorTypes.NUM_LINKS];
            for (int i = 0; i < arr.length; i++) arr[i] = new LinkState();
            return arr;
        });
    }

    public void markLinkUp(String peerAddress, LinkSlot slot, boolean up) {
        if (slot == null) return;
        LinkState s = peerLinks(peerAddress)[slot.index];
        synchronized (s) {
            s.up = up;
            if (up) {
                if (!s.hasAck) {
                    s.lastAckMonoMs = monoClockMs.getAsLong();
                    s.hasAck = true;
                }
            } else {
                s.rttMs = null;
                s.jitterMs = null;
                s.lossRate = null;
                s.throughputBps = null;
                s.rssiDbm = null;
                s.queueUtil = null;
                s.failureEwma = 0f;
                s.lastAckMonoMs = 0L;
                s.hasAck = false;
            }
        }
    }

    public void observeRtt(String peerAddress, LinkSlot slot, double rttMs, double jitterMs) {
        if (slot == null || !Double.isFinite(rttMs) || rttMs < 0.0) return;
        LinkState s = peerLinks(peerAddress)[slot.index];
        synchronized (s) {
            s.up = true;
            s.rttMs = clampFloat(rttMs);
            if (Double.isFinite(jitterMs) && jitterMs >= 0.0) {
                s.jitterMs = clampFloat(jitterMs);
            }
            s.failureEwma *= 0.70f;
            s.lastAckMonoMs = monoClockMs.getAsLong();
            s.hasAck = true;
        }
    }

    public void observeThroughput(String peerAddress, LinkSlot slot, double bytesPerSec) {
        if (slot == null || !Double.isFinite(bytesPerSec) || bytesPerSec <= 0.0) return;
        LinkState s = peerLinks(peerAddress)[slot.index];
        synchronized (s) {
            s.up = true;
            s.throughputBps = clampFloat(bytesPerSec * 8.0);
            s.failureEwma *= 0.75f;
            s.lastAckMonoMs = monoClockMs.getAsLong();
            s.hasAck = true;
        }
    }

    public void observeRssi(String peerAddress, LinkSlot slot, float rssiDbm) {
        if (slot == null || !Float.isFinite(rssiDbm)) return;
        LinkState s = peerLinks(peerAddress)[slot.index];
        synchronized (s) {
            s.rssiDbm = rssiDbm;
        }
    }

    public void observeLoss(String peerAddress, LinkSlot slot, float lossRate) {
        if (slot == null || !Float.isFinite(lossRate)) return;
        LinkState s = peerLinks(peerAddress)[slot.index];
        synchronized (s) {
            s.lossRate = Math.max(0f, Math.min(1f, lossRate));
        }
    }

    public void observeQueueUtil(String peerAddress, LinkSlot slot, float queueUtil) {
        if (slot == null || !Float.isFinite(queueUtil)) return;
        LinkState s = peerLinks(peerAddress)[slot.index];
        synchronized (s) {
            s.queueUtil = Math.max(0f, Math.min(1f, queueUtil));
        }
    }

    public void observeFailure(String peerAddress, LinkSlot slot) {
        if (slot == null) return;
        LinkState s = peerLinks(peerAddress)[slot.index];
        synchronized (s) {
            s.failureEwma = Math.min(1.0f, 0.35f + 0.65f * s.failureEwma);
        }
    }

    public void setVideoActive(boolean active) {
        this.videoActive = active;
    }

    public void setBulkBacklogNorm(float norm) {
        if (Float.isFinite(norm)) this.bulkBacklogNorm = Math.max(0f, Math.min(1f, norm));
    }

    public void setControlUrgency(float urgency) {
        if (Float.isFinite(urgency)) this.controlUrgency = Math.max(0f, Math.min(1f, urgency));
    }

    public void setClockSkewMs(float skewMs) {
        if (Float.isFinite(skewMs)) this.clockSkewMs = skewMs;
    }

    public void removePeer(String peerAddress) {
        if (peerAddress != null) peers.remove(peerAddress);
    }

    public TelemetrySnapshot snapshot(String peerAddress) {
        long nowWall = System.currentTimeMillis();
        long nowMono = monoClockMs.getAsLong();
        LinkState[] state = peerLinks(peerAddress);
        LinkObservation[] obs = new LinkObservation[CoordinatorTypes.NUM_LINKS];
        int missingSlots = 0;
        int totalSlots = CoordinatorTypes.NUM_LINKS * 6;

        for (int i = 0; i < CoordinatorTypes.NUM_LINKS; i++) {
            LinkState s = state[i];
            synchronized (s) {
                if (s.rttMs == null) missingSlots++;
                if (s.jitterMs == null) missingSlots++;
                if (s.lossRate == null) missingSlots++;
                if (s.throughputBps == null) missingSlots++;
                if (s.rssiDbm == null) missingSlots++;
                if (s.queueUtil == null) missingSlots++;
                float ageMs = !s.hasAck ? 0f : Math.max(0f, nowMono - s.lastAckMonoMs);
                obs[i] = new LinkObservation(
                        s.up,
                        s.rttMs,
                        s.jitterMs,
                        s.lossRate,
                        s.throughputBps,
                        s.rssiDbm,
                        s.queueUtil,
                        s.failureEwma,
                        ageMs);
            }
        }

        GlobalObservation global = new GlobalObservation(
                readScreenOn(),
                readBatteryFrac(),
                readThermalLevel(),
                videoActive,
                bulkBacklogNorm,
                controlUrgency,
                missingSlots / (float) totalSlots,
                clockSkewMs);
        return new TelemetrySnapshot(nowWall, obs, global);
    }

    private static float clampFloat(double value) {
        if (value >= Float.MAX_VALUE) return Float.MAX_VALUE;
        if (value <= 0.0) return 0f;
        return (float) value;
    }

    private boolean readScreenOn() {
        if (context == null) return true;
        try {
            PowerManager pm = (PowerManager) context.getSystemService(Context.POWER_SERVICE);
            return pm == null || pm.isInteractive();
        } catch (Exception ignored) {
            return true;
        }
    }

    private float readBatteryFrac() {
        if (context == null) return 0.5f;
        try {
            Intent intent = context.registerReceiver(
                    null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
            if (intent == null) return 0.5f;
            int level = intent.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
            int scale = intent.getIntExtra(BatteryManager.EXTRA_SCALE, -1);
            if (level < 0 || scale <= 0) return 0.5f;
            return Math.max(0f, Math.min(1f, level / (float) scale));
        } catch (Exception ignored) {
            return 0.5f;
        }
    }

    private float readThermalLevel() {
        if (context == null || Build.VERSION.SDK_INT < 29) return 0f;
        try {
            PowerManager pm = (PowerManager) context.getSystemService(Context.POWER_SERVICE);
            if (pm == null) return 0f;
            return Math.max(0f, Math.min(1f, pm.getCurrentThermalStatus() / 4.0f));
        } catch (Exception ignored) {
            return 0f;
        }
    }
}
