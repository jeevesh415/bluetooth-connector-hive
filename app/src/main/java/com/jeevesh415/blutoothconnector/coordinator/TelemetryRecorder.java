package com.jeevesh415.blutoothconnector.coordinator;

import android.content.Context;

import java.io.BufferedWriter;
import java.io.File;
import java.io.FileWriter;
import java.util.Locale;

/**
 * Opt-in, local-only anonymized telemetry logger for future sim-to-real fine-tuning.
 *
 * Disabled by default. Stores at most 5 MiB (single rotation) in app-private storage.
 * Never logs MAC addresses, device names, keys, tokens, or message payloads.
 */
public final class TelemetryRecorder implements AutoCloseable {
    private static final long MAX_FILE_BYTES = 5L * 1024L * 1024L;

    private final File dir;
    private volatile boolean enabled;
    private BufferedWriter writer;
    private long writtenBytes;
    private int pendingFlushCount;

    public TelemetryRecorder(Context context) {
        this.dir = context == null
                ? null
                : new File(context.getFilesDir(), "telemetry");
    }

    public boolean isEnabled() {
        return enabled;
    }

    public synchronized void setEnabled(boolean enable) {
        this.enabled = enable;
        if (!enable) {
            closeWriterLocked();
        }
    }

    public synchronized void record(
            CoordinatorTypes.TelemetrySnapshot snapshot,
            CoordinatorTypes.CoordinatorAction action,
            String policyName) {
        if (!enabled || dir == null || snapshot == null || action == null) return;
        try {
            if (!dir.exists() && !dir.mkdirs() && !dir.isDirectory()) return;
            File active = new File(dir, "hive-telemetry-v1.jsonl");
            if (writer == null) {
                writtenBytes = active.exists() ? active.length() : 0L;
                writer = new BufferedWriter(new FileWriter(active, true));
            }
            if (writtenBytes >= MAX_FILE_BYTES) {
                closeWriterLocked();
                File backup = new File(dir, "hive-telemetry-v1.prev.jsonl");
                if (backup.exists() && !backup.delete()) {
                    return;
                }
                if (active.exists() && !active.renameTo(backup)) {
                    return;
                }
                writtenBytes = 0L;
                writer = new BufferedWriter(new FileWriter(active, false));
            }
            float[] x = CoordinatorTypes.encodeFeatures(snapshot);
            StringBuilder sb = new StringBuilder(512);
            sb.append("{\"v\":1,\"t\":").append(snapshot.timestampMs)
              .append(",\"policy\":\"").append(sanitize(policyName)).append('"')
              .append(",\"x\":[");
            for (int i = 0; i < x.length; i++) {
                if (i > 0) sb.append(',');
                sb.append(String.format(Locale.US, "%.4f", x[i]));
            }
            sb.append("],\"ctrl\":").append(action.controlPath)
              .append(",\"win\":").append(String.format(Locale.US, "%.3f", action.windowMultiplier))
              .append(",\"fec\":").append(String.format(Locale.US, "%.3f", action.fecBoost))
              .append(",\"vid\":").append(String.format(Locale.US, "%.3f", action.videoBitrateScale))
              .append(",\"shield\":").append(action.shieldIntervened)
              .append("}\n");
            String line = sb.toString();
            writer.write(line);
            writtenBytes += line.length();
            pendingFlushCount++;
            if (pendingFlushCount >= 16) {
                writer.flush();
                pendingFlushCount = 0;
            }
        } catch (Exception ignored) {
            closeWriterLocked();
        }
    }

    private static String sanitize(String s) {
        if (s == null) return "unknown";
        String clean = s.replaceAll("[^a-zA-Z0-9._-]", "_");
        return clean.length() > 64 ? clean.substring(0, 64) : clean;
    }

    private void closeWriterLocked() {
        if (writer != null) {
            try { writer.flush(); } catch (Exception ignored) {}
            try { writer.close(); } catch (Exception ignored) {}
            writer = null;
        }
        pendingFlushCount = 0;
    }

    @Override public synchronized void close() {
        enabled = false;
        closeWriterLocked();
    }
}
