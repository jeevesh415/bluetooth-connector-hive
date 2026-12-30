package com.jeevesh415.blutoothconnector.capability;

import android.content.Context;
import android.hardware.Sensor;
import android.hardware.SensorEvent;
import android.hardware.SensorEventListener;
import android.hardware.SensorManager;
import android.hardware.TriggerEvent;
import android.hardware.TriggerEventListener;
import android.os.Handler;
import android.os.HandlerThread;
import android.os.SystemClock;

import com.jeevesh415.blutoothconnector.protocol.Frame;
import com.jeevesh415.blutoothconnector.protocol.Protocol;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Remote sensor control plane.
 *
 * The remote peer can inspect every SensorManager sensor and control the
 * acquisition policy exposed by Android: sampling period and batching latency.
 * Events run on a dedicated background HandlerThread so the main thread stays responsive.
 */
public final class SensorControlCapability implements Capability {
    private static final class TriggerRegistration {
        final TriggerEventListener listener;
        final Sensor sensor;

        TriggerRegistration(TriggerEventListener listener, Sensor sensor) {
            this.listener = listener;
            this.sensor = sensor;
        }
    }

    private final SensorManager manager;
    // Serializes callback identity checks with latest/fusion mutations and stop/reset.
    private final Object sampleLock = new Object();
    private final Map<Integer, SensorSample> latest = new ConcurrentHashMap<>();
    private final Map<Integer, SensorEventListener> listeners = new ConcurrentHashMap<>();
    private final Map<Integer, TriggerRegistration> triggerListeners = new ConcurrentHashMap<>();
    private final SensorFusionEngine fusion = new SensorFusionEngine();
    private final Map<String, Integer> fallbackHandles = new ConcurrentHashMap<>();
    private final AtomicInteger nextFallbackHandle = new AtomicInteger(0x40000000);
    private HandlerThread sensorThread;
    private Handler sensorHandler;

    public SensorControlCapability(Context context) {
        manager = (SensorManager) context.getApplicationContext()
                .getSystemService(Context.SENSOR_SERVICE);
        if (manager == null) throw new IllegalStateException("Sensor service unavailable");
    }

    @Override public String id() { return "sensor.control"; }
    @Override public String version() { return "2.2"; }
    @Override public boolean requiresExplicitAuthorization() { return true; }

    @Override public boolean canHandle(Frame command) {
        if (command == null
                || !Protocol.COMMAND.equals(command.type)
                || !id().equals(command.payload.optString("capability", ""))) {
            return false;
        }
        String op = command.payload.optString("operation", "");
        return "list".equals(op)
                || "snapshot".equals(op)
                || "configure".equals(op)
                || "optimize".equals(op)
                || "fusion".equals(op)
                || "trigger".equals(op)
                || "stop".equals(op);
    }

    @Override public synchronized Frame handle(Frame command) throws Exception {
        String operation = command.payload.optString("operation", "");
        JSONObject args = command.payload.optJSONObject("arguments");
        if (args == null) args = command.payload;

        JSONObject result;
        if ("list".equals(operation)) {
            result = listSensors();
        } else if ("snapshot".equals(operation)) {
            result = snapshot();
        } else if ("configure".equals(operation)) {
            result = configure(args);
        } else if ("optimize".equals(operation)) {
            result = optimize();
        } else if ("fusion".equals(operation)) {
            result = fusion.snapshot();
        } else if ("trigger".equals(operation)) {
            result = trigger(args);
        } else if ("stop".equals(operation)) {
            result = stop(args);
        } else {
            throw new IllegalArgumentException("Unsupported sensor operation: " + operation);
        }

        return new Frame(
                Protocol.VERSION,
                Protocol.RESULT,
                command.sequence,
                System.currentTimeMillis(),
                result);
    }

    private Handler ensureHandlerLocked() {
        if (sensorThread == null || !sensorThread.isAlive()) {
            sensorThread = new HandlerThread("hive-sensors");
            sensorThread.start();
            sensorHandler = new Handler(sensorThread.getLooper());
        }
        return sensorHandler;
    }

    private void cleanupIdleHandlerLocked() {
        if (listeners.isEmpty() && sensorThread != null) {
            sensorThread.quitSafely();
            sensorThread = null;
            sensorHandler = null;
        }
    }

    private JSONObject listSensors() throws Exception {
        JSONArray sensors = new JSONArray();
        List<Sensor> all = manager.getSensorList(Sensor.TYPE_ALL);
        for (Sensor s : all) {
            sensors.put(new JSONObject()
                    .put("handle", handleFor(s))
                    .put("androidId", s.getId())
                    .put("type", s.getType())
                    .put("name", s.getName())
                    .put("vendor", s.getVendor())
                    .put("version", s.getVersion())
                    .put("resolution", finiteOrZero(s.getResolution()))
                    .put("maxRange", finiteOrZero(s.getMaximumRange()))
                    .put("minDelayUs", Math.max(0, s.getMinDelay()))
                    .put("powerMa", finiteOrZero(s.getPower()))
                    .put("wakeUp", s.isWakeUpSensor())
                    .put("reportingMode", s.getReportingMode())
                    .put("dynamic", s.isDynamicSensor())
                    .put("stringType", s.getStringType())
                    .put("maxDelayUs", Math.max(0, s.getMaxDelay()))
                    .put("fifoMaxEventCount", s.getFifoMaxEventCount())
                    .put("fifoReservedEventCount", s.getFifoReservedEventCount())
                    .put("directChannelTypes", directChannelTypes(s))
                    .put("streamable",
                            s.getReportingMode() == Sensor.REPORTING_MODE_CONTINUOUS
                                    || s.getReportingMode() == Sensor.REPORTING_MODE_ON_CHANGE));
        }
        return new JSONObject()
                .put("count", sensors.length())
                .put("activeCount", listeners.size())
                .put("sensors", sensors);
    }

    private JSONArray directChannelTypes(Sensor sensor) {
        JSONArray out = new JSONArray();
        int maxRate = sensor.getHighestDirectReportRateLevel();
        if (maxRate >= SensorDirectRate.NORMAL) out.put("normal");
        if (maxRate >= SensorDirectRate.FAST) out.put("fast");
        if (maxRate >= SensorDirectRate.VERY_FAST) out.put("very_fast");
        if (sensor.isDirectChannelTypeSupported(
                android.hardware.SensorDirectChannel.TYPE_MEMORY_FILE)) {
            out.put("memory_file");
        }
        if (sensor.isDirectChannelTypeSupported(
                android.hardware.SensorDirectChannel.TYPE_HARDWARE_BUFFER)) {
            out.put("hardware_buffer");
        }
        return out;
    }

    private JSONObject configure(JSONObject p) throws Exception {
        Sensor sensor = findByHandle(p.optInt("handle", -1));
        if (sensor == null) throw new IllegalArgumentException("Unknown sensor handle");

        int mode = sensor.getReportingMode();
        if (mode != Sensor.REPORTING_MODE_CONTINUOUS
                && mode != Sensor.REPORTING_MODE_ON_CHANGE) {
            throw new IllegalArgumentException(
                    "This sensor is trigger-only; use its Android-supported trigger API");
        }

        int rawMinUs = sensor.getMinDelay();
        int minUs = Math.max(0, rawMinUs);
        int defaultUs = minUs > 0 ? minUs : SensorManager.SENSOR_DELAY_NORMAL;
        int requestedUs = p.optInt("periodUs", defaultUs);
        int periodUs = minUs > 0 ? Math.max(minUs, requestedUs) : Math.max(0, requestedUs);
        int maxLatencyUs = Math.max(0, p.optInt("maxReportLatencyUs", 0));

        register(sensor, periodUs, maxLatencyUs);

        double effectiveRateHz = periodUs > 0 ? 1_000_000.0 / periodUs : 0.0;
        return new JSONObject()
                .put("handle", handleFor(sensor))
                .put("name", sensor.getName())
                .put("requestedPeriodUs", requestedUs)
                .put("effectivePeriodUs", periodUs)
                .put("effectiveRateHz", effectiveRateHz)
                .put("maxReportLatencyUs", maxLatencyUs)
                .put("reportingMode", mode)
                .put("registered", true);
    }

    private JSONObject trigger(JSONObject p) throws Exception {
        int handle = p.optInt("handle", -1);
        Sensor sensor = findByHandle(handle);
        if (sensor == null) throw new IllegalArgumentException("Unknown sensor handle");

        int mode = sensor.getReportingMode();
        if (mode != Sensor.REPORTING_MODE_ONE_SHOT
                && mode != Sensor.REPORTING_MODE_SPECIAL_TRIGGER) {
            throw new IllegalArgumentException("Sensor is not a trigger-only sensor");
        }

        cancelTrigger(handle);
        final int expectedHandle = handle;
        TriggerEventListener listener =
                new TriggerEventListener() {
                    @Override public void onTrigger(TriggerEvent event) {
                        if (event == null || event.sensor == null) return;
                        int evHandle = handleFor(event.sensor);
                        float[] values = new float[event.values.length];
                        System.arraycopy(event.values, 0, values, 0, event.values.length);
                        synchronized (sampleLock) {
                            TriggerRegistration reg = triggerListeners.get(evHandle);
                            if (reg == null || reg.listener != this) return;
                            latest.put(evHandle, new SensorSample(
                                    evHandle, event.sensor.getType(), event.timestamp, -1, values));
                            if (values.length >= 3) {
                                fusion.onSample(event.sensor.getType(), event.timestamp, values);
                            }
                            triggerListeners.remove(expectedHandle, reg);
                        }
                    }
                };

        TriggerRegistration reg = new TriggerRegistration(listener, sensor);
        // Insert before arming so synchronous/immediate triggers remove the exact entry.
        synchronized (sampleLock) {
            triggerListeners.put(handle, reg);
        }
        if (!manager.requestTriggerSensor(listener, sensor)) {
            synchronized (sampleLock) {
                triggerListeners.remove(handle, reg);
            }
            throw new IllegalStateException("Trigger registration rejected");
        }

        return new JSONObject()
                .put("handle", handle)
                .put("name", sensor.getName())
                .put("triggered", false)
                .put("armed", true);
    }

    private JSONObject optimize() throws Exception {
        int started = 0;
        int skipped = 0;
        for (Sensor sensor : manager.getSensorList(Sensor.TYPE_ALL)) {
            int mode = sensor.getReportingMode();
            if (mode != Sensor.REPORTING_MODE_CONTINUOUS
                    && mode != Sensor.REPORTING_MODE_ON_CHANGE) {
                skipped++;
                continue;
            }
            int minDelay = sensor.getMinDelay();
            int periodUs = minDelay > 0 ? minDelay : SensorManager.SENSOR_DELAY_FASTEST;
            try {
                register(sensor, periodUs, 0);
                started++;
            } catch (Exception ignored) {
                skipped++;
            }
        }
        return new JSONObject()
                .put("mode", "max-performance")
                .put("requested", started)
                .put("skipped", skipped)
                .put("activeCount", listeners.size());
    }

    private void register(Sensor sensor, int periodUs, int maxLatencyUs) {
        final int handle = handleFor(sensor);
        SensorEventListener previous;
        synchronized (sampleLock) {
            previous = listeners.get(handle);
        }

        SensorEventListener listener = new SensorEventListener() {
            @Override public void onSensorChanged(SensorEvent event) {
                if (event == null || event.sensor == null) return;
                float[] values = new float[event.values.length];
                System.arraycopy(event.values, 0, values, 0, event.values.length);
                synchronized (sampleLock) {
                    if (listeners.get(handle) != this) return;
                    latest.put(handle, new SensorSample(
                            handle, event.sensor.getType(), event.timestamp, event.accuracy, values));
                    if (values.length >= 3) {
                        fusion.onSample(event.sensor.getType(), event.timestamp, values);
                    }
                }
            }

            @Override public void onAccuracyChanged(Sensor s, int accuracy) {}
        };

        boolean registered = false;
        try {
            registered = manager.registerListener(
                    listener, sensor, periodUs, maxLatencyUs, ensureHandlerLocked());
        } catch (RuntimeException error) {
            cleanupIdleHandlerLocked();
            throw error;
        }
        if (!registered) {
            cleanupIdleHandlerLocked();
            throw new IllegalStateException("Sensor registration rejected");
        }
        synchronized (sampleLock) {
            listeners.put(handle, listener);
        }
        if (previous != null) {
            manager.unregisterListener(previous);
        }
    }

    private JSONObject snapshot() throws Exception {
        JSONArray values = new JSONArray();
        long nowNs = SystemClock.elapsedRealtimeNanos();
        for (SensorSample sample : latest.values()) {
            JSONObject item = new JSONObject()
                    .put("handle", sample.id)
                    .put("type", sample.type)
                    .put("timestampNs", sample.timestampNs)
                    .put("accuracy", sample.accuracy)
                    .put("ageMs", Math.max(0, (nowNs - sample.timestampNs) / 1_000_000L));
            JSONArray v = new JSONArray();
            for (float x : sample.values) {
                v.put(Float.isFinite(x) ? x : JSONObject.NULL);
            }
            item.put("values", v);
            values.put(item);
        }
        return new JSONObject()
                .put("count", values.length())
                .put("activeCount", listeners.size())
                .put("samples", values);
    }

    private JSONObject stop(JSONObject p) throws Exception {
        int handle = p.optInt("handle", -1);
        if (handle < 0) {
            stopAllLocked();
            return new JSONObject()
                    .put("stopped", "all")
                    .put("activeCount", 0);
        }
        stopSensor(handle);
        cleanupIdleHandlerLocked();
        return new JSONObject()
                .put("stopped", handle)
                .put("activeCount", listeners.size());
    }

    private void stopAllLocked() {
        HashSet<Integer> ids = new HashSet<>();
        synchronized (sampleLock) {
            ids.addAll(listeners.keySet());
            ids.addAll(triggerListeners.keySet());
        }
        for (Integer id : ids) stopSensor(id);
        synchronized (sampleLock) {
            fusion.reset();
        }
    }

    @Override public synchronized void close() {
        stopAllLocked();
        if (sensorThread != null) {
            sensorThread.quitSafely();
            sensorThread = null;
            sensorHandler = null;
        }
    }

    private void stopSensor(int id) {
        SensorEventListener listener;
        TriggerRegistration reg;
        synchronized (sampleLock) {
            listener = listeners.remove(id);
            reg = triggerListeners.remove(id);
            latest.remove(id);
        }
        if (listener != null) manager.unregisterListener(listener);
        if (reg != null) {
            manager.cancelTriggerSensor(reg.listener, reg.sensor);
        }
    }

    private void cancelTrigger(int id) {
        TriggerRegistration reg;
        synchronized (sampleLock) {
            reg = triggerListeners.remove(id);
        }
        if (reg != null) {
            manager.cancelTriggerSensor(reg.listener, reg.sensor);
        }
    }

    private Sensor findByHandle(int handle) {
        if (handle <= 0) return null;
        for (Sensor sensor : manager.getSensorList(Sensor.TYPE_ALL)) {
            if (handleFor(sensor) == handle) return sensor;
        }
        return null;
    }

    private int handleFor(Sensor sensor) {
        int androidId = sensor.getId();
        if (androidId > 0) return androidId;

        String key = sensor.getType() + "|" + sensor.getStringType() + "|"
                + sensor.getName() + "|" + sensor.getVendor() + "|" + sensor.getVersion()
                + "|" + sensor.isWakeUpSensor() + "|" + sensor.getReportingMode()
                + "|" + sensor.getFifoMaxEventCount();
        Integer existing = fallbackHandles.get(key);
        if (existing != null) return existing;

        int candidate = nextFallbackHandle.getAndIncrement();
        if (candidate <= 0) {
            throw new IllegalStateException("Sensor handle space exhausted");
        }
        Integer raced = fallbackHandles.putIfAbsent(key, candidate);
        return raced == null ? candidate : raced;
    }

    private static double finiteOrZero(float v) {
        return Float.isFinite(v) ? v : 0.0;
    }

    private static final class SensorSample {
        final int id;
        final int type;
        final long timestampNs;
        final int accuracy;
        final float[] values;

        SensorSample(int id, int type, long timestampNs, int accuracy, float[] values) {
            this.id = id;
            this.type = type;
            this.timestampNs = timestampNs;
            this.accuracy = accuracy;
            this.values = values;
        }
    }

    private static final class SensorDirectRate {
        static final int NORMAL = 1;
        static final int FAST = 2;
        static final int VERY_FAST = 3;

        private SensorDirectRate() {}
    }
}
