package com.jeevesh415.blutoothconnector.capability;

import android.hardware.Sensor;

import org.json.JSONArray;
import org.json.JSONException;
import org.json.JSONObject;

import java.util.Arrays;

/**
 * Lightweight inertial/magnetic fusion for remote sensor telemetry.
 *
 * Propagates attitude with gyroscope angular velocity and adaptively corrects
 * tilt from accelerometer gravity and yaw from magnetometer heading directly in
 * quaternion/vector space (avoiding Euler gimbal lock at pitch = ±90°) in an
 * East-North-Up convention.
 */
public final class SensorFusionEngine {
    private static final double GRAVITY = 9.80665;
    private static final double MIN_DT = 1.0e-5;
    private static final double MAX_DT = 0.05;

    // Quaternion q = [w, x, y, z], mapping body-frame vectors to world ENU.
    private final double[] q = {1.0, 0.0, 0.0, 0.0};
    private final float[] accel = new float[3];
    private final float[] magnet = new float[3];
    private final float[] gyro = new float[3];

    private boolean haveAccel;
    private boolean haveMagnet;
    private boolean haveGyro;
    private long lastGyroTimestampNs;
    private long lastAccelTimestampNs;
    private long lastMagTimestampNs;

    public synchronized void reset() {
        Arrays.fill(q, 0.0);
        q[0] = 1.0;
        Arrays.fill(accel, 0.0f);
        Arrays.fill(magnet, 0.0f);
        Arrays.fill(gyro, 0.0f);
        haveAccel = false;
        haveMagnet = false;
        haveGyro = false;
        lastGyroTimestampNs = 0L;
        lastAccelTimestampNs = 0L;
        lastMagTimestampNs = 0L;
    }

    public synchronized void onSample(
            int sensorType,
            long timestampNs,
            float[] values) {
        if (values == null || values.length < 3) return;
        if (!Float.isFinite(values[0])
                || !Float.isFinite(values[1])
                || !Float.isFinite(values[2])) {
            return;
        }

        if (sensorType == Sensor.TYPE_ACCELEROMETER) {
            if (timestampNs <= lastAccelTimestampNs && haveAccel) return;
            System.arraycopy(values, 0, accel, 0, 3);
            haveAccel = true;
            lastAccelTimestampNs = timestampNs;
            correctTilt();
            return;
        }

        if (sensorType == Sensor.TYPE_MAGNETIC_FIELD) {
            if (timestampNs <= lastMagTimestampNs && haveMagnet) return;
            System.arraycopy(values, 0, magnet, 0, 3);
            haveMagnet = true;
            lastMagTimestampNs = timestampNs;
            correctHeading();
            return;
        }

        if (sensorType == Sensor.TYPE_GYROSCOPE) {
            if (haveGyro && timestampNs <= lastGyroTimestampNs) return;
            System.arraycopy(values, 0, gyro, 0, 3);
            if (haveGyro && lastGyroTimestampNs > 0L) {
                double dt = (timestampNs - lastGyroTimestampNs) / 1_000_000_000.0;
                dt = Math.max(MIN_DT, Math.min(MAX_DT, dt));
                propagate(values, dt);
            }
            haveGyro = true;
            lastGyroTimestampNs = timestampNs;
        }
    }

    synchronized double[] quaternionCopy() {
        return q.clone();
    }

    synchronized double[] eulerDegreesCopy() {
        return toEuler(q);
    }

    public synchronized JSONObject snapshot() throws JSONException {
        double[] euler = toEuler(q);
        double ax = accel[0];
        double ay = accel[1];
        double az = accel[2];
        double accelNorm = haveAccel
                ? Math.sqrt(ax * ax + ay * ay + az * az)
                : Double.NaN;

        JSONObject out = new JSONObject();
        out.put("available", haveGyro || haveAccel || haveMagnet);
        out.put("gyro", array(gyro));
        out.put("quaternion", array(q));
        out.put("eulerDeg", array(euler));
        out.put("rollDeg", finiteOrNull(euler[0]));
        out.put("pitchDeg", finiteOrNull(euler[1]));
        out.put("yawDeg", finiteOrNull(euler[2]));
        out.put("accelerationNormMps2", finiteOrNull(accelNorm));
        out.put("gravityErrorMps2", finiteOrNull(accelNorm - GRAVITY));
        out.put("usedAccelerometer", haveAccel);
        out.put("usedMagnetometer", haveMagnet);
        out.put("lastGyroTimestampNs", lastGyroTimestampNs);
        out.put("lastAccelTimestampNs", lastAccelTimestampNs);
        out.put("lastMagnetometerTimestampNs", lastMagTimestampNs);
        return out;
    }

    private void propagate(float[] omega, double dt) {
        double wx = omega[0];
        double wy = omega[1];
        double wz = omega[2];

        double magnitude = Math.sqrt(wx * wx + wy * wy + wz * wz);
        double halfTheta = 0.5 * magnitude * dt;

        double dw;
        double scale;
        if (magnitude < 1.0e-9) {
            dw = 1.0;
            scale = 0.5 * dt;
        } else {
            dw = Math.cos(halfTheta);
            scale = Math.sin(halfTheta) / magnitude;
        }

        double[] dq = {dw, wx * scale, wy * scale, wz * scale};
        double[] next = multiply(q, dq);
        System.arraycopy(next, 0, q, 0, 4);
        normalize(q);
    }

    private void correctTilt() {
        double ax = accel[0];
        double ay = accel[1];
        double az = accel[2];
        double norm = Math.sqrt(ax * ax + ay * ay + az * az);
        if (norm < 1.0e-6) return;

        double trust = 1.0 - Math.min(1.0, Math.abs(norm - GRAVITY) / (0.35 * GRAVITY));
        trust = Math.max(0.0, trust);
        if (trust == 0.0) return;

        double ux = ax / norm;
        double uy = ay / norm;
        double uz = az / norm;

        // Predicted gravity (+Z_world) expressed in body frame: R(q)^T * (0, 0, 1).
        double w = q[0];
        double x = q[1];
        double y = q[2];
        double z = q[3];
        double gx = 2.0 * (x * z - w * y);
        double gy = 2.0 * (y * z + w * x);
        double gz = 1.0 - 2.0 * (x * x + y * y);

        // Shortest-arc body-frame correction rotating measured u onto predicted g (gimbal-lock free).
        double dot = Math.max(-1.0, Math.min(1.0, ux * gx + uy * gy + uz * gz));
        double cx = uy * gz - uz * gy;
        double cy = uz * gx - ux * gz;
        double cz = ux * gy - uy * gx;
        double crossNorm = Math.sqrt(cx * cx + cy * cy + cz * cz);
        double angle = Math.acos(dot);
        if (angle < 1.0e-9) return;

        double axisX;
        double axisY;
        double axisZ;
        if (crossNorm < 1.0e-9) {
            // Nearly antiparallel (180° inverted); choose any unit axis orthogonal to u.
            if (Math.abs(ux) < 0.9) {
                axisX = 0.0;
                axisY = -uz;
                axisZ = uy;
            } else {
                axisX = uz;
                axisY = 0.0;
                axisZ = -ux;
            }
            double orthoNorm = Math.sqrt(axisX * axisX + axisY * axisY + axisZ * axisZ);
            axisX /= orthoNorm;
            axisY /= orthoNorm;
            axisZ /= orthoNorm;
        } else {
            axisX = cx / crossNorm;
            axisY = cy / crossNorm;
            axisZ = cz / crossNorm;
        }

        double alpha = 0.12 * trust;
        double half = 0.5 * alpha * angle;
        double s = Math.sin(half);
        double[] dq = {Math.cos(half), axisX * s, axisY * s, axisZ * s};
        double[] next = multiply(q, dq);
        System.arraycopy(next, 0, q, 0, 4);
        normalize(q);
    }

    private void correctHeading() {
        if (!haveAccel) return;
        double ax = accel[0];
        double ay = accel[1];
        double az = accel[2];
        if (Math.sqrt(ax * ax + ay * ay + az * az) < 1.0e-6) return;

        // Rotate body-frame magnetic vector into world ENU frame: m_world = R(q) * m_body.
        double w = q[0];
        double x = q[1];
        double y = q[2];
        double z = q[3];
        double mx = magnet[0];
        double my = magnet[1];
        double mz = magnet[2];

        double mwx = (1.0 - 2.0 * (y * y + z * z)) * mx
                + 2.0 * (x * y - w * z) * my
                + 2.0 * (x * z + w * y) * mz;
        double mwy = 2.0 * (x * y + w * z) * mx
                + (1.0 - 2.0 * (x * x + z * z)) * my
                + 2.0 * (y * z - w * x) * mz;
        if (Math.hypot(mwx, mwy) <= 1.0e-6) return;

        // ENU convention: magnetic North is +Y_world, so world-Z yaw correction aligns (mwx, mwy) to (0, +r).
        double deltaYaw = Math.atan2(mwx, mwy);
        double half = 0.5 * 0.06 * deltaYaw;
        double[] dqYaw = {Math.cos(half), 0.0, 0.0, Math.sin(half)};
        double[] next = multiply(dqYaw, q);
        System.arraycopy(next, 0, q, 0, 4);
        normalize(q);
    }

    private static double[] toEuler(double[] quaternion) {
        double w = quaternion[0];
        double x = quaternion[1];
        double y = quaternion[2];
        double z = quaternion[3];

        double sinRoll = 2.0 * (w * x + y * z);
        double cosRoll = 1.0 - 2.0 * (x * x + y * y);
        double roll = Math.atan2(sinRoll, cosRoll);

        double sinPitch = 2.0 * (w * y - z * x);
        sinPitch = Math.max(-1.0, Math.min(1.0, sinPitch));
        double pitch = Math.asin(sinPitch);

        double sinYaw = 2.0 * (w * z + x * y);
        double cosYaw = 1.0 - 2.0 * (y * y + z * z);
        double yaw = Math.atan2(sinYaw, cosYaw);

        return new double[] {
                Math.toDegrees(roll),
                Math.toDegrees(pitch),
                Math.toDegrees(yaw)
        };
    }

    private static double[] multiply(double[] a, double[] b) {
        return new double[] {
                a[0] * b[0] - a[1] * b[1] - a[2] * b[2] - a[3] * b[3],
                a[0] * b[1] + a[1] * b[0] + a[2] * b[3] - a[3] * b[2],
                a[0] * b[2] - a[1] * b[3] + a[2] * b[0] + a[3] * b[1],
                a[0] * b[3] + a[1] * b[2] - a[2] * b[1] + a[3] * b[0]
        };
    }

    private static void normalize(double[] value) {
        double norm = Math.sqrt(
                value[0] * value[0] + value[1] * value[1]
                        + value[2] * value[2] + value[3] * value[3]);
        if (!Double.isFinite(norm) || norm < 1.0e-12) {
            value[0] = 1.0;
            value[1] = value[2] = value[3] = 0.0;
            return;
        }
        for (int i = 0; i < 4; i++) value[i] /= norm;
    }

    private static Object finiteOrNull(double value) {
        return Double.isFinite(value) ? value : JSONObject.NULL;
    }

    private static JSONArray array(float[] values) throws JSONException {
        JSONArray out = new JSONArray();
        for (float value : values) out.put(Float.isFinite(value) ? value : JSONObject.NULL);
        return out;
    }

    private static JSONArray array(double[] values) throws JSONException {
        JSONArray out = new JSONArray();
        for (double value : values) out.put(Double.isFinite(value) ? value : JSONObject.NULL);
        return out;
    }
}
