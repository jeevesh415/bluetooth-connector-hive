package com.jeevesh415.blutoothconnector.capability;

import android.content.Context;
import android.hardware.camera2.CameraAccessException;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraManager;
import android.os.Handler;
import android.os.HandlerThread;

import com.jeevesh415.blutoothconnector.protocol.Frame;
import com.jeevesh415.blutoothconnector.protocol.Protocol;

import org.json.JSONObject;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

/**
 * Real device flashlight/torch control capability ({@code device.torch}) using
 * Android's {@link CameraManager#setTorchMode(String, boolean)} with live OS callback tracking.
 */
public final class FlashlightCapability implements Capability {
    public static final String ID = "device.torch";
    private static final long INITIAL_CALLBACK_WAIT_MS = 300L;

    private final Context context;
    private final Object stateLock = new Object();
    private CameraManager manager;
    private String flashCameraId;
    private HandlerThread callbackThread;
    private CameraManager.TorchCallback torchCallback;
    private boolean torchOn;
    private boolean unavailable;

    public FlashlightCapability(Context context) {
        this.context = context.getApplicationContext();
    }

    @Override public String id() { return ID; }
    @Override public String version() { return "1.1"; }

    @Override public boolean requiresExplicitAuthorization() {
        return true;
    }

    @Override public boolean canHandle(Frame command) {
        if (command == null
                || !Protocol.COMMAND.equals(command.type)
                || !ID.equals(command.payload.optString("capability", ""))) {
            return false;
        }
        String op = command.payload.optString("operation", "");
        return "toggle".equals(op) || "on".equals(op) || "off".equals(op) || "status".equals(op);
    }

    private void ensureCallbackLocked(CameraManager cm, String cameraId) {
        synchronized (stateLock) {
            if (torchCallback != null && cameraId.equals(flashCameraId)) {
                return;
            }
        }
        closeLocked();
        final String boundCameraId = cameraId;
        final CountDownLatch initialLatch = new CountDownLatch(1);
        HandlerThread thread = new HandlerThread("hive-torch-cb");
        thread.start();
        CameraManager.TorchCallback cb = new CameraManager.TorchCallback() {
            @Override public void onTorchModeChanged(String id, boolean enabled) {
                if (id == null || !boundCameraId.equals(id)) return;
                synchronized (stateLock) {
                    if (torchCallback != this) return;
                    torchOn = enabled;
                    unavailable = false;
                }
                initialLatch.countDown();
            }

            @Override public void onTorchModeUnavailable(String id) {
                if (id == null || !boundCameraId.equals(id)) return;
                synchronized (stateLock) {
                    if (torchCallback != this) return;
                    unavailable = true;
                }
                initialLatch.countDown();
            }
        };
        synchronized (stateLock) {
            manager = cm;
            flashCameraId = boundCameraId;
            callbackThread = thread;
            torchCallback = cb;
            torchOn = false;
            unavailable = false;
        }
        try {
            cm.registerTorchCallback(cb, new Handler(thread.getLooper()));
        } catch (RuntimeException error) {
            closeLocked();
            throw error;
        }
        try {
            initialLatch.await(INITIAL_CALLBACK_WAIT_MS, TimeUnit.MILLISECONDS);
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }
    }

    @Override public synchronized Frame handle(Frame command) throws Exception {
        String op = command.payload.optString("operation", "");
        if (!"toggle".equals(op) && !"on".equals(op) && !"off".equals(op) && !"status".equals(op)) {
            throw new IllegalArgumentException("Unsupported torch operation: " + op);
        }
        CameraManager cm = (CameraManager) context.getSystemService(Context.CAMERA_SERVICE);
        if (cm == null) {
            throw new IllegalStateException("CameraManager unavailable");
        }
        String cameraId = findFlashCameraId(cm);
        if (cameraId == null) {
            throw new IllegalStateException("No flashlight hardware on this device");
        }
        ensureCallbackLocked(cm, cameraId);

        boolean currentOn;
        boolean currentUnavailable;
        synchronized (stateLock) {
            currentOn = torchOn;
            currentUnavailable = unavailable;
        }

        if (!"status".equals(op)) {
            if (currentUnavailable) {
                throw new IllegalStateException("Flashlight is currently in use or unavailable");
            }
            boolean next = "on".equals(op) || ("toggle".equals(op) && !currentOn);
            cm.setTorchMode(cameraId, next);
            synchronized (stateLock) {
                torchOn = next;
                currentOn = next;
            }
        }

        JSONObject result = new JSONObject()
                .put("available", !currentUnavailable)
                .put("on", currentOn);
        return new Frame(
                Protocol.VERSION,
                Protocol.RESULT,
                command.sequence,
                System.currentTimeMillis(),
                result);
    }

    @Override public synchronized void close() {
        closeLocked();
    }

    private void closeLocked() {
        CameraManager localManager;
        CameraManager.TorchCallback localCallback;
        HandlerThread localThread;
        synchronized (stateLock) {
            localManager = manager;
            localCallback = torchCallback;
            localThread = callbackThread;
            torchCallback = null;
            callbackThread = null;
            flashCameraId = null;
            manager = null;
            torchOn = false;
            unavailable = false;
        }
        if (localManager != null && localCallback != null) {
            try {
                localManager.unregisterTorchCallback(localCallback);
            } catch (Exception ignored) {}
        }
        if (localThread != null) {
            localThread.quitSafely();
        }
    }

    private static String findFlashCameraId(CameraManager manager) throws Exception {
        String[] ids = manager.getCameraIdList();
        for (String id : ids) {
            try {
                CameraCharacteristics chars = manager.getCameraCharacteristics(id);
                Boolean hasFlash = chars.get(CameraCharacteristics.FLASH_INFO_AVAILABLE);
                Integer facing = chars.get(CameraCharacteristics.LENS_FACING);
                if (Boolean.TRUE.equals(hasFlash)
                        && facing != null
                        && facing == CameraCharacteristics.LENS_FACING_BACK) {
                    return id;
                }
            } catch (CameraAccessException | IllegalArgumentException ignored) {}
        }
        for (String id : ids) {
            try {
                CameraCharacteristics chars = manager.getCameraCharacteristics(id);
                if (Boolean.TRUE.equals(chars.get(CameraCharacteristics.FLASH_INFO_AVAILABLE))) {
                    return id;
                }
            } catch (CameraAccessException | IllegalArgumentException ignored) {}
        }
        return null;
    }
}
