package com.jeevesh415.blutoothconnector.capability;

import android.content.Context;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraManager;
import android.os.Handler;
import android.os.HandlerThread;

import com.jeevesh415.blutoothconnector.protocol.Frame;
import com.jeevesh415.blutoothconnector.protocol.Protocol;

import org.json.JSONObject;

/**
 * Real device flashlight/torch control capability ({@code device.torch}) using
 * Android's {@link CameraManager#setTorchMode(String, boolean)} with live OS callback tracking.
 */
public final class FlashlightCapability implements Capability {
    public static final String ID = "device.torch";

    private final Context context;
    private CameraManager manager;
    private String flashCameraId;
    private HandlerThread callbackThread;
    private CameraManager.TorchCallback torchCallback;
    private volatile boolean torchOn;
    private volatile boolean unavailable;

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
        if (torchCallback != null && cameraId.equals(flashCameraId)) {
            return;
        }
        closeLocked();
        manager = cm;
        flashCameraId = cameraId;
        callbackThread = new HandlerThread("hive-torch-cb");
        callbackThread.start();
        torchCallback = new CameraManager.TorchCallback() {
            @Override public void onTorchModeChanged(String id, boolean enabled) {
                if (id.equals(flashCameraId)) {
                    torchOn = enabled;
                    unavailable = false;
                }
            }

            @Override public void onTorchModeUnavailable(String id) {
                if (id.equals(flashCameraId)) {
                    unavailable = true;
                }
            }
        };
        cm.registerTorchCallback(torchCallback, new Handler(callbackThread.getLooper()));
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

        if (!"status".equals(op)) {
            if (unavailable) {
                throw new IllegalStateException("Flashlight is currently in use or unavailable");
            }
            boolean next = "on".equals(op) || ("toggle".equals(op) && !torchOn);
            cm.setTorchMode(cameraId, next);
            torchOn = next;
        }

        JSONObject result = new JSONObject()
                .put("available", !unavailable)
                .put("on", torchOn);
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
        if (manager != null && torchCallback != null) {
            try {
                manager.unregisterTorchCallback(torchCallback);
            } catch (Exception ignored) {}
        }
        torchCallback = null;
        if (callbackThread != null) {
            callbackThread.quitSafely();
            callbackThread = null;
        }
        flashCameraId = null;
        manager = null;
    }

    private static String findFlashCameraId(CameraManager manager) throws Exception {
        for (String id : manager.getCameraIdList()) {
            CameraCharacteristics chars = manager.getCameraCharacteristics(id);
            Boolean hasFlash = chars.get(CameraCharacteristics.FLASH_INFO_AVAILABLE);
            Integer facing = chars.get(CameraCharacteristics.LENS_FACING);
            if (Boolean.TRUE.equals(hasFlash)
                    && facing != null
                    && facing == CameraCharacteristics.LENS_FACING_BACK) {
                return id;
            }
        }
        for (String id : manager.getCameraIdList()) {
            CameraCharacteristics chars = manager.getCameraCharacteristics(id);
            if (Boolean.TRUE.equals(chars.get(CameraCharacteristics.FLASH_INFO_AVAILABLE))) {
                return id;
            }
        }
        return null;
    }
}
