package com.jeevesh415.blutoothconnector.capability;

import android.content.Context;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraManager;

import com.jeevesh415.blutoothconnector.protocol.Frame;
import com.jeevesh415.blutoothconnector.protocol.Protocol;

import org.json.JSONObject;

/**
 * Real device flashlight/torch control capability ({@code device.torch}) using
 * Android's {@link CameraManager#setTorchMode(String, boolean)}.
 */
public final class FlashlightCapability implements Capability {
    public static final String ID = "device.torch";

    private final Context context;
    private volatile boolean torchOn;

    public FlashlightCapability(Context context) {
        this.context = context.getApplicationContext();
    }

    @Override public String id() { return ID; }
    @Override public String version() { return "1.0"; }

    @Override public boolean requiresExplicitAuthorization() {
        return true;
    }

    @Override public boolean canHandle(Frame command) {
        if (command == null || !Protocol.COMMAND.equals(command.type)) {
            return false;
        }
        String op = command.payload.optString("operation", "");
        return "toggle".equals(op) || "on".equals(op) || "off".equals(op) || "status".equals(op);
    }

    @Override public Frame handle(Frame command) throws Exception {
        String op = command.payload.optString("operation", "toggle");
        CameraManager manager = (CameraManager) context.getSystemService(Context.CAMERA_SERVICE);
        if (manager == null) {
            throw new IllegalStateException("CameraManager unavailable");
        }
        String cameraId = findFlashCameraId(manager);
        if (cameraId == null) {
            throw new IllegalStateException("No flashlight hardware on this device");
        }

        if (!"status".equals(op)) {
            boolean next = "on".equals(op) || (!"off".equals(op) && !torchOn);
            manager.setTorchMode(cameraId, next);
            torchOn = next;
        }

        JSONObject result = new JSONObject()
                .put("available", true)
                .put("on", torchOn);
        return new Frame(
                Protocol.VERSION,
                Protocol.RESULT,
                command.sequence,
                System.currentTimeMillis(),
                result);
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
