package com.jeevesh415.blutoothconnector.capability;

import android.content.Context;
import android.media.Ringtone;
import android.media.RingtoneManager;
import android.net.Uri;
import android.os.Handler;
import android.os.Looper;

import com.jeevesh415.blutoothconnector.protocol.Frame;
import com.jeevesh415.blutoothconnector.protocol.Protocol;

import org.json.JSONObject;

/**
 * Explicitly authorized "Find / Ring Phone" capability ({@code device.ring}).
 * Plays the system alarm/ringtone with an automatic 30-second safety stop.
 */
public final class RingPhoneCapability implements Capability {
    public static final String ID = "device.ring";
    private static final long AUTO_STOP_MS = 30_000L;

    private final Context context;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private Ringtone activeRingtone;
    private volatile boolean ringing;
    private final Runnable autoStop = this::stopLockedSafe;

    public RingPhoneCapability(Context context) {
        this.context = context.getApplicationContext();
    }

    @Override public String id() { return ID; }
    @Override public String version() { return "1.0"; }
    @Override public boolean requiresExplicitAuthorization() { return true; }

    @Override public boolean canHandle(Frame command) {
        if (command == null
                || !Protocol.COMMAND.equals(command.type)
                || !ID.equals(command.payload.optString("capability", ""))) {
            return false;
        }
        String op = command.payload.optString("operation", "");
        return "start".equals(op) || "stop".equals(op) || "status".equals(op);
    }

    @Override public synchronized Frame handle(Frame command) throws Exception {
        String op = command.payload.optString("operation", "");
        if ("start".equals(op)) {
            stopLocked();
            Uri uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_ALARM);
            if (uri == null) uri = RingtoneManager.getDefaultUri(RingtoneManager.TYPE_RINGTONE);
            if (uri == null) throw new IllegalStateException("No ringtone available");
            Ringtone r = RingtoneManager.getRingtone(context, uri);
            if (r == null) throw new IllegalStateException("Could not create Ringtone");
            r.setAudioAttributes(new android.media.AudioAttributes.Builder()
                    .setUsage(android.media.AudioAttributes.USAGE_ALARM)
                    .setContentType(android.media.AudioAttributes.CONTENT_TYPE_SONIFICATION)
                    .build());
            if (android.os.Build.VERSION.SDK_INT >= 28) {
                r.setLooping(true);
            }
            r.play();
            activeRingtone = r;
            ringing = true;
            handler.removeCallbacks(autoStop);
            handler.postDelayed(autoStop, AUTO_STOP_MS);
        } else if ("stop".equals(op)) {
            stopLocked();
        } else if (!"status".equals(op)) {
            throw new IllegalArgumentException("Unsupported ring operation: " + op);
        }

        if (ringing && (activeRingtone == null || !activeRingtone.isPlaying())) {
            ringing = false;
        }

        return new Frame(
                Protocol.VERSION,
                Protocol.RESULT,
                command.sequence,
                System.currentTimeMillis(),
                new JSONObject().put("ringing", ringing));
    }

    private synchronized void stopLockedSafe() {
        stopLocked();
    }

    private void stopLocked() {
        handler.removeCallbacks(autoStop);
        if (activeRingtone != null) {
            try { activeRingtone.stop(); } catch (Exception ignored) {}
            activeRingtone = null;
        }
        ringing = false;
    }

    @Override public synchronized void close() {
        stopLocked();
    }
}
