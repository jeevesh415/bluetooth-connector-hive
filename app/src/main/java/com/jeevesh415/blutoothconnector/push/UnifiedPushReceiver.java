package com.jeevesh415.blutoothconnector.push;

import android.annotation.TargetApi;
import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.os.Build;

import com.jeevesh415.blutoothconnector.ConnectionService;
import com.jeevesh415.blutoothconnector.MainActivity;

import java.util.UUID;

/**
 * Receives UnifiedPush AND_3.1.0 broadcasts from the user's chosen distributor
 * (e.g. ntfy or NextPush). Validates connection token (and sender package on API 34+
 * when shared), sends MESSAGE_ACK per spec, verifies HMAC-SHA256 + timestamp + persisted
 * replay nonce, and starts a bounded wake session on ConnectionService.
 *
 * Media requests (camera/mic/screen) always post a visible tap-to-open notification
 * to satisfy Android 14+ while-in-use privacy requirements legally.
 */
public final class UnifiedPushReceiver extends BroadcastReceiver {
    private static final String WAKE_CHANNEL = "wake_alerts";
    private static final int WAKE_NOTIFICATION_ID = 19;

    @Override public void onReceive(Context context, Intent intent) {
        if (context == null || intent == null) return;
        String action = intent.getAction();
        if (action == null) return;

        String expectedToken = UnifiedPushStore.connectionToken(context);
        String distributorPkg = UnifiedPushStore.distributorPackage(context);
        String incomingToken = intent.getStringExtra(UnifiedPushClient.EXTRA_TOKEN);
        if (expectedToken.isEmpty() || !expectedToken.equals(incomingToken)) {
            return;
        }
        if (Build.VERSION.SDK_INT >= 34 && !distributorPkg.isEmpty()) {
            String sender = Api34SenderHelper.sentFromPackage(this);
            if (sender != null && !sender.equals(distributorPkg)) {
                return;
            }
        }

        String msgId = intent.getStringExtra(UnifiedPushClient.EXTRA_MESSAGE_ID);

        if (UnifiedPushClient.ACTION_NEW_ENDPOINT.equals(action)) {
            String endpoint = intent.getStringExtra(UnifiedPushClient.EXTRA_ENDPOINT);
            if (msgId != null && !msgId.isEmpty()) {
                UnifiedPushClient.acknowledge(context, distributorPkg, incomingToken, msgId);
            }
            if (WakeProtocol.isValidEndpointUrl(endpoint)) {
                UnifiedPushStore.setEndpoint(context, endpoint);
                UnifiedPushStore.setLastStatus(context, "Ready (" + distributorPkg + ")");
            } else {
                UnifiedPushStore.setLastStatus(context, "Rejected invalid endpoint URL");
            }
            return;
        }

        if (UnifiedPushClient.ACTION_UNREGISTERED.equals(action)) {
            // Never silently switch to EXTRA_USE_DISTRIBUTOR without explicit user consent.
            UnifiedPushStore.clearRegistration(context);
            String nextDistributor = intent.getStringExtra(UnifiedPushClient.EXTRA_USE_DISTRIBUTOR);
            if (nextDistributor != null && !nextDistributor.trim().isEmpty()) {
                UnifiedPushStore.setLastStatus(
                        context,
                        "Unregistered — open Permissions to approve a new distributor");
            } else {
                UnifiedPushStore.setLastStatus(context, "Unregistered by distributor");
            }
            return;
        }

        if (UnifiedPushClient.ACTION_REGISTRATION_FAILED.equals(action)) {
            if (WakeProtocol.isValidEndpointUrl(UnifiedPushStore.endpoint(context))) {
                return;
            }
            String reason = intent.getStringExtra(UnifiedPushClient.EXTRA_REASON);
            String safeReason = (reason == null || reason.isEmpty())
                    ? "UNKNOWN"
                    : UnifiedPushStore.sanitizeStatus(reason);
            // Per AND_3.1.0, rotate token before retrying after registration failure.
            UnifiedPushStore.setEndpoint(context, "");
            UnifiedPushStore.setConnectionToken(context, UUID.randomUUID().toString());
            UnifiedPushStore.setLastStatus(context, "Failed: " + safeReason);
            return;
        }

        if (UnifiedPushClient.ACTION_TEMP_UNAVAILABLE.equals(action)) {
            UnifiedPushStore.setLastStatus(context, "Push server temporarily unavailable");
            return;
        }

        if (UnifiedPushClient.ACTION_MESSAGE.equals(action)) {
            if (msgId != null && !msgId.isEmpty()) {
                UnifiedPushClient.acknowledge(context, distributorPkg, incomingToken, msgId);
            }
            byte[] payload = intent.getByteArrayExtra(UnifiedPushClient.EXTRA_BYTES_MESSAGE);
            String secret = UnifiedPushStore.getOrCreateSecret(context);
            long nowMs = System.currentTimeMillis();
            UnifiedPushStore.ensureReplayCacheLoaded(context, nowMs);
            WakeProtocol.KnockPayload knock = WakeProtocol.verifyKnock(
                    payload, secret, nowMs, UnifiedPushStore.REPLAY_CACHE);
            if (knock == null) {
                return;
            }
            UnifiedPushStore.persistReplayCache(context, nowMs);
            UnifiedPushStore.recordWake(context, nowMs);
            UnifiedPushStore.setLastStatus(context, "Woken by " + knock.fromId);
            handleValidWake(context, knock);
        }
    }

    private static void handleValidWake(Context context, WakeProtocol.KnockPayload knock) {
        Intent serviceIntent = new Intent(context, ConnectionService.class)
                .setAction(ConnectionService.ACTION_WAKE_SESSION)
                .putExtra(ConnectionService.EXTRA_WAKE_FROM_ID, knock.fromId)
                .putExtra(ConnectionService.EXTRA_WAKE_HOST, knock.host)
                .putExtra(ConnectionService.EXTRA_WAKE_PORT, knock.port)
                .putExtra(ConnectionService.EXTRA_WAKE_MEDIA, knock.media);

        boolean started = false;
        try {
            if (Build.VERSION.SDK_INT >= 26) {
                context.startForegroundService(serviceIntent);
            } else {
                context.startService(serviceIntent);
            }
            started = true;
        } catch (Exception ignored) {
            started = false;
        }

        boolean needsUserTap = !"none".equals(knock.media) || !started;
        if (needsUserTap) {
            postWakeNotification(context, knock.fromId, knock.media, started);
        }
    }

    public static void postWakeNotification(
            Context context, String fromId, String media, boolean serviceStarted) {
        NotificationManager nm = context.getSystemService(NotificationManager.class);
        if (nm == null) return;
        if (Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(new NotificationChannel(
                    WAKE_CHANNEL,
                    "Incoming wake requests",
                    NotificationManager.IMPORTANCE_HIGH));
        }
        String safeFrom = UnifiedPushStore.sanitizeStatus(fromId);
        if (safeFrom.isEmpty()) safeFrom = "Peer";
        String safeMedia = WakeProtocol.normalizeMedia(media);
        String label;
        if ("camera".equals(safeMedia)) label = "requests camera — tap to open";
        else if ("mic".equals(safeMedia)) label = "requests microphone — tap to open";
        else if ("screen".equals(safeMedia)) label = "requests screen share — tap to open";
        else label = serviceStarted
                ? "is connecting — tap to view"
                : "wants to connect — tap to open Hive";

        Intent open = new Intent(context, MainActivity.class)
                .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK | Intent.FLAG_ACTIVITY_SINGLE_TOP);
        PendingIntent pi = PendingIntent.getActivity(
                context,
                WAKE_NOTIFICATION_ID,
                open,
                PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);

        Notification.Builder b = Build.VERSION.SDK_INT >= 26
                ? new Notification.Builder(context, WAKE_CHANNEL)
                : new Notification.Builder(context);
        b.setContentTitle("Hive Wake • " + safeFrom)
                .setContentText(label)
                .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
                .setAutoCancel(true)
                .setContentIntent(pi);
        try {
            nm.notify(WAKE_NOTIFICATION_ID, b.build());
        } catch (Exception ignored) {}
    }

    @TargetApi(34)
    private static final class Api34SenderHelper {
        static String sentFromPackage(BroadcastReceiver receiver) {
            return receiver.getSentFromPackage();
        }
    }
}
