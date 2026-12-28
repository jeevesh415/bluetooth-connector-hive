package com.jeevesh415.blutoothconnector.push;

import android.content.Context;
import android.content.SharedPreferences;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Map;

/**
 * Local storage for UnifiedPush registration state (Phone B) and saved peer
 * Wake Invites (Phone A). Never backed up (android:allowBackup="false").
 */
public final class UnifiedPushStore {
    private static final String PREFS = "hive_unified_push";
    private static final String PEERS_PREFS = "hive_wake_peers";

    private static final String KEY_DISTRIBUTOR = "distributor_pkg";
    private static final String KEY_TOKEN = "conn_token";
    private static final String KEY_ENDPOINT = "endpoint_url";
    private static final String KEY_SECRET = "wake_secret";
    private static final String KEY_STATUS = "last_status";
    private static final String KEY_LAST_WAKE_MS = "last_wake_ms";

    public static final WakeProtocol.ReplayCache REPLAY_CACHE = new WakeProtocol.ReplayCache(128);

    private UnifiedPushStore() {}

    public static String distributorPackage(Context ctx) {
        return prefs(ctx).getString(KEY_DISTRIBUTOR, "");
    }

    public static void setDistributorPackage(Context ctx, String pkg) {
        prefs(ctx).edit().putString(KEY_DISTRIBUTOR, pkg == null ? "" : pkg.trim()).commit();
    }

    public static String connectionToken(Context ctx) {
        return prefs(ctx).getString(KEY_TOKEN, "");
    }

    public static void setConnectionToken(Context ctx, String token) {
        prefs(ctx).edit().putString(KEY_TOKEN, token == null ? "" : token).commit();
    }

    public static String endpoint(Context ctx) {
        return prefs(ctx).getString(KEY_ENDPOINT, "");
    }

    public static void setEndpoint(Context ctx, String endpoint) {
        prefs(ctx).edit().putString(KEY_ENDPOINT, endpoint == null ? "" : endpoint).commit();
    }

    public static String getOrCreateSecret(Context ctx) {
        SharedPreferences p = prefs(ctx);
        String existing = p.getString(KEY_SECRET, "");
        if (existing != null && !existing.isEmpty()) {
            try {
                WakeProtocol.decodeSecret(existing);
                return existing;
            } catch (Exception ignored) {}
        }
        String fresh = WakeProtocol.generateSecretBase64Url();
        p.edit().putString(KEY_SECRET, fresh).commit();
        return fresh;
    }

    public static String rotateSecret(Context ctx) {
        String fresh = WakeProtocol.generateSecretBase64Url();
        prefs(ctx).edit().putString(KEY_SECRET, fresh).commit();
        return fresh;
    }

    public static String lastStatus(Context ctx) {
        return prefs(ctx).getString(KEY_STATUS, "");
    }

    public static void setLastStatus(Context ctx, String status) {
        prefs(ctx).edit().putString(KEY_STATUS, status == null ? "" : status).commit();
    }

    public static long lastWakeMs(Context ctx) {
        return prefs(ctx).getLong(KEY_LAST_WAKE_MS, 0L);
    }

    public static void recordWake(Context ctx, long nowMs) {
        prefs(ctx).edit().putLong(KEY_LAST_WAKE_MS, nowMs).commit();
    }

    public static void clearRegistration(Context ctx) {
        prefs(ctx).edit()
                .remove(KEY_TOKEN)
                .remove(KEY_ENDPOINT)
                .remove(KEY_DISTRIBUTOR)
                .commit();
    }

    public static boolean isRegistered(Context ctx) {
        String ep = endpoint(ctx);
        String dist = distributorPackage(ctx);
        String tok = connectionToken(ctx);
        return !dist.isEmpty() && !tok.isEmpty() && WakeProtocol.isValidEndpointUrl(ep);
    }

    public static void savePeerInvite(Context ctx, WakeProtocol.WakeInvite invite) {
        String encoded = WakeProtocol.encodeInvite(invite);
        peerPrefs(ctx).edit().putString(invite.deviceId, encoded).commit();
    }

    public static void removePeerInvite(Context ctx, String deviceId) {
        if (deviceId == null || deviceId.isEmpty()) return;
        peerPrefs(ctx).edit().remove(deviceId).commit();
    }

    public static List<WakeProtocol.WakeInvite> listPeerInvites(Context ctx) {
        Map<String, ?> all = peerPrefs(ctx).getAll();
        if (all == null || all.isEmpty()) return Collections.emptyList();
        List<WakeProtocol.WakeInvite> out = new ArrayList<>();
        for (Object value : all.values()) {
            if (!(value instanceof String)) continue;
            try {
                out.add(WakeProtocol.parseInvite((String) value));
            } catch (Exception ignored) {}
        }
        return out;
    }

    private static SharedPreferences prefs(Context ctx) {
        return ctx.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    private static SharedPreferences peerPrefs(Context ctx) {
        return ctx.getApplicationContext().getSharedPreferences(PEERS_PREFS, Context.MODE_PRIVATE);
    }
}
