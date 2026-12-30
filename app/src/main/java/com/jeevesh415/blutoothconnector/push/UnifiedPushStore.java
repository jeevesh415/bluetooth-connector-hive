package com.jeevesh415.blutoothconnector.push;

import android.content.Context;
import android.content.SharedPreferences;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * Local storage for UnifiedPush registration state (Phone B) and saved peer
 * Wake Invites (Phone A). Never backed up (android:allowBackup="false").
 */
public final class UnifiedPushStore {
    private static final String PREFS = "hive_unified_push";
    private static final String PEERS_PREFS = "hive_wake_peers";
    private static final String REPLAY_PREFS = "hive_wake_replay";

    private static final String KEY_DISTRIBUTOR = "distributor_pkg";
    private static final String KEY_TOKEN = "conn_token";
    private static final String KEY_ENDPOINT = "endpoint_url";
    private static final String KEY_SECRET = "wake_secret";
    private static final String KEY_STATUS = "last_status";
    private static final String KEY_LAST_WAKE_MS = "last_wake_ms";

    private static final Object SECRET_LOCK = new Object();
    private static final Object REPLAY_LOCK = new Object();
    private static final int MAX_REPLAY_ENTRIES = 256;
    private static boolean replayHydrated;

    public static final WakeProtocol.ReplayCache REPLAY_CACHE =
            new WakeProtocol.ReplayCache(MAX_REPLAY_ENTRIES);

    private UnifiedPushStore() {}

    public static String distributorPackage(Context ctx) {
        return prefs(ctx).getString(KEY_DISTRIBUTOR, "");
    }

    public static void setDistributorPackage(Context ctx, String pkg) {
        commitChecked(prefs(ctx).edit().putString(KEY_DISTRIBUTOR, pkg == null ? "" : pkg.trim()),
                "distributor_pkg");
    }

    public static String connectionToken(Context ctx) {
        return prefs(ctx).getString(KEY_TOKEN, "");
    }

    public static void setConnectionToken(Context ctx, String token) {
        commitChecked(prefs(ctx).edit().putString(KEY_TOKEN, token == null ? "" : token),
                "conn_token");
    }

    public static String endpoint(Context ctx) {
        return prefs(ctx).getString(KEY_ENDPOINT, "");
    }

    public static void setEndpoint(Context ctx, String endpoint) {
        commitChecked(prefs(ctx).edit().putString(KEY_ENDPOINT, endpoint == null ? "" : endpoint),
                "endpoint_url");
    }

    public static String getOrCreateSecret(Context ctx) {
        synchronized (SECRET_LOCK) {
            SharedPreferences p = prefs(ctx);
            String existing = p.getString(KEY_SECRET, "");
            if (existing != null && !existing.isEmpty()) {
                try {
                    WakeProtocol.decodeSecret(existing);
                    return existing;
                } catch (Exception ignored) {}
            }
            String fresh = WakeProtocol.generateSecretBase64Url();
            commitChecked(p.edit().putString(KEY_SECRET, fresh), "wake_secret");
            return fresh;
        }
    }

    public static String rotateSecret(Context ctx) {
        synchronized (SECRET_LOCK) {
            String fresh = WakeProtocol.generateSecretBase64Url();
            commitChecked(prefs(ctx).edit().putString(KEY_SECRET, fresh), "wake_secret");
            return fresh;
        }
    }

    public static String lastStatus(Context ctx) {
        return prefs(ctx).getString(KEY_STATUS, "");
    }

    public static void setLastStatus(Context ctx, String status) {
        String safe = sanitizeStatus(status);
        prefs(ctx).edit().putString(KEY_STATUS, safe).commit();
    }

    public static long lastWakeMs(Context ctx) {
        return prefs(ctx).getLong(KEY_LAST_WAKE_MS, 0L);
    }

    public static void recordWake(Context ctx, long nowMs) {
        prefs(ctx).edit().putLong(KEY_LAST_WAKE_MS, nowMs).commit();
    }

    public static void clearRegistration(Context ctx) {
        commitChecked(
                prefs(ctx).edit()
                        .remove(KEY_TOKEN)
                        .remove(KEY_ENDPOINT)
                        .remove(KEY_DISTRIBUTOR),
                "clearRegistration");
    }

    public static boolean isRegistered(Context ctx) {
        String ep = endpoint(ctx);
        String dist = distributorPackage(ctx);
        String tok = connectionToken(ctx);
        return !dist.isEmpty() && !tok.isEmpty() && WakeProtocol.isValidEndpointUrl(ep);
    }

    /** Hydrates the in-memory replay cache from disk so cold wakes cannot replay valid knocks. */
    public static void ensureReplayCacheLoaded(Context ctx, long nowMs) {
        synchronized (REPLAY_LOCK) {
            if (replayHydrated) return;
            SharedPreferences rp = replayPrefs(ctx);
            Map<String, ?> all = rp.getAll();
            Map<String, Long> valid = new LinkedHashMap<>();
            if (all != null) {
                for (Map.Entry<String, ?> entry : all.entrySet()) {
                    if (entry.getValue() instanceof Long) {
                        valid.put(entry.getKey(), (Long) entry.getValue());
                    }
                }
            }
            REPLAY_CACHE.restore(valid, nowMs);
            replayHydrated = true;
        }
    }

    /** Persists accepted wake nonces (pruning expired entries) across cold process restarts. */
    public static void persistReplayCache(Context ctx, long nowMs) {
        synchronized (REPLAY_LOCK) {
            Map<String, Long> snap = REPLAY_CACHE.snapshot(nowMs);
            SharedPreferences.Editor ed = replayPrefs(ctx).edit().clear();
            for (Map.Entry<String, Long> entry : snap.entrySet()) {
                ed.putLong(entry.getKey(), entry.getValue());
            }
            ed.commit();
        }
    }

    public static void savePeerInvite(Context ctx, WakeProtocol.WakeInvite invite) {
        String encoded = WakeProtocol.encodeInvite(invite);
        commitChecked(
                peerPrefs(ctx).edit().putString(invite.deviceId.trim(), encoded),
                "savePeerInvite");
    }

    public static void removePeerInvite(Context ctx, String deviceId) {
        if (deviceId == null) return;
        String key = deviceId.trim();
        if (key.isEmpty()) return;
        commitChecked(peerPrefs(ctx).edit().remove(key), "removePeerInvite");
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

    public static String sanitizeStatus(String raw) {
        if (raw == null) return "";
        StringBuilder sb = new StringBuilder(Math.min(120, raw.length()));
        for (int i = 0; i < raw.length() && sb.length() < 120; i++) {
            char c = raw.charAt(i);
            if (c >= 0x20 && c != 0x7F && c != '\n' && c != '\r'
                    && !(c >= 0x202A && c <= 0x202E) && !(c >= 0x2066 && c <= 0x2069)) {
                sb.append(c);
            }
        }
        return sb.toString();
    }

    private static void commitChecked(SharedPreferences.Editor editor, String label) {
        if (!editor.commit()) {
            throw new IllegalStateException("Failed to persist UnifiedPush state: " + label);
        }
    }

    private static SharedPreferences prefs(Context ctx) {
        return ctx.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    private static SharedPreferences peerPrefs(Context ctx) {
        return ctx.getApplicationContext().getSharedPreferences(PEERS_PREFS, Context.MODE_PRIVATE);
    }

    private static SharedPreferences replayPrefs(Context ctx) {
        return ctx.getApplicationContext().getSharedPreferences(REPLAY_PREFS, Context.MODE_PRIVATE);
    }
}
