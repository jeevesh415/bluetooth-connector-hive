package com.jeevesh415.blutoothconnector.hive;

import android.annotation.SuppressLint;
import android.content.Context;
import android.content.SharedPreferences;
import android.provider.Settings;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Locale;
import java.util.UUID;

/**
 * Stable, deterministic Hive Device Identity Number ({@code XXXX-XXXX-XXXX}).
 *
 * Uses {@link Settings.Secure#ANDROID_ID}, which Android preserves across uninstall and
 * reinstall as long as the APK is signed with the same persistent signing key.
 * Rejects blank values and the known legacy emulator sentinel, falling back to a locally
 * persisted UUID rather than a colliding device-model fingerprint or zero ID.
 * Matches {@code hive_core::identity::format_device_id} byte-for-byte.
 */
public final class DeviceIdentity {
    private static final String DOMAIN_PREFIX = "hive-id-v1:";
    private static final long MOD_12_DIGITS = 1_000_000_000_000L;
    private static final String EMULATOR_SENTINEL = "9774d56d682e549c";
    private static final String PREFS = "hive_device_identity";
    private static final String KEY_FALLBACK_ID = "fallback_uuid";
    private static final Object INIT_LOCK = new Object();

    private DeviceIdentity() {}

    @SuppressLint("HardwareIds")
    public static String getHiveId(Context context) {
        Context app = context.getApplicationContext();
        String androidId = null;
        try {
            androidId = Settings.Secure.getString(
                    app.getContentResolver(),
                    Settings.Secure.ANDROID_ID);
        } catch (Exception ignored) {
            // Fall back to a persisted per-install UUID below.
        }
        String trimmed = trimUnicode(androidId);
        if (trimmed.isEmpty() || EMULATOR_SENTINEL.equalsIgnoreCase(trimmed)) {
            synchronized (INIT_LOCK) {
                SharedPreferences prefs = app.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
                String saved = prefs.getString(KEY_FALLBACK_ID, null);
                String savedTrimmed = trimUnicode(saved);
                if (savedTrimmed.isEmpty()) {
                    savedTrimmed = UUID.randomUUID().toString();
                    if (!prefs.edit().putString(KEY_FALLBACK_ID, savedTrimmed).commit()) {
                        throw new IllegalStateException("Could not persist Hive fallback device ID");
                    }
                }
                trimmed = savedTrimmed;
            }
        }
        return formatDeviceId("android-" + trimmed);
    }

    public static String formatDeviceId(String platformId) {
        String normalized = trimUnicode(platformId);
        if (normalized.isEmpty()) {
            throw new IllegalArgumentException("platformId must not be blank");
        }
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            md.update(DOMAIN_PREFIX.getBytes(StandardCharsets.UTF_8));
            md.update(normalized.getBytes(StandardCharsets.UTF_8));
            byte[] d = md.digest();

            long raw = ((long) (d[0] & 0xFF) << 56)
                    | ((long) (d[1] & 0xFF) << 48)
                    | ((long) (d[2] & 0xFF) << 40)
                    | ((long) (d[3] & 0xFF) << 32)
                    | ((long) (d[4] & 0xFF) << 24)
                    | ((long) (d[5] & 0xFF) << 16)
                    | ((long) (d[6] & 0xFF) << 8)
                    | ((long) (d[7] & 0xFF));
            long value = Long.remainderUnsigned(raw, MOD_12_DIGITS);
            long part1 = value / 100_000_000L;
            long part2 = (value / 10_000L) % 10_000L;
            long part3 = value % 10_000L;
            return String.format(Locale.US, "%04d-%04d-%04d", part1, part2, part3);
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable for Hive Device ID", e);
        }
    }

    private static String trimUnicode(String raw) {
        if (raw == null || raw.isEmpty()) return "";
        int start = 0;
        int end = raw.length();
        while (start < end) {
            int cp = raw.codePointAt(start);
            if (!Character.isWhitespace(cp) && !Character.isSpaceChar(cp)) break;
            start += Character.charCount(cp);
        }
        while (end > start) {
            int cp = raw.codePointBefore(end);
            if (!Character.isWhitespace(cp) && !Character.isSpaceChar(cp)) break;
            end -= Character.charCount(cp);
        }
        return raw.substring(start, end);
    }
}
