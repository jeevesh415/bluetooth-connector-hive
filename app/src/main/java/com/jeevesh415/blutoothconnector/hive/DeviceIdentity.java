package com.jeevesh415.blutoothconnector.hive;

import android.annotation.SuppressLint;
import android.content.Context;
import android.os.Build;
import android.provider.Settings;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Locale;

/**
 * Stable, deterministic Hive Device Identity Number ({@code XXXX-XXXX-XXXX}).
 *
 * Uses {@link Settings.Secure#ANDROID_ID}, which Android preserves across uninstall and
 * reinstall as long as the APK is signed with the same persistent signing key.
 * Matches {@code hive_core::identity::format_device_id} byte-for-byte.
 */
public final class DeviceIdentity {
    private static final String DOMAIN_PREFIX = "hive-id-v1:";
    private static final long MOD_12_DIGITS = 1_000_000_000_000L;

    private DeviceIdentity() {}

    @SuppressLint("HardwareIds")
    public static String getHiveId(Context context) {
        String androidId = null;
        try {
            androidId = Settings.Secure.getString(
                    context.getContentResolver(),
                    Settings.Secure.ANDROID_ID);
        } catch (Exception ignored) {
            // Fall back to stable build fingerprint below.
        }
        if (androidId == null || androidId.trim().isEmpty()) {
            androidId = Build.MANUFACTURER + ":" + Build.MODEL + ":" + Build.FINGERPRINT;
        }
        return formatDeviceId("android-" + androidId.trim());
    }

    public static String formatDeviceId(String platformId) {
        String normalized = platformId == null ? "" : platformId.trim();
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
            // Match Rust unsigned remainder (u64 % 1_000_000_000_000).
            long value = Long.remainderUnsigned(raw, MOD_12_DIGITS);
            long part1 = value / 100_000_000L;
            long part2 = (value / 10_000L) % 10_000L;
            long part3 = value % 10_000L;
            return String.format(Locale.US, "%04d-%04d-%04d", part1, part2, part3);
        } catch (Exception e) {
            return "0000-0000-0000";
        }
    }
}
