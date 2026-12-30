package com.jeevesh415.blutoothconnector.control;

import android.content.Context;
import android.content.SharedPreferences;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * Persists first-run setup completion and explicit background standby preference,
 * and computes the SDK-appropriate runtime permission plan.
 *
 * Runtime permissions stay saved by Android once granted; background standby is
 * kept separate and defaults to On-Demand (false) so no foreground service runs
 * forever unless the user turns Standby ON.
 */
public final class PermissionsPrefs {
    public static final String PREFS = "hive_permissions_prefs";
    public static final String KEY_SETUP_COMPLETED = "setup_completed";
    public static final String KEY_STANDBY_ENABLED = "standby_enabled";

    public static final String PERM_BLUETOOTH_SCAN = "android.permission.BLUETOOTH_SCAN";
    public static final String PERM_BLUETOOTH_CONNECT = "android.permission.BLUETOOTH_CONNECT";
    public static final String PERM_BLUETOOTH_ADVERTISE = "android.permission.BLUETOOTH_ADVERTISE";
    public static final String PERM_NEARBY_WIFI = "android.permission.NEARBY_WIFI_DEVICES";
    public static final String PERM_FINE_LOCATION = "android.permission.ACCESS_FINE_LOCATION";
    public static final String PERM_COARSE_LOCATION = "android.permission.ACCESS_COARSE_LOCATION";
    public static final String PERM_POST_NOTIFICATIONS = "android.permission.POST_NOTIFICATIONS";
    public static final String PERM_CAMERA = "android.permission.CAMERA";
    public static final String PERM_RECORD_AUDIO = "android.permission.RECORD_AUDIO";

    private PermissionsPrefs() {}

    public static boolean isSetupCompleted(Context context) {
        if (context == null) return false;
        return prefs(context).getBoolean(KEY_SETUP_COMPLETED, false);
    }

    public static void setSetupCompleted(Context context, boolean completed) {
        if (context == null) return;
        if (!prefs(context).edit().putBoolean(KEY_SETUP_COMPLETED, completed).commit()) {
            throw new IllegalStateException("Could not persist setup_completed");
        }
    }

    public static boolean isStandbyEnabled(Context context) {
        if (context == null) return false;
        return prefs(context).getBoolean(KEY_STANDBY_ENABLED, false);
    }

    public static void setStandbyEnabled(Context context, boolean enabled) {
        if (context == null) return;
        if (!prefs(context).edit().putBoolean(KEY_STANDBY_ENABLED, enabled).commit()) {
            throw new IllegalStateException("Could not persist standby_enabled");
        }
    }

    private static SharedPreferences prefs(Context context) {
        return context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    /** Pure-Java SDK-aware permission plan (no Android runtime stub dependency). */
    public static final class PermissionPlan {
        private PermissionPlan() {}

        public static List<String> bluetoothPermissions(int sdkInt) {
            if (sdkInt < 31) {
                return Collections.emptyList();
            }
            List<String> list = new ArrayList<>(3);
            list.add(PERM_BLUETOOTH_SCAN);
            list.add(PERM_BLUETOOTH_CONNECT);
            list.add(PERM_BLUETOOTH_ADVERTISE);
            return list;
        }

        public static List<String> nearbyWifiPermissions(int sdkInt) {
            List<String> list = new ArrayList<>(2);
            if (sdkInt >= 33) {
                list.add(PERM_NEARBY_WIFI);
            } else {
                list.add(PERM_FINE_LOCATION);
                if (sdkInt >= 31) {
                    list.add(PERM_COARSE_LOCATION);
                }
            }
            return list;
        }

        public static List<String> notificationPermissions(int sdkInt) {
            if (sdkInt < 33) {
                return Collections.emptyList();
            }
            return Collections.singletonList(PERM_POST_NOTIFICATIONS);
        }

        public static List<String> allRuntimePermissions(int sdkInt) {
            List<String> list = new ArrayList<>(8);
            list.addAll(bluetoothPermissions(sdkInt));
            list.addAll(nearbyWifiPermissions(sdkInt));
            list.addAll(notificationPermissions(sdkInt));
            list.add(PERM_CAMERA);
            list.add(PERM_RECORD_AUDIO);
            return list;
        }

        public static int grantedCount(
                boolean bluetooth,
                boolean wifi,
                boolean notifications,
                boolean camera,
                boolean microphone,
                boolean accessibility,
                boolean deviceAdmin,
                boolean batteryUnrestricted) {
            int count = 0;
            if (bluetooth) count++;
            if (wifi) count++;
            if (notifications) count++;
            if (camera) count++;
            if (microphone) count++;
            if (accessibility) count++;
            if (deviceAdmin) count++;
            if (batteryUnrestricted) count++;
            return count;
        }

        public static String formatReadinessSummary(
                boolean bluetooth,
                boolean wifi,
                boolean notifications,
                boolean camera,
                boolean microphone,
                boolean accessibility,
                boolean standbyEnabled) {
            StringBuilder sb = new StringBuilder(64);
            sb.append(bluetooth ? "✓ BT" : "! BT").append("  ");
            sb.append(wifi ? "✓ Wi-Fi" : "! Wi-Fi").append("  ");
            sb.append(notifications ? "✓ Notify" : "! Notify").append("  ");
            sb.append(camera ? "✓ Cam" : "○ Cam").append("  ");
            sb.append(microphone ? "✓ Mic" : "○ Mic").append("  ");
            sb.append(accessibility ? "✓ Touch" : "○ Touch").append("  ");
            sb.append(standbyEnabled ? "● Standby" : "○ On-Demand");
            return sb.toString();
        }
    }
}
