package com.jeevesh415.blutoothconnector.capability;

import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;

import com.jeevesh415.blutoothconnector.protocol.Frame;
import com.jeevesh415.blutoothconnector.protocol.Protocol;

import org.json.JSONObject;

public final class AppControlCapability implements Capability {
    private final Context context;

    public AppControlCapability(Context context) {
        this.context = context.getApplicationContext();
    }

    @Override public String id() { return "app.control"; }
    @Override public String version() { return "1.0"; }
    @Override public boolean requiresExplicitAuthorization() { return true; }

    @Override public boolean canHandle(Frame command) {
        return command != null
                && Protocol.COMMAND.equals(command.type)
                && id().equals(command.payload.optString("capability", ""))
                && "launch".equals(command.payload.optString("operation", ""));
    }

    @Override public Frame handle(Frame command) throws Exception {
        JSONObject args = command.payload.optJSONObject("arguments");
        if (args == null) args = command.payload;
        String packageName = args.optString("packageName", "");
        if (packageName.length() > 255
                || !packageName.matches("[A-Za-z0-9_]+(?:\\.[A-Za-z0-9_]+)+")) {
            throw new IllegalArgumentException("Invalid packageName");
        }

        PackageManager pm = context.getPackageManager();
        Intent launch = pm.getLaunchIntentForPackage(packageName);
        if (launch == null) {
            throw new IllegalArgumentException("No launchable activity for package");
        }

        launch.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        android.app.ActivityManager.RunningAppProcessInfo proc =
                new android.app.ActivityManager.RunningAppProcessInfo();
        android.app.ActivityManager.getMyMemoryState(proc);
        boolean inForeground =
                proc.importance <= android.app.ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND;

        if (!inForeground) {
            postLaunchNotification(packageName, launch);
            return new Frame(
                    Protocol.VERSION,
                    Protocol.RESULT,
                    command.sequence,
                    System.currentTimeMillis(),
                    new JSONObject()
                            .put("launched", false)
                            .put("requiresUserInteraction", true)
                            .put("packageName", packageName)
                            .put("note", "Android 10+ blocks background activity launch; posted notification"));
        }

        try {
            context.startActivity(launch);
        } catch (RuntimeException error) {
            throw new IllegalStateException("Android blocked activity launch: " + error.getClass().getSimpleName(), error);
        }

        return new Frame(
                Protocol.VERSION,
                Protocol.RESULT,
                command.sequence,
                System.currentTimeMillis(),
                new JSONObject()
                        .put("launched", true)
                        .put("packageName", packageName));
    }

    private void postLaunchNotification(String packageName, Intent launch) {
        android.app.NotificationManager nm =
                context.getSystemService(android.app.NotificationManager.class);
        if (nm == null) return;
        String channelId = "remote_launch";
        if (android.os.Build.VERSION.SDK_INT >= 26) {
            nm.createNotificationChannel(new android.app.NotificationChannel(
                    channelId, "Remote app launch", android.app.NotificationManager.IMPORTANCE_HIGH));
        }
        android.app.PendingIntent pi = android.app.PendingIntent.getActivity(
                context,
                packageName.hashCode() & 0x7FFFFFFF,
                launch,
                android.app.PendingIntent.FLAG_UPDATE_CURRENT | android.app.PendingIntent.FLAG_IMMUTABLE);
        android.app.Notification.Builder b = android.os.Build.VERSION.SDK_INT >= 26
                ? new android.app.Notification.Builder(context, channelId)
                : new android.app.Notification.Builder(context);
        b.setContentTitle("Launch requested")
                .setContentText("Tap to open " + packageName)
                .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
                .setAutoCancel(true)
                .setContentIntent(pi);
        try { nm.notify(23, b.build()); } catch (Exception ignored) {}
    }
}