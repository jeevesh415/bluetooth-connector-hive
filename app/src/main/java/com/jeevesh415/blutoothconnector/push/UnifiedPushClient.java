package com.jeevesh415.blutoothconnector.push;

import android.app.BroadcastOptions;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ResolveInfo;
import android.os.Build;
import android.os.Bundle;

import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * Zero-dependency UnifiedPush Android Spec (AND_3.1.0) client.
 * Communicates directly with installed distributor apps (e.g. ntfy, NextPush, Sunup).
 */
public final class UnifiedPushClient {
    public static final String ACTION_REGISTER = "org.unifiedpush.android.distributor.REGISTER";
    public static final String ACTION_UNREGISTER = "org.unifiedpush.android.distributor.UNREGISTER";
    public static final String ACTION_MESSAGE_ACK = "org.unifiedpush.android.distributor.MESSAGE_ACK";

    public static final String ACTION_NEW_ENDPOINT = "org.unifiedpush.android.connector.NEW_ENDPOINT";
    public static final String ACTION_UNREGISTERED = "org.unifiedpush.android.connector.UNREGISTERED";
    public static final String ACTION_MESSAGE = "org.unifiedpush.android.connector.MESSAGE";
    public static final String ACTION_REGISTRATION_FAILED =
            "org.unifiedpush.android.connector.REGISTRATION_FAILED";
    public static final String ACTION_TEMP_UNAVAILABLE =
            "org.unifiedpush.android.connector.TEMP_UNAVAILABLE";

    public static final String EXTRA_TOKEN = "token";
    public static final String EXTRA_ENDPOINT = "endpoint";
    public static final String EXTRA_BYTES_MESSAGE = "bytesMessage";
    public static final String EXTRA_MESSAGE_ID = "id";
    public static final String EXTRA_REASON = "reason";
    public static final String EXTRA_MESSAGE_FOR_DISTRIBUTOR = "message";
    public static final String EXTRA_PENDING_INTENT = "pi";
    public static final String EXTRA_USE_DISTRIBUTOR = "useDistributor";

    private UnifiedPushClient() {}

    public static final class DistributorInfo {
        public final String packageName;
        public final String label;

        public DistributorInfo(String packageName, String label) {
            this.packageName = packageName;
            this.label = label;
        }
    }

    public static List<DistributorInfo> listDistributors(Context context) {
        List<DistributorInfo> out = new ArrayList<>();
        PackageManager pm = context.getPackageManager();
        Intent query = new Intent(ACTION_REGISTER);
        List<ResolveInfo> resolved;
        if (Build.VERSION.SDK_INT >= 33) {
            resolved = pm.queryBroadcastReceivers(
                    query, PackageManager.ResolveInfoFlags.of(PackageManager.MATCH_DEFAULT_ONLY));
            if (resolved.isEmpty()) {
                resolved = pm.queryBroadcastReceivers(query, PackageManager.ResolveInfoFlags.of(0));
            }
        } else {
            resolved = pm.queryBroadcastReceivers(query, 0);
        }
        for (ResolveInfo info : resolved) {
            if (info == null || info.activityInfo == null) continue;
            String pkg = info.activityInfo.packageName;
            if (pkg == null || pkg.isEmpty()) continue;
            boolean dup = false;
            for (DistributorInfo existing : out) {
                if (existing.packageName.equals(pkg)) {
                    dup = true;
                    break;
                }
            }
            if (dup) continue;
            CharSequence rawLabel = info.loadLabel(pm);
            String label = (rawLabel == null || rawLabel.length() == 0) ? pkg : rawLabel.toString();
            out.add(new DistributorInfo(pkg, label));
        }
        return out;
    }

    public static String register(Context context, String distributorPackage) {
        if (distributorPackage == null || distributorPackage.trim().isEmpty()) {
            throw new IllegalArgumentException("Distributor package required");
        }
        String pkg = distributorPackage.trim();
        boolean installed = false;
        for (DistributorInfo info : listDistributors(context)) {
            if (pkg.equals(info.packageName)) {
                installed = true;
                break;
            }
        }
        if (!installed) {
            throw new IllegalArgumentException("Selected UnifiedPush distributor is not installed");
        }
        String existingPkg = UnifiedPushStore.distributorPackage(context);
        String existingToken = UnifiedPushStore.connectionToken(context);
        String token = existingToken;
        if (token.isEmpty() || !pkg.equals(existingPkg)) {
            if (!existingPkg.isEmpty() && !existingToken.isEmpty() && !pkg.equals(existingPkg)) {
                Intent oldUnreg = new Intent(ACTION_UNREGISTER);
                oldUnreg.setPackage(existingPkg);
                oldUnreg.putExtra(EXTRA_TOKEN, existingToken);
                try { sendWithIdentity(context, oldUnreg); } catch (Exception ignored) {}
            }
            token = UUID.randomUUID().toString();
            UnifiedPushStore.setEndpoint(context, "");
        }
        UnifiedPushStore.getOrCreateSecret(context);
        UnifiedPushStore.setDistributorPackage(context, pkg);
        UnifiedPushStore.setConnectionToken(context, token);
        UnifiedPushStore.setLastStatus(context, "Registering with " + pkg + "…");

        Intent intent = new Intent(ACTION_REGISTER);
        intent.setPackage(pkg);
        intent.putExtra(EXTRA_TOKEN, token);
        intent.putExtra(EXTRA_MESSAGE_FOR_DISTRIBUTOR, "Bluetooth Connector Hive wake signal");
        sendWithIdentity(context, intent);
        return token;
    }

    /** Re-registers the existing distributor/token on app startup per AND_3.1.0. */
    public static void refreshIfRegistered(Context context) {
        if (context == null) return;
        try {
            String pkg = UnifiedPushStore.distributorPackage(context);
            String token = UnifiedPushStore.connectionToken(context);
            if (pkg.isEmpty() || token.isEmpty()) return;
            Intent intent = new Intent(ACTION_REGISTER);
            intent.setPackage(pkg);
            intent.putExtra(EXTRA_TOKEN, token);
            intent.putExtra(EXTRA_MESSAGE_FOR_DISTRIBUTOR, "Bluetooth Connector Hive wake signal");
            sendWithIdentity(context, intent);
        } catch (Exception ignored) {}
    }

    public static void unregister(Context context) {
        String pkg = UnifiedPushStore.distributorPackage(context);
        String token = UnifiedPushStore.connectionToken(context);
        UnifiedPushStore.clearRegistration(context);
        UnifiedPushStore.setLastStatus(context, "Wake-up disabled");
        if (pkg.isEmpty() || token.isEmpty()) return;

        Intent intent = new Intent(ACTION_UNREGISTER);
        intent.setPackage(pkg);
        intent.putExtra(EXTRA_TOKEN, token);
        sendWithIdentity(context, intent);
    }

    public static void acknowledge(
            Context context, String distributorPackage, String token, String messageId) {
        if (distributorPackage == null || distributorPackage.isEmpty()) return;
        if (token == null || token.isEmpty()) return;
        if (messageId == null || messageId.isEmpty() || messageId.length() > 100) return;
        Intent ack = new Intent(ACTION_MESSAGE_ACK);
        ack.setPackage(distributorPackage);
        ack.putExtra(EXTRA_TOKEN, token);
        ack.putExtra(EXTRA_MESSAGE_ID, messageId);
        context.sendBroadcast(ack);
    }

    private static void sendWithIdentity(Context context, Intent intent) {
        if (Build.VERSION.SDK_INT >= 34) {
            Api34BroadcastHelper.sendWithSharedIdentity(context, intent);
        } else {
            PendingIntent pi = PendingIntent.getBroadcast(
                    context,
                    0,
                    new Intent("org.unifiedpush.dummy_app"),
                    PendingIntent.FLAG_IMMUTABLE);
            intent.putExtra(EXTRA_PENDING_INTENT, pi);
            context.sendBroadcast(intent);
        }
    }

    /** Isolated API 34+ helper so API 29-33 ART never resolves BroadcastOptions.setShareIdentityEnabled. */
    @android.annotation.TargetApi(34)
    private static final class Api34BroadcastHelper {
        static void sendWithSharedIdentity(Context context, Intent intent) {
            Bundle options = BroadcastOptions.makeBasic()
                    .setShareIdentityEnabled(true)
                    .toBundle();
            context.sendBroadcast(intent, null, options);
        }
    }
}
