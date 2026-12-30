package com.jeevesh415.blutoothconnector;

import android.app.Activity;
import android.app.AlertDialog;
import android.app.admin.DevicePolicyManager;
import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.ComponentName;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.IBinder;
import android.os.PowerManager;
import android.provider.Settings;
import android.view.Gravity;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.jeevesh415.blutoothconnector.admin.BlutoothDeviceAdminReceiver;
import com.jeevesh415.blutoothconnector.control.PermissionsPrefs;
import com.jeevesh415.blutoothconnector.control.PermissionsPrefs.PermissionPlan;
import com.jeevesh415.blutoothconnector.control.RemoteInputAccessibilityService;
import com.jeevesh415.blutoothconnector.hive.DeviceIdentity;
import com.jeevesh415.blutoothconnector.push.UnifiedPushClient;
import com.jeevesh415.blutoothconnector.push.UnifiedPushStore;
import com.jeevesh415.blutoothconnector.push.WakeProtocol;
import com.jeevesh415.blutoothconnector.transport.TcpControlTransport;
import com.jeevesh415.blutoothconnector.ui.HiveUi;

import java.util.ArrayList;
import java.util.List;

/**
 * Initial and on-demand Permissions & Access screen.
 * Lets the user grant runtime/settings permissions once based on their choice,
 * and independently choose between On-Demand mode (no forever background service)
 * and Background Standby (explicitly kept alive so Phone A can reach Phone B anytime).
 */
public final class PermissionsActivity extends Activity {
    public static final String EXTRA_FIRST_RUN = "first_run";
    private static final int REQUEST_RUNTIME_BATCH = 501;

    private boolean firstRun;
    private ConnectionService service;
    private boolean serviceBound;
    private TextView summaryPill;
    private TextView statusLine;
    private LinearLayout modeContainer;
    private LinearLayout listContainer;

    private final ServiceConnection serviceConnection = new ServiceConnection() {
        @Override public void onServiceConnected(ComponentName name, IBinder binder) {
            service = ((ConnectionService.LocalBinder) binder).service();
            serviceBound = true;
            refreshUi();
        }

        @Override public void onServiceDisconnected(ComponentName name) {
            service = null;
            serviceBound = false;
        }
    };

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        try {
            firstRun = getIntent().getBooleanExtra(EXTRA_FIRST_RUN, false);
            buildUi();
            try {
                serviceBound = ConnectionService.attach(this, serviceConnection);
            } catch (Exception ignored) {
                serviceBound = false;
            }
            refreshUi();
        } catch (RuntimeException error) {
            android.util.Log.e("HivePerms", "Startup failed", error);
            HiveUi.showStartupError(this, "PermissionsActivity", error);
        }
    }

    @Override protected void onResume() {
        super.onResume();
        if (service != null && hasBluetoothPermissions()) {
            service.ensureReceiverListening();
        }
        refreshUi();
    }

    @Override protected void onDestroy() {
        if (serviceBound) {
            try { unbindService(serviceConnection); } catch (Exception ignored) {}
            serviceBound = false;
        }
        service = null;
        super.onDestroy();
    }

    @Override public void onRequestPermissionsResult(
            int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode != REQUEST_RUNTIME_BATCH) return;
        boolean allGranted = grantResults.length > 0;
        for (int r : grantResults) {
            if (r != PackageManager.PERMISSION_GRANTED) {
                allGranted = false;
                break;
            }
        }
        if (service != null && hasBluetoothPermissions()) {
            service.ensureReceiverListening();
        }
        setStatus(allGranted
                ? "Permissions saved by Android."
                : "Choices saved. You can allow any remaining item anytime.");
        refreshUi();
    }

    private void buildUi() {
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(HiveUi.BG);
        scroll.setClipToPadding(false);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        HiveUi.applyEdgeToEdgeInsets(root, 18, 20, 18, 28);

        // Top bar
        LinearLayout topBar = new LinearLayout(this);
        topBar.setOrientation(LinearLayout.HORIZONTAL);
        topBar.setGravity(Gravity.CENTER_VERTICAL);

        FrameLayout backBtn = HiveUi.circleIconButton(
                this, R.drawable.ic_back, 42, 22, HiveUi.CARD_ELEVATED, HiveUi.BORDER,
                HiveUi.TEXT, "Back", v -> finishSetup());
        LinearLayout.LayoutParams backLp = new LinearLayout.LayoutParams(dp(42), dp(42));
        backLp.rightMargin = dp(12);
        topBar.addView(backBtn, backLp);

        LinearLayout titleCol = new LinearLayout(this);
        titleCol.setOrientation(LinearLayout.VERTICAL);
        titleCol.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));

        TextView title = new TextView(this);
        title.setText("Permissions");
        title.setTextSize(23);
        title.setTypeface(null, Typeface.BOLD);
        title.setTextColor(HiveUi.TEXT);
        titleCol.addView(title);

        TextView sub = new TextView(this);
        sub.setText("Choose what this device allows");
        sub.setTextSize(12);
        sub.setTextColor(HiveUi.MUTED);
        titleCol.addView(sub);
        topBar.addView(titleCol);
        root.addView(topBar);

        addGap(root, 14);

        // Summary banner
        summaryPill = new TextView(this);
        summaryPill.setTextSize(12);
        summaryPill.setTypeface(null, Typeface.BOLD);
        summaryPill.setGravity(Gravity.CENTER);
        summaryPill.setPadding(dp(14), dp(10), dp(14), dp(10));
        root.addView(summaryPill, new LinearLayout.LayoutParams(-1, -2));

        addGap(root, 10);

        // One-tap Grant All Runtime Permissions button
        LinearLayout grantAll = new LinearLayout(this);
        grantAll.setOrientation(LinearLayout.HORIZONTAL);
        grantAll.setGravity(Gravity.CENTER);
        grantAll.setPadding(dp(16), dp(14), dp(16), dp(14));
        grantAll.setBackground(HiveUi.rippleCard(
                HiveUi.BLUE, dp(18), HiveUi.withAlpha(Color.WHITE, 50), dp(1)));
        grantAll.setElevation(dp(3));
        grantAll.setClickable(true);
        grantAll.setFocusable(true);
        grantAll.setOnClickListener(v -> requestAllRuntime());
        grantAll.addView(HiveUi.iconView(this, R.drawable.ic_shield, 20, Color.WHITE));
        TextView grantTv = new TextView(this);
        grantTv.setText("Grant Runtime Permissions");
        grantTv.setTextSize(14);
        grantTv.setTypeface(null, Typeface.BOLD);
        grantTv.setTextColor(Color.WHITE);
        grantTv.setPadding(dp(10), 0, 0, 0);
        grantAll.addView(grantTv);
        root.addView(grantAll, new LinearLayout.LayoutParams(-1, -2));

        // Background mode section
        root.addView(HiveUi.sectionHeader(this, "CONNECTION MODE"));
        modeContainer = new LinearLayout(this);
        modeContainer.setOrientation(LinearLayout.VERTICAL);
        root.addView(modeContainer);

        // Individual permissions list
        root.addView(HiveUi.sectionHeader(this, "DEVICE ACCESS"));
        listContainer = new LinearLayout(this);
        listContainer.setOrientation(LinearLayout.VERTICAL);
        root.addView(listContainer);

        addGap(root, 12);

        statusLine = new TextView(this);
        statusLine.setText("Permissions persist in Android once allowed.");
        statusLine.setTextSize(11);
        statusLine.setTextColor(HiveUi.MUTED);
        statusLine.setGravity(Gravity.CENTER);
        statusLine.setPadding(dp(8), dp(4), dp(8), dp(10));
        root.addView(statusLine);

        // Continue / Done CTA
        LinearLayout doneBtn = new LinearLayout(this);
        doneBtn.setOrientation(LinearLayout.HORIZONTAL);
        doneBtn.setGravity(Gravity.CENTER);
        doneBtn.setPadding(dp(16), dp(14), dp(16), dp(14));
        doneBtn.setBackground(HiveUi.rippleCard(
                HiveUi.CARD_ELEVATED, dp(18), HiveUi.BORDER, dp(1)));
        doneBtn.setClickable(true);
        doneBtn.setFocusable(true);
        doneBtn.setOnClickListener(v -> finishSetup());
        TextView doneTv = new TextView(this);
        doneTv.setText(firstRun ? "Continue to Hive" : "Done");
        doneTv.setTextSize(14);
        doneTv.setTypeface(null, Typeface.BOLD);
        doneTv.setTextColor(HiveUi.TEXT);
        doneBtn.addView(doneTv);
        root.addView(doneBtn, new LinearLayout.LayoutParams(-1, -2));

        scroll.addView(root, new ScrollView.LayoutParams(-1, -2));
        setContentView(scroll);
        HiveUi.styleSystemBars(this, HiveUi.BG);
    }

    private void refreshUi() {
        if (summaryPill == null || modeContainer == null || listContainer == null) return;

        boolean bt = hasBluetoothPermissions();
        boolean wifi = hasNearbyWifiPermissions();
        boolean notif = hasNotificationPermission();
        boolean cam = isGranted(PermissionsPrefs.PERM_CAMERA);
        boolean mic = isGranted(PermissionsPrefs.PERM_RECORD_AUDIO);
        boolean acc = isAccessibilityEnabled();
        boolean admin = isDeviceAdminActive();
        boolean battery = isIgnoringBatteryOptimizations();
        boolean standby = PermissionsPrefs.isStandbyEnabled(this);

        int granted = PermissionPlan.grantedCount(bt, wifi, notif, cam, mic, acc, admin, battery);
        boolean coreReady = bt && wifi && notif;
        summaryPill.setText(granted + " / 8 enabled  •  " + (standby ? "Standby ON" : "On-Demand"));
        summaryPill.setTextColor(coreReady ? Color.parseColor("#34D399") : Color.parseColor("#FBBF24"));
        summaryPill.setBackground(HiveUi.rounded(
                HiveUi.withAlpha(coreReady ? HiveUi.GREEN : HiveUi.AMBER, 34),
                dp(14),
                HiveUi.withAlpha(coreReady ? HiveUi.GREEN : HiveUi.AMBER, 125),
                dp(1)));

        // Connection Mode toggle card
        modeContainer.removeAllViews();
        modeContainer.addView(permissionRow(
                R.drawable.ic_bolt,
                standby ? HiveUi.GREEN : HiveUi.CYAN,
                standby ? "Standby Listening: ON" : "On-Demand Only (No Background)",
                standby
                        ? "Phone A can connect while Hive is minimized (visible notification)."
                        : "Stops when closed. Use UnifiedPush Wake below for 0% idle wake.",
                standby ? "ON" : "OFF",
                standby ? HiveUi.GREEN : HiveUi.SLATE,
                v -> toggleStandby(!standby)));

        boolean wakeReady = UnifiedPushStore.isRegistered(this);
        String wakeDist = UnifiedPushStore.distributorPackage(this);
        String wakeStatus = UnifiedPushStore.lastStatus(this);
        String wakeSub = wakeReady
                ? "Ready via " + wakeDist + " • 0% background when idle"
                : (wakeStatus.isEmpty()
                        ? "Uses ntfy / UnifiedPush app to wake Hive only when Phone A knocks"
                        : wakeStatus);
        LinearLayout wakeRow = permissionRow(
                R.drawable.ic_bell,
                wakeReady ? HiveUi.GREEN : HiveUi.AMBER,
                wakeReady ? "Wake-Up (UnifiedPush): ON" : "Wake-Up (UnifiedPush)",
                wakeSub,
                wakeReady ? "ON" : (wakeDist.isEmpty() ? "Enable" : "Status"),
                wakeReady ? HiveUi.GREEN : HiveUi.AMBER,
                v -> {
                    if (wakeReady) showWakeManageDialog();
                    else setupUnifiedPush();
                });
        LinearLayout.LayoutParams wakeLp = new LinearLayout.LayoutParams(-1, -2);
        wakeLp.topMargin = dp(8);
        modeContainer.addView(wakeRow, wakeLp);

        if (wakeReady) {
            LinearLayout shareRow = permissionRow(
                    R.drawable.ic_link,
                    HiveUi.CYAN,
                    "Share Wake Code",
                    "Send once to Phone A so it can wake this phone remotely",
                    "Copy",
                    HiveUi.CYAN,
                    v -> showShareWakeCodeDialog());
            LinearLayout.LayoutParams shareLp = new LinearLayout.LayoutParams(-1, -2);
            shareLp.topMargin = dp(8);
            modeContainer.addView(shareRow, shareLp);
        }

        // Individual permission cards
        listContainer.removeAllViews();
        addRow(R.drawable.ic_link, HiveUi.BLUE, "Bluetooth",
                "Discover and link nearby phones", bt,
                v -> requestList(PermissionPlan.bluetoothPermissions(Build.VERSION.SDK_INT)));
        addRow(R.drawable.ic_wifi, HiveUi.TEAL, "Nearby Wi-Fi",
                "Fast Wi-Fi Direct and Wi-Fi Aware", wifi,
                v -> requestList(PermissionPlan.nearbyWifiPermissions(Build.VERSION.SDK_INT)));
        addRow(R.drawable.ic_bell, HiveUi.INDIGO, "Notifications",
                "Visible status and incoming share alerts", notif,
                v -> requestList(PermissionPlan.notificationPermissions(Build.VERSION.SDK_INT)));
        addRow(R.drawable.ic_camera, HiveUi.CYAN, "Camera",
                "Live camera feed (green dot always shown)", cam,
                v -> requestSingle(PermissionsPrefs.PERM_CAMERA));
        addRow(R.drawable.ic_mic, HiveUi.VIOLET, "Microphone",
                "Audio sharing (green dot always shown)", mic,
                v -> requestSingle(PermissionsPrefs.PERM_RECORD_AUDIO));
        addRow(R.drawable.ic_accessibility, HiveUi.AMBER, "Touch Control",
                "Accessibility for remote taps and navigation", acc,
                v -> openSettingsSafe(new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS),
                        "Accessibility settings unavailable."));
        addRow(R.drawable.ic_shield, HiveUi.GREEN, "Device Admin",
                "Optional remote lock command", admin,
                v -> openDeviceAdmin());
        addRow(R.drawable.ic_battery, HiveUi.CYAN, "Unrestricted Battery",
                "Avoid Doze killing active transfers or Standby", battery,
                v -> requestBatteryExemption());

        // Honest informational row: Android 14+ MediaProjection cannot be pre-granted forever.
        LinearLayout screenRow = permissionRow(
                R.drawable.ic_screen,
                HiveUi.INDIGO,
                "Screen Capture",
                "Android requires consent each sharing session",
                "Per session",
                HiveUi.INDIGO,
                v -> setStatus("Android asks screen-capture consent each time a share starts."));
        addRowView(screenRow);

        // App Info shortcut (lets user disable "Pause app activity if unused" / OEM limits)
        LinearLayout appInfoRow = permissionRow(
                R.drawable.ic_lock,
                HiveUi.SLATE,
                "App Info & Unused Reset",
                "Disable unused-app auto-reset or check OEM limits",
                "Open",
                HiveUi.SLATE,
                v -> openAppDetails());
        addRowView(appInfoRow);
    }

    private void addRow(
            int iconRes, int accent, String title, String subtitle,
            boolean granted, android.view.View.OnClickListener onClick) {
        addRowView(permissionRow(
                iconRes, accent, title, subtitle,
                granted ? "Allowed" : "Allow",
                granted ? HiveUi.GREEN : HiveUi.AMBER,
                onClick));
    }

    private void addRowView(LinearLayout row) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.bottomMargin = dp(8);
        listContainer.addView(row, lp);
    }

    private LinearLayout permissionRow(
            int iconRes, int accent, String title, String subtitle,
            String badgeText, int badgeColor, android.view.View.OnClickListener onClick) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(12), dp(12), dp(12), dp(12));
        row.setBackground(HiveUi.rippleCard(HiveUi.CARD, dp(18), HiveUi.BORDER, dp(1)));
        row.setClickable(true);
        row.setFocusable(true);
        row.setOnClickListener(onClick);

        FrameLayout icon = HiveUi.iconBadge(this, iconRes, 42, 22, accent);
        LinearLayout.LayoutParams iconLp = new LinearLayout.LayoutParams(dp(42), dp(42));
        iconLp.rightMargin = dp(12);
        row.addView(icon, iconLp);

        LinearLayout col = new LinearLayout(this);
        col.setOrientation(LinearLayout.VERTICAL);
        col.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));

        TextView t = new TextView(this);
        t.setText(title);
        t.setTextSize(14);
        t.setTypeface(null, Typeface.BOLD);
        t.setTextColor(HiveUi.TEXT);
        col.addView(t);

        TextView s = new TextView(this);
        s.setText(subtitle);
        s.setTextSize(11);
        s.setTextColor(HiveUi.MUTED);
        s.setPadding(0, dp(2), dp(6), 0);
        col.addView(s);
        row.addView(col);

        TextView badge = new TextView(this);
        badge.setText(badgeText);
        badge.setTextSize(11);
        badge.setTypeface(null, Typeface.BOLD);
        badge.setTextColor(Color.WHITE);
        badge.setPadding(dp(10), dp(5), dp(10), dp(5));
        badge.setBackground(HiveUi.rounded(
                HiveUi.withAlpha(badgeColor, 200), dp(99), 0, 0));
        row.addView(badge);
        return row;
    }

    private void toggleStandby(boolean enable) {
        if (service != null) {
            try {
                service.setStandbyEnabled(enable);
            } catch (Exception error) {
                setStatus("Could not start Standby: " + safeError(error));
                refreshUi();
                return;
            }
        } else if (enable) {
            Intent intent = new Intent(this, ConnectionService.class)
                    .setAction(ConnectionService.ACTION_START_STANDBY);
            try {
                if (Build.VERSION.SDK_INT >= 26) startForegroundService(intent);
                else startService(intent);
                PermissionsPrefs.setStandbyEnabled(this, true);
            } catch (Exception error) {
                setStatus("Could not start Standby: " + safeError(error));
                refreshUi();
                return;
            }
        } else {
            PermissionsPrefs.setStandbyEnabled(this, false);
            try {
                stopService(new Intent(this, ConnectionService.class));
            } catch (Exception ignored) {}
        }
        setStatus(enable
                ? "Standby ON: visible foreground listener stays active."
                : "On-Demand mode: background listener stopped when closed.");
        refreshUi();
    }

    private void requestAllRuntime() {
        requestList(PermissionPlan.allRuntimePermissions(Build.VERSION.SDK_INT));
    }

    private void requestSingle(String permission) {
        ArrayList<String> list = new ArrayList<>(1);
        list.add(permission);
        requestList(list);
    }

    private void requestList(List<String> candidates) {
        ArrayList<String> missing = new ArrayList<>();
        for (String perm : candidates) {
            if (checkSelfPermission(perm) != PackageManager.PERMISSION_GRANTED) {
                missing.add(perm);
            }
        }
        if (missing.isEmpty()) {
            setStatus("Already allowed on this device.");
            refreshUi();
            return;
        }
        requestPermissions(missing.toArray(new String[0]), REQUEST_RUNTIME_BATCH);
    }

    private void openDeviceAdmin() {
        if (isDeviceAdminActive()) {
            openSettingsSafe(new Intent(Settings.ACTION_SECURITY_SETTINGS),
                    "Security settings unavailable.");
            return;
        }
        Intent intent = new Intent(DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN);
        intent.putExtra(DevicePolicyManager.EXTRA_DEVICE_ADMIN,
                new ComponentName(this, BlutoothDeviceAdminReceiver.class));
        intent.putExtra(DevicePolicyManager.EXTRA_ADD_EXPLANATION,
                "Enables explicitly authorized peers to lock this device.");
        openSettingsSafe(intent, "Device admin enrollment unavailable.");
    }

    private void requestBatteryExemption() {
        if (isIgnoringBatteryOptimizations()) {
            openSettingsSafe(new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS),
                    "Battery settings unavailable.");
            return;
        }
        Intent intent = new Intent(Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS);
        intent.setData(Uri.parse("package:" + getPackageName()));
        try {
            startActivity(intent);
        } catch (Exception ignored) {
            openSettingsSafe(new Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS),
                    "Battery settings unavailable.");
        }
    }

    private void openAppDetails() {
        Intent intent = new Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS);
        intent.setData(Uri.parse("package:" + getPackageName()));
        openSettingsSafe(intent, "App info unavailable.");
    }

    private void openSettingsSafe(Intent intent, String fallbackMsg) {
        try {
            startActivity(intent);
        } catch (Exception error) {
            setStatus(fallbackMsg);
        }
    }

    private void finishSetup() {
        PermissionsPrefs.setSetupCompleted(this, true);
        finish();
    }

    @Override protected void onPause() {
        if (isFinishing() && !isChangingConfigurations()) {
            PermissionsPrefs.setSetupCompleted(this, true);
        }
        super.onPause();
    }

    private boolean isGranted(String perm) {
        return checkSelfPermission(perm) == PackageManager.PERMISSION_GRANTED;
    }

    private boolean hasBluetoothPermissions() {
        for (String perm : PermissionPlan.bluetoothPermissions(Build.VERSION.SDK_INT)) {
            if (!isGranted(perm)) return false;
        }
        return true;
    }

    private boolean hasNearbyWifiPermissions() {
        for (String perm : PermissionPlan.nearbyWifiPermissions(Build.VERSION.SDK_INT)) {
            if (!isGranted(perm)) return false;
        }
        return true;
    }

    private boolean hasNotificationPermission() {
        for (String perm : PermissionPlan.notificationPermissions(Build.VERSION.SDK_INT)) {
            if (!isGranted(perm)) return false;
        }
        return true;
    }

    private boolean isAccessibilityEnabled() {
        if (RemoteInputAccessibilityService.instance() != null) return true;
        try {
            String enabled = Settings.Secure.getString(
                    getContentResolver(),
                    Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
            if (enabled == null || enabled.isEmpty()) return false;
            ComponentName cn = new ComponentName(this, RemoteInputAccessibilityService.class);
            String full = cn.flattenToString();
            String shortName = cn.flattenToShortString();
            for (String entry : enabled.split(":")) {
                if (full.equalsIgnoreCase(entry) || shortName.equalsIgnoreCase(entry)) {
                    return true;
                }
            }
            return false;
        } catch (Exception ignored) {
            return false;
        }
    }

    private boolean isDeviceAdminActive() {
        try {
            DevicePolicyManager dpm = (DevicePolicyManager) getSystemService(DEVICE_POLICY_SERVICE);
            return dpm != null && dpm.isAdminActive(
                    new ComponentName(this, BlutoothDeviceAdminReceiver.class));
        } catch (Exception ignored) {
            return false;
        }
    }

    private boolean isIgnoringBatteryOptimizations() {
        try {
            PowerManager pm = (PowerManager) getSystemService(POWER_SERVICE);
            return pm != null && pm.isIgnoringBatteryOptimizations(getPackageName());
        } catch (Exception ignored) {
            return false;
        }
    }

    private void setupUnifiedPush() {
        List<UnifiedPushClient.DistributorInfo> distributors =
                UnifiedPushClient.listDistributors(this);
        if (distributors.isEmpty()) {
            new AlertDialog.Builder(this)
                    .setTitle("Install a UnifiedPush App")
                    .setMessage("To wake Hive with 0% background service when idle, install a UnifiedPush distributor such as ntfy on this phone once, open it once, then come back here and tap Enable.")
                    .setPositiveButton("Get ntfy", (d, w) -> openSettingsSafe(
                            new Intent(Intent.ACTION_VIEW, Uri.parse("https://ntfy.sh")),
                            "Browser unavailable."))
                    .setNeutralButton("All Apps", (d, w) -> openSettingsSafe(
                            new Intent(Intent.ACTION_VIEW, Uri.parse("https://unifiedpush.org/users/distributors/")),
                            "Browser unavailable."))
                    .setNegativeButton("Close", null)
                    .show();
            return;
        }
        if (distributors.size() == 1) {
            registerDistributor(distributors.get(0));
            return;
        }
        String[] labels = new String[distributors.size()];
        for (int i = 0; i < distributors.size(); i++) {
            labels[i] = distributors.get(i).label + " (" + distributors.get(i).packageName + ")";
        }
        new AlertDialog.Builder(this)
                .setTitle("Choose Wake Distributor")
                .setItems(labels, (d, which) -> registerDistributor(distributors.get(which)))
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void registerDistributor(UnifiedPushClient.DistributorInfo info) {
        try {
            UnifiedPushClient.register(this, info.packageName);
            setStatus("Registering with " + info.label + "… waiting for endpoint.");
            refreshUi();
            if (summaryPill != null) {
                summaryPill.postDelayed(() -> {
                    if (!isFinishing() && !isDestroyed()) refreshUi();
                }, 1500L);
                summaryPill.postDelayed(() -> {
                    if (!isFinishing() && !isDestroyed()) refreshUi();
                }, 4000L);
            }
        } catch (Exception error) {
            setStatus("UnifiedPush register failed: " + safeError(error));
        }
    }

    private void showWakeManageDialog() {
        String dist = UnifiedPushStore.distributorPackage(this);
        new AlertDialog.Builder(this)
                .setTitle("UnifiedPush Wake-Up")
                .setMessage("Connected via " + dist
                        + "\nHive stays closed when idle and wakes only when Phone A sends an authenticated knock.")
                .setPositiveButton("Share Wake Code", (d, w) -> showShareWakeCodeDialog())
                .setNeutralButton("Rotate Secret", (d, w) -> {
                    UnifiedPushStore.rotateSecret(this);
                    setStatus("Wake secret rotated. Share the new Wake Code with Phone A.");
                    showShareWakeCodeDialog();
                })
                .setNegativeButton("Disable", (d, w) -> {
                    UnifiedPushClient.unregister(this);
                    setStatus("UnifiedPush Wake-Up disabled.");
                    refreshUi();
                })
                .show();
    }

    private void showShareWakeCodeDialog() {
        String endpoint = UnifiedPushStore.endpoint(this);
        if (!WakeProtocol.isValidEndpointUrl(endpoint)) {
            setStatus("Waiting for distributor endpoint. Try again in a moment.");
            refreshUi();
            return;
        }
        String code = WakeProtocol.encodeInvite(new WakeProtocol.WakeInvite(
                WakeProtocol.VERSION,
                DeviceIdentity.getHiveId(this),
                endpoint,
                UnifiedPushStore.getOrCreateSecret(this),
                "",
                TcpControlTransport.DEFAULT_PORT));
        ClipboardManager cm = (ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
        if (cm != null) {
            setSensitiveClip(cm, "Hive Wake Code", code);
        }
        TextView body = new TextView(this);
        body.setText(code);
        body.setTextSize(11);
        body.setTypeface(Typeface.MONOSPACE);
        body.setTextIsSelectable(true);
        body.setPadding(dp(20), dp(12), dp(20), dp(8));
        new AlertDialog.Builder(this)
                .setTitle("Wake Code Copied")
                .setMessage("Paste this code once into Phone A's 'Wake Peer' dialog. It lets only Phone A wake this phone (rotate secret anytime to revoke).")
                .setView(body)
                .setPositiveButton("Copy Again", (d, w) -> {
                    if (cm != null) {
                        setSensitiveClip(cm, "Hive Wake Code", code);
                        setStatus("Wake Code copied to clipboard.");
                    }
                })
                .setNegativeButton("Done", null)
                .show();
    }

    private static void setSensitiveClip(ClipboardManager cm, String label, String secret) {
        ClipData clip = ClipData.newPlainText(label, secret);
        if (Build.VERSION.SDK_INT >= 33) {
            android.os.PersistableBundle extras = new android.os.PersistableBundle();
            extras.putBoolean(android.content.ClipDescription.EXTRA_IS_SENSITIVE, true);
            clip.getDescription().setExtras(extras);
        }
        cm.setPrimaryClip(clip);
    }

    private void setStatus(String text) {
        if (statusLine != null) statusLine.setText(text);
    }

    private int dp(int value) {
        return HiveUi.dp(this, value);
    }

    private void addGap(LinearLayout root, int heightDp) {
        root.addView(new android.view.View(this), new LinearLayout.LayoutParams(1, dp(heightDp)));
    }

    private static String safeError(Exception error) {
        if (error == null) return "error";
        String m = error.getMessage();
        return (m == null || m.isEmpty()) ? error.getClass().getSimpleName() : m;
    }
}
