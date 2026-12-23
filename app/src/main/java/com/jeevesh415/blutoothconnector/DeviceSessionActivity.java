package com.jeevesh415.blutoothconnector;

import android.Manifest;
import android.app.Activity;
import android.content.ComponentName;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.media.projection.MediaProjectionManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.IBinder;
import android.provider.Settings;
import android.view.Gravity;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.jeevesh415.blutoothconnector.control.BulkTransferAuthorization;
import com.jeevesh415.blutoothconnector.control.RemoteControlAuthorization;
import com.jeevesh415.blutoothconnector.protocol.Frame;
import com.jeevesh415.blutoothconnector.protocol.Protocol;
import com.jeevesh415.blutoothconnector.protocol.ReliableCommandClient;
import com.jeevesh415.blutoothconnector.security.SessionAuthenticator;
import com.jeevesh415.blutoothconnector.transport.DeviceSession;
import com.jeevesh415.blutoothconnector.transport.MultiDeviceManager;
import com.jeevesh415.blutoothconnector.transport.WifiAwarePathManager;

import org.json.JSONObject;

import java.io.File;
import java.util.concurrent.atomic.AtomicInteger;

public final class DeviceSessionActivity extends Activity {
    private static final int REQUEST_STREAM_AUDIO = 401;
    private static final int REQUEST_SCREEN_CAPTURE = 402;
    private static final int REQUEST_FILE = 403;
    private static final int REQUEST_WIFI = 404;

    private final int bg = Color.parseColor("#08111F");
    private final int panel = Color.parseColor("#101D30");
    private final int panel2 = Color.parseColor("#14263D");
    private final int accent = Color.parseColor("#55D6FF");
    private final int green = Color.parseColor("#59E6A7");
    private final int red = Color.parseColor("#FF6B7A");
    private final int textPrimary = Color.parseColor("#F4F8FF");
    private final int textSecondary = Color.parseColor("#9DB0C8");

    private ConnectionService service;
    private MultiDeviceManager peers;
    private ServiceConnection connection;
    private TextView status;
    private TextView peerInfo;
    private LinearLayout peerList;
    private DeviceSession selected;
    private String pendingStreamPeer;
    private final java.util.Map<String, ReliableCommandClient> activeClients =
            new java.util.concurrent.ConcurrentHashMap<>();
    private final MultiDeviceManager.Listener peerListener =
            new MultiDeviceManager.Listener() {
                @Override public void onConnected(DeviceSession session) {
                    runOnUiThread(() -> rebuildPeerList());
                }

                @Override public void onFrame(DeviceSession session, Frame frame) {
                    ReliableCommandClient client = activeClients.get(session.address());
                    if (client != null) {
                        client.accept(frame);
                    }
                }

                @Override public void onDisconnected(DeviceSession session, Exception error) {
                    ReliableCommandClient old = activeClients.remove(session.address());
                    if (old != null) old.close();
                    runOnUiThread(() -> rebuildPeerList());
                }

                @Override public void onConnectError(
                        android.bluetooth.BluetoothDevice device, Exception error) {}
            };

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        buildUi();
        bindService();
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private void buildUi() {
        final int border = Color.parseColor("#243B5C");
        final int blueFill = Color.parseColor("#1D4ED8");

        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(bg);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setPadding(dp(18), dp(20), dp(18), dp(28));

        // --- TOP BAR ---
        LinearLayout topBar = new LinearLayout(this);
        topBar.setOrientation(LinearLayout.HORIZONTAL);
        topBar.setGravity(Gravity.CENTER_VERTICAL);

        Button backBtn = new Button(this);
        backBtn.setText("‹");
        backBtn.setTextSize(26);
        backBtn.setTextColor(textPrimary);
        backBtn.setPadding(0, 0, 0, 0);
        android.graphics.drawable.GradientDrawable backBg =
                new android.graphics.drawable.GradientDrawable();
        backBg.setShape(android.graphics.drawable.GradientDrawable.OVAL);
        backBg.setColor(panel2);
        backBg.setStroke(dp(1), border);
        backBtn.setBackground(backBg);
        backBtn.setOnClickListener(v -> finish());
        LinearLayout.LayoutParams backLp = new LinearLayout.LayoutParams(dp(44), dp(44));
        backLp.rightMargin = dp(12);
        topBar.addView(backBtn, backLp);

        LinearLayout titleCol = new LinearLayout(this);
        titleCol.setOrientation(LinearLayout.VERTICAL);
        titleCol.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));

        TextView title = text("Control", 24, textPrimary);
        title.setTypeface(null, Typeface.BOLD);
        titleCol.addView(title);

        peerInfo = text("Connecting…", 12, green);
        titleCol.addView(peerInfo);
        topBar.addView(titleCol);
        root.addView(topBar);

        addGap(root, dp(12));

        peerList = new LinearLayout(this);
        peerList.setOrientation(LinearLayout.VERTICAL);
        root.addView(peerList);

        // --- 3x3 AIRDROID ICON GRID ---
        addSection(root, "REMOTE");
        root.addView(tileRow(
                iconTile("🖥️", "Screen", blueFill, accent, textPrimary, v -> openViewer()),
                iconTile("📡", "Share", panel2, border, textPrimary, v -> startScreenStream()),
                iconTile("⏹️", "Stop", panel2, border, red, v -> stopStream())));
        addGap(root, dp(10));
        root.addView(tileRow(
                iconTile("🔦", "Torch", panel2, border, accent, v -> toggleRemoteTorch()),
                iconTile("🔋", "Status", panel2, border, textPrimary, v -> queryDevice()),
                iconTile("🚀", "Apps", panel2, border, textPrimary, v -> launchApp())));
        addGap(root, dp(10));
        root.addView(tileRow(
                iconTile("📁", "Files", panel2, border, textPrimary, v -> chooseFile()),
                iconTile("⚡", "Wi-Fi", panel2, border, accent, v -> startWifiDirect()),
                iconTile("📶", "Aware", panel2, border, textPrimary, v -> startWifiAware())));

        // --- SECURITY 2x2 ---
        addSection(root, "PERMISSIONS");
        root.addView(twoTileRow(
                compactTile("✅", "Allow Touch", panel, border, green, v -> authorize(true)),
                compactTile("🚫", "Block Touch", panel, border, textSecondary, v -> authorize(false))));
        addGap(root, dp(8));
        root.addView(twoTileRow(
                compactTile("✅", "Allow Files", panel, border, green, v -> authorizeBulk(true)),
                compactTile("🔄", "Reset Pin", panel, border, red, v -> forgetPeerIdentityPin())));
        addGap(root, dp(8));
        root.addView(twoTileRow(
                compactTile("♿", "Accessibility", panel, border, textPrimary, v -> openAccessibility()),
                compactTile("🛡️", "Admin", panel, border, textPrimary, v -> openDeviceAdmin())));

        addGap(root, dp(14));
        status = text("● Ready", 12, textSecondary);
        status.setGravity(Gravity.CENTER);
        root.addView(status);

        scroll.addView(root, new ScrollView.LayoutParams(-1, -2));
        setContentView(scroll);
    }

    private LinearLayout tileRow(View a, View b, View c) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams lp1 = new LinearLayout.LayoutParams(0, dp(98), 1f);
        lp1.rightMargin = dp(8);
        LinearLayout.LayoutParams lp2 = new LinearLayout.LayoutParams(0, dp(98), 1f);
        lp2.rightMargin = dp(8);
        LinearLayout.LayoutParams lp3 = new LinearLayout.LayoutParams(0, dp(98), 1f);
        row.addView(a, lp1);
        row.addView(b, lp2);
        row.addView(c, lp3);
        return row;
    }

    private LinearLayout twoTileRow(View a, View b) {
        LinearLayout row = new LinearLayout(this);
        row.setOrientation(LinearLayout.HORIZONTAL);
        LinearLayout.LayoutParams lp1 = new LinearLayout.LayoutParams(0, dp(58), 1f);
        lp1.rightMargin = dp(8);
        LinearLayout.LayoutParams lp2 = new LinearLayout.LayoutParams(0, dp(58), 1f);
        row.addView(a, lp1);
        row.addView(b, lp2);
        return row;
    }

    private LinearLayout iconTile(
            String icon, String label, int bgColor, int strokeColor, int fgColor,
            View.OnClickListener listener) {
        LinearLayout tile = new LinearLayout(this);
        tile.setOrientation(LinearLayout.VERTICAL);
        tile.setGravity(Gravity.CENTER);
        tile.setPadding(dp(8), dp(12), dp(8), dp(12));
        android.graphics.drawable.GradientDrawable shape =
                new android.graphics.drawable.GradientDrawable();
        shape.setColor(bgColor);
        shape.setCornerRadius(dp(20));
        shape.setStroke(dp(1), strokeColor);
        tile.setBackground(shape);
        tile.setElevation(dp(4));
        tile.setClickable(true);
        tile.setFocusable(true);
        tile.setOnClickListener(listener);

        TextView iconView = text(icon, 28, fgColor);
        iconView.setGravity(Gravity.CENTER);
        tile.addView(iconView);

        TextView labelView = text(label, 12, fgColor);
        labelView.setTypeface(null, Typeface.BOLD);
        labelView.setGravity(Gravity.CENTER);
        labelView.setPadding(0, dp(6), 0, 0);
        tile.addView(labelView);
        return tile;
    }

    private LinearLayout compactTile(
            String icon, String label, int bgColor, int strokeColor, int fgColor,
            View.OnClickListener listener) {
        LinearLayout tile = new LinearLayout(this);
        tile.setOrientation(LinearLayout.HORIZONTAL);
        tile.setGravity(Gravity.CENTER);
        tile.setPadding(dp(10), dp(6), dp(10), dp(6));
        android.graphics.drawable.GradientDrawable shape =
                new android.graphics.drawable.GradientDrawable();
        shape.setColor(bgColor);
        shape.setCornerRadius(dp(15));
        shape.setStroke(dp(1), strokeColor);
        tile.setBackground(shape);
        tile.setElevation(dp(2));
        tile.setClickable(true);
        tile.setFocusable(true);
        tile.setOnClickListener(listener);

        TextView labelView = text(icon + "  " + label, 12, fgColor);
        labelView.setTypeface(null, Typeface.BOLD);
        labelView.setGravity(Gravity.CENTER);
        tile.addView(labelView);
        return tile;
    }

    private TextView text(String value, float size, int color) {
        TextView t = new TextView(this);
        t.setText(value);
        t.setTextSize(size);
        t.setTextColor(color);
        return t;
    }

    private LinearLayout card() {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(20, 18, 20, 18);
        android.graphics.drawable.GradientDrawable bgShape =
                new android.graphics.drawable.GradientDrawable();
        bgShape.setColor(panel);
        bgShape.setCornerRadius(22f);
        card.setBackground(bgShape);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
        lp.bottomMargin = 8;
        card.setLayoutParams(lp);
        return card;
    }

    private Button addButton(LinearLayout root, String label, int background,
            int foreground, View.OnClickListener listener) {
        Button b = new Button(this);
        b.setText(label);
        b.setTextSize(13);
        b.setTextColor(foreground);
        b.setAllCaps(false);
        b.setGravity(Gravity.CENTER_VERTICAL);
        b.setPadding(18, 2, 18, 2);
        android.graphics.drawable.GradientDrawable shape =
                new android.graphics.drawable.GradientDrawable();
        shape.setColor(background == Color.TRANSPARENT ? panel : background);
        shape.setCornerRadius(19f);
        b.setBackground(shape);
        b.setOnClickListener(listener);
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, 56);
        lp.bottomMargin = 8;
        b.setLayoutParams(lp);
        root.addView(b);
        return b;
    }

    private void addSection(LinearLayout root, String label) {
        TextView s = text(label, 11, accent);
        s.setTypeface(null, Typeface.BOLD);
        s.setPadding(4, 16, 4, 7);
        root.addView(s);
    }

    private void addGap(LinearLayout root, int height) {
        root.addView(new View(this), new LinearLayout.LayoutParams(1, height));
    }

    private void bindService() {
        connection = new ServiceConnection() {
            @Override public void onServiceConnected(ComponentName name, IBinder binder) {
                service = ((ConnectionService.LocalBinder) binder).service();
                peers = service.peers();
                if (peers != null) peers.addListener(peerListener);
                rebuildPeerList();
            }

            @Override public void onServiceDisconnected(ComponentName name) {
                if (peers != null) peers.removeListener(peerListener);
                closeActiveClients();
                service = null;
                peers = null;
                selected = null;
                peerInfo.setText("Disconnected");
            }
        };

        Intent intent = new Intent(this, ConnectionService.class);
        try {
            if (Build.VERSION.SDK_INT >= 26) startForegroundService(intent);
            else startService(intent);
            bindService(intent, connection, BIND_AUTO_CREATE);
        } catch (Exception e) {
            peerInfo.setText("Connection service unavailable");
        }
    }

    private void rebuildPeerList() {
        peerList.removeAllViews();
        if (peers == null || peers.sessions().isEmpty()) {
            selected = null;
            peerInfo.setText("No connected peer");
            status.setText("Connect a device first.");
            TextView empty = text("No active device sessions.", 13, textSecondary);
            peerList.addView(empty);
            return;
        }

        for (DeviceSession session : peers.sessions()) {
            Button peer = new Button(this);
            peer.setText("●  " + safeName(session.device) + "\n    " + session.address());
            peer.setAllCaps(false);
            peer.setGravity(Gravity.CENTER_VERTICAL);
            peer.setTextColor(textPrimary);
            peer.setTextSize(13);
            peer.setPadding(16, 4, 16, 4);
            android.graphics.drawable.GradientDrawable shape =
                    new android.graphics.drawable.GradientDrawable();
            shape.setColor(panel2);
            shape.setCornerRadius(18f);
            peer.setBackground(shape);
            peer.setOnClickListener(v -> {
                selected = session;
                showSelected();
                rebuildPeerList();
            });
            peerList.addView(peer, new LinearLayout.LayoutParams(-1, 62));
        }

        if (selected == null || !containsSelected()) {
            selected = peers.sessions().iterator().next();
        }
        showSelected();
    }

    private boolean containsSelected() {
        if (selected == null || peers == null) return false;
        for (DeviceSession s : peers.sessions()) {
            if (selected.address().equals(s.address())) return true;
        }
        return false;
    }

    private void showSelected() {
        if (selected == null) return;
        peerInfo.setText(
                "●  " + safeName(selected.device)
                        + "\n" + selected.address()
                        + "\nRTT EWMA  " + selected.metrics.ewmaMs() + " ms"
                        + "   •   p95  " + selected.metrics.p95Ms() + " ms");
        peerInfo.setTextColor(green);
        status.setText("Unified session ready. Selected device can be controlled from this dashboard.");
        status.setTextColor(textSecondary);
    }

    private DeviceSession selectedSession() {
        if (selected != null && containsSelected()) return selected;
        if (peers == null || peers.sessions().isEmpty()) return null;
        selected = peers.sessions().iterator().next();
        return selected;
    }

    private String safeName(android.bluetooth.BluetoothDevice device) {
        if (device == null) return "Unknown device";
        if (Build.VERSION.SDK_INT >= 31
                && checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT)
                    != PackageManager.PERMISSION_GRANTED) {
            return "Connected device";
        }
        try {
            String name = device.getName();
            return name == null || name.isEmpty() ? "Connected device" : name;
        } catch (Exception ignored) {
            return "Connected device";
        }
    }

    private void openViewer() {
        if (selectedSession() == null) {
            status.setText("No connected device.");
            return;
        }
        startActivity(new Intent(this, RtcViewerActivity.class)
                .putExtra("peer_address", selected.address()));
    }

    private void stopStream() {
        DeviceSession session = selectedSession();
        if (session == null) { status.setText("No connected device."); return; }
        try {
            service.rtc().requestStop(session);
            status.setText("Remote stream stop requested.");
        } catch (Exception e) {
            status.setText("Could not stop remote stream: " + e.getMessage());
        }
    }

    private ReliableCommandClient clientFor(DeviceSession session) {
        return activeClients.computeIfAbsent(
                session.address(),
                ignored -> new ReliableCommandClient(
                        frame -> session.connection.send(frame),
                        session.metrics::adaptiveTimeoutMs));
    }

    private void closeActiveClients() {
        for (ReliableCommandClient client : activeClients.values()) {
            client.close();
        }
        activeClients.clear();
    }

    private void toggleRemoteTorch() {
        DeviceSession session = selectedSession();
        if (session == null) { status.setText("No connected device."); return; }
        try {
            status.setText("Toggling flashlight…");
            clientFor(session)
                    .execute(session.nextSequence(), "device.torch", "toggle", null)
                    .whenComplete((frame, error) -> runOnUiThread(() -> {
                        if (error != null) {
                            status.setText("Torch failed: " + error.getMessage());
                            return;
                        }
                        JSONObject result = frame.payload.optJSONObject("result");
                        boolean on = result != null && result.optBoolean("on", false);
                        status.setText(on ? "🔦 Flashlight ON" : "Flashlight OFF");
                    }));
        } catch (Exception e) {
            status.setText("Torch failed: " + e.getMessage());
        }
    }

    private void queryDevice() {
        DeviceSession session = selectedSession();
        if (session == null) { status.setText("No connected device."); return; }
        try {
            service.refreshCapabilities();
            status.setText("Querying device…");
            clientFor(session)
                    .execute(session.nextSequence(), "device.info", "get", null)
                    .whenComplete((frame, error) -> runOnUiThread(() -> {
                        if (error != null) {
                            status.setText("Device query failed: " + error.getMessage());
                            return;
                        }
                        JSONObject result = frame.payload.optJSONObject("result");
                        if (result == null) {
                            status.setText("Device info refreshed.");
                            return;
                        }
                        status.setText(
                                result.optString("manufacturer", "") + " "
                                        + result.optString("model", "Android")
                                        + " • API " + result.optInt("androidApi", 0));
                    }));
        } catch (Exception e) {
            status.setText("Device query failed.");
        }
    }

    private void launchApp() {
        DeviceSession session = selectedSession();
        if (session == null) { status.setText("No connected device."); return; }

        EditText input = new EditText(this);
        input.setHint("package.name");
        input.setSingleLine(true);
        new android.app.AlertDialog.Builder(this)
                .setTitle("Launch app")
                .setMessage("The selected device must have authorized this controller.")
                .setView(input)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Launch", (d, w) -> {
                    try {
                        clientFor(session).execute(session.nextSequence(), "app.control", "launch",
                                new JSONObject().put("packageName",
                                        input.getText().toString().trim()))
                                .whenComplete((frame, error) -> runOnUiThread(() ->
                                        status.setText(error == null
                                                ? "App launched."
                                                : "Launch failed: " + error.getMessage())));
                    } catch (Exception e) {
                        status.setText("Launch failed.");
                    }
                }).show();
    }

    private void chooseFile() {
        if (selectedSession() == null) {
            status.setText("Select a connected device first.");
            return;
        }
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        startActivityForResult(intent, REQUEST_FILE);
    }

    private void startWifiDirect() {
        if (service == null) { status.setText("Connection service unavailable."); return; }
        try {
            service.startWifiDirect();
            status.setText("Wi-Fi Direct discovery started.");
        } catch (Exception e) {
            status.setText("Wi-Fi Direct could not start: " + e.getMessage());
        }
    }

    private void startWifiAware() {
        if (Build.VERSION.SDK_INT < 31) {
            status.setText("Wi-Fi Aware requires Android 12+.");
            return;
        }
        if (!WifiAwarePathManager.isSupported(this)) {
            status.setText("Wi-Fi Aware is not available on this device.");
            return;
        }
        try {
            service.startWifiAware();
            status.setText("Wi-Fi Aware transport starting.");
        } catch (SecurityException e) {
            status.setText("Wi-Fi Aware permission is required.");
        } catch (Exception e) {
            status.setText("Wi-Fi Aware could not start: " + e.getMessage());
        }
    }

    private void startScreenStream() {
        DeviceSession session = selectedSession();
        if (session == null) {
            status.setText("Select a connected device first.");
            return;
        }
        pendingStreamPeer = session.address();
        if (checkSelfPermission(Manifest.permission.RECORD_AUDIO)
                != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[]{Manifest.permission.RECORD_AUDIO},
                    REQUEST_STREAM_AUDIO);
            return;
        }
        requestScreenCapture();
    }

    private void requestScreenCapture() {
        MediaProjectionManager manager =
                (MediaProjectionManager) getSystemService(MEDIA_PROJECTION_SERVICE);
        if (manager == null) {
            status.setText("MediaProjection is unavailable.");
            return;
        }
        startActivityForResult(manager.createScreenCaptureIntent(),
                REQUEST_SCREEN_CAPTURE);
        status.setText("Approve Android's screen-capture prompt.");
    }

    private void authorizeBulk(boolean allow) {
        DeviceSession session = selectedSession();
        if (session == null) {
            status.setText("No connected device.");
            return;
        }
        try {
            if (allow) {
                BulkTransferAuthorization.authorize(this, session.address());
            } else {
                BulkTransferAuthorization.revoke(this, session.address());
            }
            if (service != null) service.refreshCapabilitiesAndRotateBulkToken();
            status.setText(allow
                    ? "File transfer authorized for this peer."
                    : "File transfer revoked for this peer.");
        } catch (Exception error) {
            status.setText("File-transfer authorization failed: " + error.getMessage());
        }
    }

    private void authorize(boolean allow) {
        DeviceSession session = selectedSession();
        if (session == null) { status.setText("No connected device."); return; }
        try {
            if (allow) RemoteControlAuthorization.authorize(this, session.address());
            else RemoteControlAuthorization.revoke(this, session.address());
            service.refreshCapabilities();
            status.setText(allow
                    ? "Remote control authorized for this device."
                    : "Remote control revoked for this device.");
        } catch (Exception e) {
            status.setText("Authorization change failed.");
        }
    }

    private void forgetPeerIdentityPin() {
        DeviceSession session = selectedSession();
        if (session == null || peers == null) {
            status.setText("Select a connected peer first.");
            return;
        }

        final String address = session.address();
        new android.app.AlertDialog.Builder(this)
                .setTitle("Forget trusted peer identity?")
                .setMessage(
                        "This removes only this phone's stored application-key pin "
                                + "for " + address + " and reconnects. Use it only "
                                + "after deliberately reinstalling the selected peer's "
                                + "app or verifying an identity reset. The next session "
                                + "will trust the key the peer presents. Do not use this "
                                + "to dismiss an unexpected identity-change warning.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Forget and reconnect", (dialog, which) -> {
                    try {
                        SessionAuthenticator.forgetPeer(
                                getApplicationContext(), address);
                        peers.reconnect(address);
                        status.setText(
                                "Peer pin cleared. Reconnect scheduled; verify the "
                                        + "selected device before using remote-control features.");
                    } catch (Exception error) {
                        status.setText(
                                "Could not reset peer identity pin: "
                                        + error.getMessage());
                    }
                })
                .show();
    }

    private void openAccessibility() {
        try {
            startActivity(new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS));
        } catch (Exception e) {
            status.setText("Accessibility settings unavailable.");
        }
    }

    private void openDeviceAdmin() {
        try {
            Intent intent = new Intent(
                    android.app.admin.DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN);
            intent.putExtra(
                    android.app.admin.DevicePolicyManager.EXTRA_DEVICE_ADMIN,
                    new ComponentName(this,
                            com.jeevesh415.blutoothconnector.admin.BlutoothDeviceAdminReceiver.class));
            startActivity(intent);
        } catch (Exception e) {
            status.setText("Device-admin enrollment unavailable.");
        }
    }


    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);

        if (requestCode == REQUEST_SCREEN_CAPTURE) {
            if (resultCode != RESULT_OK || data == null || pendingStreamPeer == null) {
                status.setText("Screen capture was not granted.");
                return;
            }
            try {
                service.startScreenShare(pendingStreamPeer, resultCode, data);
                status.setText("Screen + microphone streaming started.");
            } catch (Exception e) {
                status.setText("Could not start stream: " + e.getMessage());
            }
            return;
        }

        if (requestCode != REQUEST_FILE || resultCode != RESULT_OK
                || data == null || data.getData() == null) return;

        try {
            File staged = stageUri(data.getData());
            DeviceSession session = selectedSession();
            if (session == null) {
                status.setText("Selected device disconnected.");
                return;
            }
            peers.transferFile(session.address(), staged,
                    new MultiDeviceManager.TransferListener() {
                        @Override public void onComplete(DeviceSession peer, long bytes) {
                            runOnUiThread(() -> {
                                status.setText("Transfer complete • " + bytes + " bytes");
                                staged.delete();
                            });
                        }

                        @Override public void onError(DeviceSession peer, Exception error) {
                            runOnUiThread(() -> {
                                status.setText("Transfer failed: " + error.getMessage());
                                staged.delete();
                            });
                        }
                    });
            status.setText("Sending " + staged.getName() + "…");
        } catch (Exception e) {
            status.setText("Could not stage file: " + e.getMessage());
        }
    }

    private File stageUri(Uri uri) throws Exception {
        String name = "upload-" + System.currentTimeMillis() + ".bin";
        android.database.Cursor cursor = getContentResolver().query(
                uri, new String[]{"_display_name"}, null, null, null);
        if (cursor != null) {
            try {
                if (cursor.moveToFirst()) {
                    String display = cursor.getString(0);
                    if (display != null && !display.isEmpty()) {
                        name = display.replaceAll("[^a-zA-Z0-9._-]", "_");
                    }
                }
            } finally {
                cursor.close();
            }
        }
        File target = new File(getCacheDir(), name);
        try (java.io.InputStream in = getContentResolver().openInputStream(uri);
             java.io.OutputStream out = new java.io.BufferedOutputStream(
                     new java.io.FileOutputStream(target), 1024 * 1024)) {
            if (in == null) throw new java.io.IOException("Cannot open selected file");
            byte[] buffer = new byte[1024 * 1024];
            int n;
            while ((n = in.read(buffer)) != -1) out.write(buffer, 0, n);
        }
        return target;
    }

    @Override protected void onResume() {
        super.onResume();
        if (peers != null) rebuildPeerList();
        if (pendingStreamPeer != null
                && checkSelfPermission(Manifest.permission.RECORD_AUDIO)
                    == PackageManager.PERMISSION_GRANTED) {
            requestScreenCapture();
        }
    }

    @Override protected void onDestroy() {
        if (peers != null) peers.removeListener(peerListener);
        closeActiveClients();
        if (connection != null) {
            try { unbindService(connection); } catch (Exception ignored) {}
        }
        service = null;
        peers = null;
        super.onDestroy();
    }
}
