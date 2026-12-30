package com.jeevesh415.blutoothconnector;

import android.Manifest;
import android.app.Activity;
import android.content.ComponentName;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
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
import com.jeevesh415.blutoothconnector.control.PermissionsPrefs;
import com.jeevesh415.blutoothconnector.control.RemoteControlAuthorization;
import com.jeevesh415.blutoothconnector.hive.ControllerAccessGate;
import com.jeevesh415.blutoothconnector.protocol.Frame;
import com.jeevesh415.blutoothconnector.protocol.Protocol;
import com.jeevesh415.blutoothconnector.protocol.ReliableCommandClient;
import com.jeevesh415.blutoothconnector.security.SessionAuthenticator;
import com.jeevesh415.blutoothconnector.transport.DeviceSession;
import com.jeevesh415.blutoothconnector.transport.MultiDeviceManager;
import com.jeevesh415.blutoothconnector.transport.WifiAwarePathManager;
import com.jeevesh415.blutoothconnector.ui.HiveUi;

import org.json.JSONObject;

import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

public final class DeviceSessionActivity extends Activity {
    private static final int REQUEST_STREAM_AUDIO = 401;
    private static final int REQUEST_SCREEN_CAPTURE = 402;
    private static final int REQUEST_FILE = 403;
    private static final int REQUEST_WIFI_PERMS = 404;
    private static final String STATE_SELECTED_PEER = "selected_peer";
    private static final String STATE_PENDING_STREAM = "pending_stream_peer";
    private static final String STATE_PENDING_WIFI_AWARE = "pending_wifi_aware";

    private final int bg = Color.parseColor("#08111F");
    private final int panel = Color.parseColor("#101D30");
    private final int panel2 = Color.parseColor("#14263D");
    private final int accent = Color.parseColor("#55D6FF");
    private final int green = Color.parseColor("#59E6A7");
    private final int red = Color.parseColor("#FF6B7A");
    private final int textPrimary = Color.parseColor("#F4F8FF");
    private final int textSecondary = Color.parseColor("#9DB0C8");

    private volatile ConnectionService service;
    private volatile MultiDeviceManager peers;
    private ServiceConnection connection;
    private boolean serviceBound;
    private TextView status;
    private TextView peerInfo;
    private LinearLayout peerList;
    private DeviceSession selected;
    private String savedSelectedAddress;
    private String pendingStreamPeer;
    private boolean pendingWifiAware;
    private String pendingCapturePeer;
    private int pendingCaptureResultCode;
    private Intent pendingCaptureData;
    private Uri pendingFileUri;
    private String pendingFilePeerAddress;
    private final Map<String, ReliableCommandClient> activeClients = new ConcurrentHashMap<>();

    private final MultiDeviceManager.Listener peerListener =
            new MultiDeviceManager.Listener() {
                @Override public void onConnected(DeviceSession session) {
                    ReliableCommandClient old = activeClients.remove(session.address());
                    if (old != null) old.close();
                    runOnUiThread(() -> {
                        if (!isFinishing() && !isDestroyed()) rebuildPeerList();
                    });
                }

                @Override public void onFrame(DeviceSession session, Frame frame) {
                    ReliableCommandClient client = activeClients.get(session.address());
                    if (client != null) client.accept(frame);
                }

                @Override public void onDisconnected(DeviceSession session, Exception error) {
                    ReliableCommandClient old = activeClients.remove(session.address());
                    if (old != null) old.close();
                    runOnUiThread(() -> {
                        if (!isFinishing() && !isDestroyed()) rebuildPeerList();
                    });
                }

                @Override public void onConnectError(
                        android.bluetooth.BluetoothDevice device, Exception error) {}
            };

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        if (!ControllerAccessGate.isControllerUnlocked(this)) {
            finish();
            return;
        }
        if (state != null) {
            savedSelectedAddress = state.getString(STATE_SELECTED_PEER);
            pendingStreamPeer = state.getString(STATE_PENDING_STREAM);
            pendingWifiAware = state.getBoolean(STATE_PENDING_WIFI_AWARE, false);
        }
        if (savedSelectedAddress == null) {
            String extraPeer = getIntent() == null ? null : getIntent().getStringExtra("peer_address");
            if (extraPeer != null && !extraPeer.isEmpty()) {
                savedSelectedAddress = extraPeer;
            }
        }
        buildUi();
        bindService();
    }

    @Override protected void onSaveInstanceState(Bundle outState) {
        super.onSaveInstanceState(outState);
        if (selected != null) outState.putString(STATE_SELECTED_PEER, selected.address());
        else if (savedSelectedAddress != null) outState.putString(STATE_SELECTED_PEER, savedSelectedAddress);
        if (pendingStreamPeer != null) outState.putString(STATE_PENDING_STREAM, pendingStreamPeer);
        outState.putBoolean(STATE_PENDING_WIFI_AWARE, pendingWifiAware);
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private void buildUi() {
        ScrollView scroll = new ScrollView(this);
        scroll.setBackgroundColor(HiveUi.BG);
        scroll.setClipToPadding(false);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        HiveUi.applyEdgeToEdgeInsets(root, 18, 20, 18, 28);

        LinearLayout topBar = new LinearLayout(this);
        topBar.setOrientation(LinearLayout.HORIZONTAL);
        topBar.setGravity(Gravity.CENTER_VERTICAL);

        android.widget.FrameLayout backBtn = HiveUi.circleIconButton(
                this, R.drawable.ic_back, 42, 22, HiveUi.CARD_ELEVATED, HiveUi.BORDER,
                HiveUi.TEXT, "Back", v -> finish());
        LinearLayout.LayoutParams backLp = new LinearLayout.LayoutParams(dp(42), dp(42));
        backLp.rightMargin = dp(12);
        topBar.addView(backBtn, backLp);

        LinearLayout titleCol = new LinearLayout(this);
        titleCol.setOrientation(LinearLayout.VERTICAL);
        titleCol.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));

        TextView title = text("Control", 23, HiveUi.TEXT);
        title.setTypeface(null, Typeface.BOLD);
        titleCol.addView(title);

        peerInfo = text("Connecting…", 12, android.graphics.Color.parseColor("#34D399"));
        titleCol.addView(peerInfo);
        topBar.addView(titleCol);
        root.addView(topBar);

        addGap(root, dp(12));

        peerList = new LinearLayout(this);
        peerList.setOrientation(LinearLayout.VERTICAL);
        root.addView(peerList);

        root.addView(HiveUi.sectionHeader(this, "REMOTE CONTROL"));
        root.addView(HiveUi.tileRow3(this,
                HiveUi.appIconTile(this, R.drawable.ic_screen, "Screen", HiveUi.BLUE, true, v -> openDesktopOrViewer()),
                HiveUi.appIconTile(this, R.drawable.ic_cast, "Share", HiveUi.INDIGO, false, v -> startScreenStream()),
                HiveUi.appIconTile(this, R.drawable.ic_stop, "Stop", HiveUi.ROSE, false, v -> stopStream()),
                104));
        addGap(root, dp(9));
        root.addView(HiveUi.tileRow3(this,
                HiveUi.appIconTile(this, R.drawable.ic_camera, "Camera", HiveUi.CYAN, false, v -> promptRemoteCamera()),
                HiveUi.appIconTile(this, R.drawable.ic_flip_cam, "Flip Cam", HiveUi.CYAN, false, v -> switchRemoteCamera()),
                HiveUi.appIconTile(this, R.drawable.ic_torch, "Torch", HiveUi.AMBER, false, v -> toggleRemoteTorch()),
                104));
        addGap(root, dp(9));
        root.addView(HiveUi.tileRow3(this,
                HiveUi.appIconTile(this, R.drawable.ic_mic, "Listen", HiveUi.VIOLET, false, v -> startRemoteAudio()),
                HiveUi.appIconTile(this, R.drawable.ic_sensors, "Sensors", HiveUi.TEAL, false, v -> readRemoteSensors()),
                HiveUi.appIconTile(this, R.drawable.ic_battery, "Status", HiveUi.GREEN, false, v -> queryDevice()),
                104));
        addGap(root, dp(9));
        root.addView(HiveUi.tileRow3(this,
                HiveUi.appIconTile(this, R.drawable.ic_apps, "Apps", HiveUi.BLUE, false, v -> launchApp()),
                HiveUi.appIconTile(this, R.drawable.ic_upload, "Files", HiveUi.INDIGO, false, v -> chooseFile()),
                HiveUi.appIconTile(this, R.drawable.ic_folder, "Browse", HiveUi.INDIGO, false, v -> browseRemoteFiles()),
                104));
        addGap(root, dp(9));
        root.addView(HiveUi.tileRow3(this,
                HiveUi.appIconTile(this, R.drawable.ic_keyboard, "Text", HiveUi.SLATE, false, v -> sendRemoteText()),
                HiveUi.appIconTile(this, R.drawable.ic_clipboard, "Clipboard", HiveUi.SLATE, false, v -> showClipboardDialog()),
                HiveUi.appIconTile(this, R.drawable.ic_bell, "Ring", HiveUi.ROSE, false, v -> showRingDialog()),
                104));

        root.addView(HiveUi.sectionHeader(this, "FAST LINKS"));
        root.addView(HiveUi.tileRow2(this,
                HiveUi.pillChip(this, R.drawable.ic_bolt, "Wi-Fi Direct", HiveUi.AMBER, v -> startWifiDirect()),
                HiveUi.pillChip(this, R.drawable.ic_wifi, "Wi-Fi Aware", HiveUi.CYAN, v -> startWifiAware()),
                50));

        root.addView(HiveUi.sectionHeader(this, "PERMISSIONS"));
        if (!com.jeevesh415.blutoothconnector.hive.HiveMembership.isEnrolled(this)) {
            root.addView(HiveUi.tileRow2(this,
                    HiveUi.pillChip(this, R.drawable.ic_check, "Allow Touch", HiveUi.GREEN, v -> authorize(true)),
                    HiveUi.pillChip(this, R.drawable.ic_block, "Block Touch", HiveUi.SLATE, v -> authorize(false)),
                    48));
            addGap(root, dp(8));
            root.addView(HiveUi.tileRow2(this,
                    HiveUi.pillChip(this, R.drawable.ic_check, "Allow Files", HiveUi.GREEN, v -> authorizeBulk(true)),
                    HiveUi.pillChip(this, R.drawable.ic_block, "Block Files", HiveUi.SLATE, v -> authorizeBulk(false)),
                    48));
            addGap(root, dp(8));
        }
        root.addView(HiveUi.tileRow2(this,
                HiveUi.pillChip(this, R.drawable.ic_accessibility, "Accessibility", HiveUi.BLUE, v -> openAccessibility()),
                HiveUi.pillChip(this, R.drawable.ic_refresh, "Reset Pin", HiveUi.ROSE, v -> forgetPeerIdentityPin()),
                48));
        addGap(root, dp(8));
        root.addView(HiveUi.tileRow2(this,
                HiveUi.pillChip(this, R.drawable.ic_shield, "Device Admin", HiveUi.TEAL, v -> openDeviceAdmin()),
                HiveUi.pillChip(this, R.drawable.ic_lock, "Lock Phone A", HiveUi.SLATE, v -> {
                    ControllerAccessGate.lock(this);
                    finish();
                }),
                48));

        addGap(root, dp(14));
        status = text("● Ready", 12, HiveUi.MUTED);
        status.setGravity(Gravity.CENTER);
        root.addView(status);

        scroll.addView(root, new ScrollView.LayoutParams(-1, -2));
        setContentView(scroll);
        HiveUi.styleSystemBars(this, HiveUi.BG);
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
        GradientDrawable shape = new GradientDrawable();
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
        GradientDrawable shape = new GradientDrawable();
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

    private void addSection(LinearLayout root, String label) {
        TextView s = text(label, 11, accent);
        s.setTypeface(null, Typeface.BOLD);
        s.setPadding(dp(4), dp(16), dp(4), dp(7));
        root.addView(s);
    }

    private void addGap(LinearLayout root, int height) {
        root.addView(new View(this), new LinearLayout.LayoutParams(1, height));
    }

    private void bindService() {
        if (serviceBound) return;
        connection = new ServiceConnection() {
            @Override public void onServiceConnected(ComponentName name, IBinder binder) {
                ConnectionService boundService = ((ConnectionService.LocalBinder) binder).service();
                service = boundService;
                MultiDeviceManager boundPeers = boundService == null ? null : boundService.peers();
                peers = boundPeers;
                if (boundPeers != null) boundPeers.addListener(peerListener);
                rebuildPeerList();
                flushPendingActivityResults();
            }

            @Override public void onServiceDisconnected(ComponentName name) {
                MultiDeviceManager oldPeers = peers;
                if (oldPeers != null) oldPeers.removeListener(peerListener);
                closeActiveClients();
                service = null;
                peers = null;
                selected = null;
                if (peerInfo != null) peerInfo.setText("Disconnected");
            }
        };

        try {
            serviceBound = ConnectionService.attach(this, connection);
        } catch (Exception e) {
            serviceBound = false;
            peerInfo.setText("Connection service unavailable");
        }
    }

    private void flushPendingActivityResults() {
        ConnectionService localService = service;
        MultiDeviceManager localPeers = peers;
        if (localService == null || localPeers == null) return;
        if (pendingCapturePeer != null && pendingCaptureData != null) {
            String target = pendingCapturePeer;
            int code = pendingCaptureResultCode;
            Intent data = pendingCaptureData;
            pendingCapturePeer = null;
            pendingCaptureData = null;
            pendingCaptureResultCode = 0;
            startScreenShareWithService(localService, target, code, data);
        }
        if (pendingFileUri != null) {
            Uri uri = pendingFileUri;
            String addr = pendingFilePeerAddress;
            pendingFileUri = null;
            pendingFilePeerAddress = null;
            DeviceSession target = addr != null ? localPeers.session(addr) : selectedSession();
            if (target == null) {
                status.setText("Selected device disconnected.");
            } else {
                stageAndTransferFileAsync(localPeers, target.address(), uri);
            }
        }
    }

    private void rebuildPeerList() {
        if (peerList == null) return;
        peerList.removeAllViews();
        MultiDeviceManager localPeers = peers;
        List<DeviceSession> snapshot = localPeers == null ? null : localPeers.sessions();
        if (snapshot == null || snapshot.isEmpty()) {
            selected = null;
            peerInfo.setText("No connected peer");
            status.setText("Connect a device first.");
            peerList.addView(text("No active device sessions.", 13, textSecondary));
            return;
        }

        if (selected == null && savedSelectedAddress != null) {
            selected = findSessionByAddress(snapshot, savedSelectedAddress);
        } else if (selected != null) {
            selected = findSessionByAddress(snapshot, selected.address());
        }

        for (DeviceSession session : snapshot) {
            boolean isSel = selected != null && session.address().equals(selected.address());
            boolean isIp = session.isIpSession();
            int accentColor = isSel ? HiveUi.CYAN : (isIp ? HiveUi.BLUE : HiveUi.GREEN);
            String meta = (isIp ? "IP  •  " : "Bluetooth  •  ")
                    + String.format(Locale.US, "%.1f ms", session.metrics.ewmaMs());
            LinearLayout peer = HiveUi.deviceCard(
                    this,
                    isIp ? R.drawable.ic_globe : R.drawable.ic_phone,
                    accentColor,
                    safeName(session),
                    meta,
                    isSel ? HiveUi.CYAN : HiveUi.MUTED,
                    v -> {
                        selected = session;
                        savedSelectedAddress = session.address();
                        rebuildPeerList();
                    });
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
            lp.bottomMargin = dp(8);
            peerList.addView(peer, lp);
        }

        if (selected == null) {
            selected = snapshot.get(0);
            savedSelectedAddress = selected.address();
        }
        showSelected();
    }

    private static DeviceSession findSessionByAddress(List<DeviceSession> snapshot, String address) {
        if (address == null) return null;
        for (DeviceSession s : snapshot) {
            if (address.equals(s.address())) return s;
        }
        return null;
    }

    private boolean containsSelected() {
        MultiDeviceManager localPeers = peers;
        if (selected == null || localPeers == null) return false;
        return localPeers.session(selected.address()) == selected;
    }

    private void showSelected() {
        if (selected == null) return;
        peerInfo.setText(String.format(Locale.US,
                "%s  %s\n%s\nRTT %.1f ms • p95 %d ms",
                selected.isIpSession() ? "🌐" : "●",
                safeName(selected),
                selected.address(),
                selected.metrics.ewmaMs(),
                selected.metrics.p95Ms()));
        peerInfo.setTextColor(green);
    }

    private DeviceSession selectedSession() {
        MultiDeviceManager localPeers = peers;
        if (localPeers == null) return null;
        if (selected != null && localPeers.session(selected.address()) == selected) return selected;
        List<DeviceSession> snapshot = localPeers.sessions();
        if (snapshot.isEmpty()) {
            selected = null;
            return null;
        }
        DeviceSession restored = savedSelectedAddress == null
                ? null : findSessionByAddress(snapshot, savedSelectedAddress);
        selected = restored != null ? restored : snapshot.get(0);
        savedSelectedAddress = selected.address();
        return selected;
    }

    private String safeName(DeviceSession session) {
        if (session == null) return "Unknown device";
        if (session.isIpSession()) {
            String name = session.displayName();
            return name == null || name.isEmpty() ? session.address() : name;
        }
        return safeName(session.device);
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
        DeviceSession session = selectedSession();
        if (session == null) {
            status.setText("No connected device.");
            return;
        }
        startActivity(new Intent(this, RtcViewerActivity.class)
                .putExtra("peer_address", session.address()));
    }

    private void promptRemoteCamera() {
        ConnectionService localService = service;
        DeviceSession session = selectedSession();
        if (localService == null || session == null) {
            status.setText("No connected device.");
            return;
        }
        if (isFinishing() || isDestroyed()) return;
        new android.app.AlertDialog.Builder(this)
                .setTitle("Remote Camera")
                .setMessage("Requires Remote Control authorization and Camera permission on the target device.")
                .setPositiveButton("Back Camera", (d, w) -> startRemoteCamera(localService, session, true))
                .setNeutralButton("Front Camera", (d, w) -> startRemoteCamera(localService, session, false))
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void startRemoteCamera(ConnectionService localService, DeviceSession session, boolean preferBack) {
        status.setText(preferBack ? "Starting remote rear camera…" : "Starting remote front camera…");
        Thread t = new Thread(() -> {
            try {
                localService.rtc().requestRemoteCamera(session, preferBack, 1280, 720, 30);
                runOnUiThread(() -> {
                    if (!isFinishing() && !isDestroyed()) {
                        startActivity(new Intent(this, RtcViewerActivity.class)
                                .putExtra("peer_address", session.address()));
                    }
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    if (!isFinishing() && !isDestroyed()) {
                        status.setText("Camera request failed: " + e.getMessage());
                    }
                });
            }
        }, "rtc-cam-req");
        t.setDaemon(true);
        t.start();
    }

    private void switchRemoteCamera() {
        ConnectionService localService = service;
        DeviceSession session = selectedSession();
        if (localService == null || session == null) {
            status.setText("No connected device.");
            return;
        }
        Thread t = new Thread(() -> {
            try {
                localService.rtc().requestSwitchCamera(session);
                runOnUiThread(() -> {
                    if (!isFinishing() && !isDestroyed()) {
                        status.setText("Remote camera switch requested.");
                    }
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    if (!isFinishing() && !isDestroyed()) {
                        status.setText("Could not switch camera: " + e.getMessage());
                    }
                });
            }
        }, "rtc-cam-switch");
        t.setDaemon(true);
        t.start();
    }

    private void startRemoteAudio() {
        ConnectionService localService = service;
        DeviceSession session = selectedSession();
        if (localService == null || session == null) {
            status.setText("No connected device.");
            return;
        }
        if (isFinishing() || isDestroyed()) return;
        new android.app.AlertDialog.Builder(this)
                .setTitle("Live Audio (Authorized)")
                .setMessage("Requires Remote Control authorization and microphone permission on the target device. The target device shows an active microphone notification and indicator while listening.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Start Audio", (d, w) -> {
                    status.setText("Starting authorized audio stream…");
                    Thread t = new Thread(() -> {
                        try {
                            localService.rtc().requestRemoteAudio(session);
                            runOnUiThread(() -> {
                                if (!isFinishing() && !isDestroyed()) {
                                    status.setText("Authorized mic stream requested.");
                                    startActivity(new Intent(this, RtcViewerActivity.class)
                                            .putExtra("peer_address", session.address()));
                                }
                            });
                        } catch (Exception e) {
                            runOnUiThread(() -> {
                                if (!isFinishing() && !isDestroyed()) {
                                    status.setText("Audio request failed: " + e.getMessage());
                                }
                            });
                        }
                    }, "rtc-audio-req");
                    t.setDaemon(true);
                    t.start();
                })
                .show();
    }

    private void readRemoteSensors() {
        DeviceSession session = selectedSession();
        if (session == null) { status.setText("No connected device."); return; }
        status.setText("Reading remote sensors…");
        try {
            clientFor(session)
                    .execute(session.nextSequence(), "sensor.control", "list", null)
                    .whenComplete((frame, error) -> runOnUiThread(() -> {
                        if (isFinishing() || isDestroyed()) return;
                        if (error != null) {
                            status.setText("Sensors failed: " + error.getMessage());
                            return;
                        }
                        String protoErr = frameErrorMessage(frame);
                        if (protoErr != null) {
                            status.setText("Sensors denied: " + protoErr);
                            return;
                        }
                        JSONObject res = frame.payload.optJSONObject("result");
                        String summary = res == null ? frame.payload.toString() : res.toString();
                        new android.app.AlertDialog.Builder(this)
                                .setTitle("Remote Sensors")
                                .setMessage(summary.length() > 1600 ? summary.substring(0, 1600) + "…" : summary)
                                .setPositiveButton("OK", null)
                                .show();
                        status.setText("Sensors updated.");
                    }));
        } catch (Exception e) {
            status.setText("Sensors failed: " + e.getMessage());
        }
    }

    private void openDesktopOrViewer() {
        DeviceSession session = selectedSession();
        if (session == null) { status.setText("No connected device."); return; }
        String endpointId = null;
        for (com.jeevesh415.blutoothconnector.internet.PairingStore.Peer peer
                : com.jeevesh415.blutoothconnector.internet.PairingStore.list(this)) {
            if (!peer.desktop()) continue;
            if ((session.remoteHiveId != null && session.remoteHiveId.equals(peer.hiveId))
                    || (session.address() != null && session.address().equals("iroh:" + peer.endpointId))) {
                endpointId = peer.endpointId;
            }
        }
        if (endpointId != null && !endpointId.isEmpty()) {
            startActivity(new Intent(this, DesktopViewerActivity.class)
                    .putExtra("endpoint_id", endpointId));
            return;
        }
        if (session.isIpSession()) {
            try {
                clientFor(session)
                        .execute(session.nextSequence(), "desktop.screen", "snapshot", null)
                        .whenComplete((frame, error) -> runOnUiThread(() -> {
                            if (error != null) {
                                openViewer();
                                return;
                            }
                            String jpeg = frame == null ? "" : frame.payload.optJSONObject("result") == null
                                    ? ""
                                    : frame.payload.optJSONObject("result").optString("jpeg", "");
                            if (jpeg.isEmpty()) {
                                status.setText("Desktop screenshot requested. Use Text/Files for more control.");
                            } else {
                                status.setText("Desktop screenshot received (" + jpeg.length() + " chars).");
                            }
                        }));
            } catch (Exception error) {
                openViewer();
            }
            return;
        }
        openViewer();
    }

    private void sendRemoteText() {
        DeviceSession session = selectedSession();
        if (session == null) { status.setText("No connected device."); return; }
        if (isFinishing() || isDestroyed()) return;
        EditText input = new EditText(this);
        input.setHint("Text to type on remote focused field");
        new android.app.AlertDialog.Builder(this)
                .setTitle("Send Text")
                .setView(input)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Send", (d, w) -> {
                    String txt = input.getText().toString();
                    if (txt.isEmpty()) return;
                    try {
                        JSONObject cmd = new JSONObject().put("type", "text").put("text", txt);
                        clientFor(session)
                                .execute(session.nextSequence(), "remote.control", "input",
                                        new JSONObject().put("input", cmd))
                                .whenComplete((frame, error) -> runOnUiThread(() -> {
                                    if (isFinishing() || isDestroyed()) return;
                                    if (error != null) {
                                        status.setText("Text failed: " + error.getMessage());
                                        return;
                                    }
                                    String protoErr = frameErrorMessage(frame);
                                    status.setText(protoErr == null ? "Text sent." : "Text denied: " + protoErr);
                                }));
                    } catch (Exception e) {
                        status.setText("Text failed.");
                    }
                })
                .show();
    }

    private void showClipboardDialog() {
        DeviceSession session = selectedSession();
        if (session == null) { status.setText("No connected device."); return; }
        if (isFinishing() || isDestroyed()) return;
        EditText input = new EditText(this);
        input.setHint("Text to push to remote clipboard");
        new android.app.AlertDialog.Builder(this)
                .setTitle("Clipboard Sync")
                .setView(input)
                .setNegativeButton("Cancel", null)
                .setNeutralButton("Pull Remote", (d, w) -> {
                    try {
                        clientFor(session)
                                .execute(session.nextSequence(), "device.clipboard", "get", null)
                                .whenComplete((frame, error) -> runOnUiThread(() -> {
                                    if (isFinishing() || isDestroyed()) return;
                                    if (error != null) {
                                        status.setText("Clipboard pull failed: " + error.getMessage());
                                        return;
                                    }
                                    String protoErr = frameErrorMessage(frame);
                                    if (protoErr != null) {
                                        status.setText("Clipboard denied: " + protoErr);
                                        return;
                                    }
                                    JSONObject res = frame.payload.optJSONObject("result");
                                    String text = res == null ? "" : res.optString("text", "");
                                    String note = res == null ? "" : res.optString("note", "");
                                    if (!text.isEmpty()) {
                                        android.content.ClipboardManager cm =
                                                (android.content.ClipboardManager) getSystemService(CLIPBOARD_SERVICE);
                                        if (cm != null) {
                                            cm.setPrimaryClip(android.content.ClipData.newPlainText("Hive", text));
                                        }
                                        status.setText("Copied " + text.length() + " chars from remote.");
                                    } else {
                                        status.setText(note.isEmpty() ? "Remote clipboard empty." : note);
                                    }
                                }));
                    } catch (Exception e) {
                        status.setText("Clipboard pull failed.");
                    }
                })
                .setPositiveButton("Push Text", (d, w) -> {
                    String txt = input.getText().toString();
                    try {
                        clientFor(session)
                                .execute(session.nextSequence(), "device.clipboard", "set",
                                        new JSONObject().put("text", txt))
                                .whenComplete((frame, error) -> runOnUiThread(() -> {
                                    if (isFinishing() || isDestroyed()) return;
                                    if (error != null) {
                                        status.setText("Clipboard push failed: " + error.getMessage());
                                        return;
                                    }
                                    String protoErr = frameErrorMessage(frame);
                                    status.setText(protoErr == null
                                            ? "Pushed to remote clipboard."
                                            : "Clipboard denied: " + protoErr);
                                }));
                    } catch (Exception e) {
                        status.setText("Clipboard push failed.");
                    }
                })
                .show();
    }

    private void showRingDialog() {
        DeviceSession session = selectedSession();
        if (session == null) { status.setText("No connected device."); return; }
        if (isFinishing() || isDestroyed()) return;
        new android.app.AlertDialog.Builder(this)
                .setTitle("Find / Ring Device")
                .setMessage("Plays the alarm/ringtone on the target device (auto-stops after 30s).")
                .setPositiveButton("Ring", (d, w) -> sendRingOp(session, "start"))
                .setNeutralButton("Stop", (d, w) -> sendRingOp(session, "stop"))
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void sendRingOp(DeviceSession session, String op) {
        try {
            clientFor(session)
                    .execute(session.nextSequence(), "device.ring", op, null)
                    .whenComplete((frame, error) -> runOnUiThread(() -> {
                        if (isFinishing() || isDestroyed()) return;
                        if (error != null) {
                            status.setText("Ring failed: " + error.getMessage());
                            return;
                        }
                        String protoErr = frameErrorMessage(frame);
                        status.setText(protoErr == null
                                ? ("start".equals(op) ? "🔔 Ringing remote device." : "Ring stopped.")
                                : "Ring denied: " + protoErr);
                    }));
        } catch (Exception e) {
            status.setText("Ring failed.");
        }
    }

    private void browseRemoteFiles() {
        DeviceSession session = selectedSession();
        if (session == null) { status.setText("No connected device."); return; }
        status.setText("Listing remote transfers…");
        try {
            clientFor(session)
                    .execute(session.nextSequence(), "files.manage", "list", null)
                    .whenComplete((frame, error) -> runOnUiThread(() -> {
                        if (isFinishing() || isDestroyed()) return;
                        if (error != null) {
                            status.setText("Browse failed: " + error.getMessage());
                            return;
                        }
                        String protoErr = frameErrorMessage(frame);
                        if (protoErr != null) {
                            status.setText("Browse denied: " + protoErr);
                            return;
                        }
                        JSONObject res = frame.payload.optJSONObject("result");
                        org.json.JSONArray arr = res == null ? null : res.optJSONArray("files");
                        if (arr == null || arr.length() == 0) {
                            status.setText("Remote transfers folder is empty.");
                            return;
                        }
                        String[] labels = new String[arr.length()];
                        String[] names = new String[arr.length()];
                        for (int i = 0; i < arr.length(); i++) {
                            JSONObject item = arr.optJSONObject(i);
                            names[i] = item == null ? "" : item.optString("name", "");
                            long sz = item == null ? 0L : item.optLong("size", 0L);
                            labels[i] = names[i] + "  (" + sz + " B)";
                        }
                        new android.app.AlertDialog.Builder(this)
                                .setTitle("Remote Transfers (" + arr.length() + ")")
                                .setItems(labels, (dialog, which) -> downloadOrDeleteRemoteFile(session, names[which]))
                                .setNegativeButton("Close", null)
                                .show();
                        status.setText("Showing " + arr.length() + " remote files.");
                    }));
        } catch (Exception e) {
            status.setText("Browse failed.");
        }
    }

    private void downloadOrDeleteRemoteFile(DeviceSession session, String name) {
        if (name == null || name.isEmpty() || isFinishing() || isDestroyed()) return;
        new android.app.AlertDialog.Builder(this)
                .setTitle(name)
                .setItems(new String[] {"Download to this phone", "Delete on remote"}, (d, which) -> {
                    if (which == 0) downloadRemoteFile(session, name);
                    else deleteRemoteFilePrompt(session, name);
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void downloadRemoteFile(DeviceSession session, String name) {
        String endpointId = null;
        if (session.address() != null && session.address().startsWith("iroh:")) {
            endpointId = session.address().substring(5);
        } else {
            for (com.jeevesh415.blutoothconnector.internet.PairingStore.Peer peer
                    : com.jeevesh415.blutoothconnector.internet.PairingStore.list(this)) {
                if (session.remoteHiveId != null && session.remoteHiveId.equals(peer.hiveId)) {
                    endpointId = peer.endpointId;
                }
            }
        }
        if (endpointId == null || endpointId.isEmpty()) {
            status.setText("No internet path for download.");
            return;
        }
        final String peerId = endpointId;
        status.setText("Downloading " + name + "…");
        new Thread(() -> {
            java.io.File inbox = new java.io.File(getFilesDir(), "transfers");
            //noinspection ResultOfMethodCallIgnored
            inbox.mkdirs();
            java.io.File dest = new java.io.File(inbox, name);
            String result = com.jeevesh415.blutoothconnector.internet.HiveNetBridge.requestFile(peerId, name, dest);
            runOnUiThread(() -> status.setText(
                    result != null && result.startsWith("ERR:")
                            ? result
                            : ("Saved " + dest.getAbsolutePath())));
        }, "hive-download").start();
    }

    private void deleteRemoteFilePrompt(DeviceSession session, String name) {
        if (name == null || name.isEmpty() || isFinishing() || isDestroyed()) return;
        new android.app.AlertDialog.Builder(this)
                .setTitle("Delete remote file?")
                .setMessage(name)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Delete", (d, w) -> {
                    try {
                        clientFor(session)
                                .execute(session.nextSequence(), "files.manage", "delete",
                                        new JSONObject().put("name", name))
                                .whenComplete((frame, error) -> runOnUiThread(() -> {
                                    if (isFinishing() || isDestroyed()) return;
                                    if (error != null) {
                                        status.setText("Delete failed: " + error.getMessage());
                                        return;
                                    }
                                    String protoErr = frameErrorMessage(frame);
                                    status.setText(protoErr == null
                                            ? "Deleted " + name
                                            : "Delete denied: " + protoErr);
                                }));
                    } catch (Exception e) {
                        status.setText("Delete failed.");
                    }
                })
                .show();
    }

    private void stopStream() {
        ConnectionService localService = service;
        DeviceSession session = selectedSession();
        if (localService == null || session == null) {
            status.setText("No connected device.");
            return;
        }
        Thread t = new Thread(() -> {
            try {
                localService.rtc().requestStop(session);
                runOnUiThread(() -> {
                    if (!isFinishing() && !isDestroyed()) {
                        status.setText("Remote stream stop requested.");
                    }
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    if (!isFinishing() && !isDestroyed()) {
                        status.setText("Could not stop stream: " + e.getMessage());
                    }
                });
            }
        }, "rtc-stop-req");
        t.setDaemon(true);
        t.start();
    }

    private ReliableCommandClient clientFor(DeviceSession session) {
        MultiDeviceManager localPeers = peers;
        if (session == null || localPeers == null || localPeers.session(session.address()) != session) {
            throw new IllegalStateException("Selected device disconnected.");
        }
        return activeClients.computeIfAbsent(
                session.address(),
                ignored -> new ReliableCommandClient(
                        session::sendSequenced,
                        session.metrics::adaptiveTimeoutMs));
    }

    private void closeActiveClients() {
        for (ReliableCommandClient client : activeClients.values()) client.close();
        activeClients.clear();
    }

    private String frameErrorMessage(Frame frame) {
        if (frame == null || !Protocol.ERROR.equals(frame.type)) return null;
        String msg = frame.payload.optString("message", "");
        String code = frame.payload.optString("code", "ERROR");
        return msg.isEmpty() ? code : msg;
    }

    private void toggleRemoteTorch() {
        DeviceSession session = selectedSession();
        if (session == null) { status.setText("No connected device."); return; }
        try {
            status.setText("Toggling flashlight…");
            clientFor(session)
                    .execute(session.nextSequence(), "device.torch", "toggle", null)
                    .whenComplete((frame, error) -> runOnUiThread(() -> {
                        if (isFinishing() || isDestroyed()) return;
                        if (error != null) {
                            status.setText("Torch failed: " + error.getMessage());
                            return;
                        }
                        String protoErr = frameErrorMessage(frame);
                        if (protoErr != null) {
                            status.setText("Torch denied: " + protoErr);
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
        ConnectionService localService = service;
        DeviceSession session = selectedSession();
        if (localService == null || session == null) { status.setText("No connected device."); return; }
        try {
            localService.refreshCapabilities();
            status.setText("Querying device…");
            clientFor(session)
                    .execute(session.nextSequence(), "device.info", "get", null)
                    .whenComplete((frame, error) -> runOnUiThread(() -> {
                        if (isFinishing() || isDestroyed()) return;
                        if (error != null) {
                            status.setText("Device query failed: " + error.getMessage());
                            return;
                        }
                        String protoErr = frameErrorMessage(frame);
                        if (protoErr != null) {
                            status.setText("Query error: " + protoErr);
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
        if (isFinishing() || isDestroyed()) return;

        EditText input = new EditText(this);
        input.setHint("package.name");
        input.setSingleLine(true);
        new android.app.AlertDialog.Builder(this)
                .setTitle("Launch app")
                .setMessage("The selected device must have authorized this controller.")
                .setView(input)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Launch", (d, w) -> {
                    String pkg = input.getText() == null ? "" : input.getText().toString().trim();
                    if (pkg.isEmpty()) {
                        status.setText("Enter a package name.");
                        return;
                    }
                    try {
                        clientFor(session).execute(session.nextSequence(), "app.control", "launch",
                                new JSONObject().put("packageName", pkg))
                                .whenComplete((frame, error) -> runOnUiThread(() -> {
                                    if (isFinishing() || isDestroyed()) return;
                                    if (error != null) {
                                        status.setText("Launch failed: " + error.getMessage());
                                        return;
                                    }
                                    String protoErr = frameErrorMessage(frame);
                                    if (protoErr != null) {
                                        status.setText("Launch failed: " + protoErr);
                                        return;
                                    }
                                    JSONObject res = frame.payload.optJSONObject("result");
                                    if (res != null && !res.optBoolean("launched", true)) {
                                        String note = res.optString("note",
                                                res.optBoolean("requiresUserInteraction", false)
                                                        ? "Tap notification on remote device to open app."
                                                        : "App launch deferred.");
                                        status.setText(note);
                                    } else {
                                        status.setText("App launched.");
                                    }
                                }));
                    } catch (Exception e) {
                        status.setText("Launch failed: " + e.getMessage());
                    }
                }).show();
    }

    private void chooseFile() {
        DeviceSession session = selectedSession();
        if (session == null) {
            status.setText("Select a connected device first.");
            return;
        }
        pendingFilePeerAddress = session.address();
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        try {
            startActivityForResult(intent, REQUEST_FILE);
        } catch (Exception e) {
            pendingFilePeerAddress = null;
            status.setText("File picker unavailable: " + e.getMessage());
        }
    }

    private boolean ensureWifiPermission(boolean aware) {
        List<String> required = PermissionsPrefs.PermissionPlan.nearbyWifiPermissions(Build.VERSION.SDK_INT);
        List<String> missing = new ArrayList<>();
        for (String perm : required) {
            if (checkSelfPermission(perm) != PackageManager.PERMISSION_GRANTED) {
                missing.add(perm);
            }
        }
        if (missing.isEmpty()) {
            return true;
        }
        pendingWifiAware = aware;
        requestPermissions(missing.toArray(new String[0]), REQUEST_WIFI_PERMS);
        return false;
    }

    private void startWifiDirect() {
        ConnectionService localService = service;
        if (localService == null) { status.setText("Connection service unavailable."); return; }
        if (!ensureWifiPermission(false)) return;
        try {
            localService.startWifiDirect();
            if (localService.wifiDirect() == null) {
                String err = localService.lastServiceError();
                status.setText("Wi-Fi Direct could not start: " + (err == null ? "unavailable" : err));
            } else {
                status.setText("Wi-Fi Direct discovery started.");
            }
        } catch (Exception e) {
            status.setText("Wi-Fi Direct could not start: " + e.getMessage());
        }
    }

    private void startWifiAware() {
        ConnectionService localService = service;
        if (localService == null) { status.setText("Connection service unavailable."); return; }
        if (Build.VERSION.SDK_INT < 31) {
            status.setText("Wi-Fi Aware requires Android 12+.");
            return;
        }
        if (!WifiAwarePathManager.isSupported(this)) {
            status.setText("Wi-Fi Aware is not available on this device.");
            return;
        }
        if (!ensureWifiPermission(true)) return;
        try {
            localService.startWifiAware();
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
            requestPermissions(new String[]{Manifest.permission.RECORD_AUDIO}, REQUEST_STREAM_AUDIO);
            return;
        }
        requestScreenCapture();
    }

    private void requestScreenCapture() {
        MediaProjectionManager manager =
                (MediaProjectionManager) getSystemService(MEDIA_PROJECTION_SERVICE);
        if (manager == null) {
            pendingStreamPeer = null;
            status.setText("MediaProjection is unavailable.");
            return;
        }
        try {
            startActivityForResult(manager.createScreenCaptureIntent(), REQUEST_SCREEN_CAPTURE);
            status.setText("Approve Android's screen-capture prompt.");
        } catch (Exception e) {
            pendingStreamPeer = null;
            status.setText("Screen capture prompt unavailable: " + e.getMessage());
        }
    }

    @Override public void onRequestPermissionsResult(
            int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        boolean granted = grantResults.length > 0;
        for (int result : grantResults) {
            if (result != PackageManager.PERMISSION_GRANTED) {
                granted = false;
                break;
            }
        }
        if (requestCode == REQUEST_STREAM_AUDIO) {
            if (granted && pendingStreamPeer != null) {
                requestScreenCapture();
            } else {
                pendingStreamPeer = null;
                status.setText("Microphone permission is required for screen sharing.");
            }
        } else if (requestCode == REQUEST_WIFI_PERMS) {
            if (granted) {
                if (pendingWifiAware) startWifiAware();
                else startWifiDirect();
            } else {
                status.setText("Wi-Fi discovery permission denied.");
            }
        }
    }

    private void authorizeBulk(boolean allow) {
        DeviceSession session = selectedSession();
        if (session == null) { status.setText("No connected device."); return; }
        try {
            if (allow) BulkTransferAuthorization.authorize(this, session.address());
            else BulkTransferAuthorization.revoke(this, session.address());
            ConnectionService localService = service;
            if (localService != null) localService.refreshCapabilitiesAndRotateBulkToken();
            status.setText(allow
                    ? "File transfer authorized for this peer."
                    : "File transfer blocked for this peer.");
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
            ConnectionService localService = service;
            if (localService != null) localService.refreshCapabilities();
            status.setText(allow
                    ? "Remote control authorized for this device."
                    : "Remote control blocked for this device.");
        } catch (Exception e) {
            status.setText("Authorization change failed.");
        }
    }

    private void forgetPeerIdentityPin() {
        MultiDeviceManager localPeers = peers;
        ConnectionService localService = service;
        DeviceSession session = selectedSession();
        if (session == null || localPeers == null) {
            status.setText("Select a connected peer first.");
            return;
        }
        if (isFinishing() || isDestroyed()) return;

        final String address = session.address();
        final boolean isIp = session.isIpSession();
        new android.app.AlertDialog.Builder(this)
                .setTitle("Forget trusted peer identity?")
                .setMessage(isIp
                        ? "Removes stored identity pin and revokes authorizations for " + address + " and disconnects it."
                        : "Removes stored identity pin and revokes authorizations for " + address + " and reconnects.")
                .setNegativeButton("Cancel", null)
                .setPositiveButton(isIp ? "Forget & disconnect" : "Forget and reconnect", (dialog, which) -> {
                    try {
                        SessionAuthenticator.forgetPeer(getApplicationContext(), address);
                        if (localService != null) localService.refreshCapabilitiesAndRotateBulkToken();
                        localPeers.reconnect(address);
                        status.setText(isIp
                                ? "Peer pin cleared & disconnected. Reconnect via IP / Tailscale."
                                : "Peer pin cleared. Re-authorize after reconnecting.");
                    } catch (Exception error) {
                        status.setText("Could not reset peer identity pin: " + error.getMessage());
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
            Intent intent = new Intent(android.app.admin.DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN);
            intent.putExtra(
                    android.app.admin.DevicePolicyManager.EXTRA_DEVICE_ADMIN,
                    new ComponentName(this,
                            com.jeevesh415.blutoothconnector.admin.BlutoothDeviceAdminReceiver.class));
            startActivity(intent);
        } catch (Exception e) {
            status.setText("Device-admin enrollment unavailable.");
        }
    }

    private void startScreenShareWithService(
            ConnectionService localService, String targetPeer, int resultCode, Intent data) {
        try {
            localService.startScreenShare(targetPeer, resultCode, data);
            status.setText("Screen + microphone streaming started.");
        } catch (Exception e) {
            status.setText("Could not start stream: " + e.getMessage());
        }
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);

        if (requestCode == REQUEST_SCREEN_CAPTURE) {
            final String targetPeer = pendingStreamPeer;
            pendingStreamPeer = null; // Clear immediately to prevent consent loop on resume/back.
            if (resultCode != RESULT_OK || data == null || targetPeer == null) {
                status.setText("Screen capture was not granted.");
                return;
            }
            ConnectionService localService = service;
            if (localService == null) {
                pendingCapturePeer = targetPeer;
                pendingCaptureResultCode = resultCode;
                pendingCaptureData = data;
                status.setText("Waiting for connection service…");
                bindService();
                return;
            }
            startScreenShareWithService(localService, targetPeer, resultCode, data);
            return;
        }

        if (requestCode != REQUEST_FILE) return;
        final String chosenPeer = pendingFilePeerAddress;
        pendingFilePeerAddress = null;
        if (resultCode != RESULT_OK || data == null || data.getData() == null) return;

        MultiDeviceManager localPeers = peers;
        if (localPeers == null) {
            pendingFileUri = data.getData();
            pendingFilePeerAddress = chosenPeer;
            status.setText("Waiting for connection service…");
            bindService();
            return;
        }

        DeviceSession session = chosenPeer != null ? localPeers.session(chosenPeer) : selectedSession();
        if (session == null) {
            status.setText("Selected device disconnected.");
            return;
        }
        stageAndTransferFileAsync(localPeers, session.address(), data.getData());
    }

    private void stageAndTransferFileAsync(
            MultiDeviceManager localPeers, String peerAddress, Uri uri) {
        status.setText("Staging file…");
        Thread t = new Thread(() -> {
            File staged = null;
            try {
                staged = com.jeevesh415.blutoothconnector.transport.FileStaging.stage(
                        getContentResolver(), uri, getCacheDir());
                final File fileToSend = staged;
                if (isFinishing() || isDestroyed()) {
                    com.jeevesh415.blutoothconnector.transport.FileStaging.deleteStaged(fileToSend);
                    return;
                }
                localPeers.transferFile(peerAddress, fileToSend,
                        new MultiDeviceManager.TransferListener() {
                            @Override public void onComplete(DeviceSession peer, long bytes) {
                                com.jeevesh415.blutoothconnector.transport.FileStaging.deleteStaged(fileToSend);
                                runOnUiThread(() -> {
                                    if (!isFinishing() && !isDestroyed()) {
                                        status.setText("Transfer complete • " + bytes + " bytes");
                                    }
                                });
                            }

                            @Override public void onError(DeviceSession peer, Exception error) {
                                com.jeevesh415.blutoothconnector.transport.FileStaging.deleteStaged(fileToSend);
                                runOnUiThread(() -> {
                                    if (!isFinishing() && !isDestroyed()) {
                                        status.setText("Transfer failed: " + error.getMessage());
                                    }
                                });
                            }
                        });
                runOnUiThread(() -> {
                    if (!isFinishing() && !isDestroyed()) {
                        status.setText("Sending " + fileToSend.getName() + "…");
                    }
                });
            } catch (Exception e) {
                if (staged != null) {
                    com.jeevesh415.blutoothconnector.transport.FileStaging.deleteStaged(staged);
                }
                runOnUiThread(() -> {
                    if (!isFinishing() && !isDestroyed()) {
                        status.setText("Could not send file: " + e.getMessage());
                    }
                });
            }
        }, "hive-stage-file");
        t.setDaemon(true);
        t.start();
    }

    @Override protected void onResume() {
        super.onResume();
        if (!ControllerAccessGate.isControllerUnlocked(this)) {
            finish();
            return;
        }
        if (peers != null) rebuildPeerList();
    }

    @Override protected void onDestroy() {
        pendingCaptureData = null;
        pendingCapturePeer = null;
        pendingCaptureResultCode = 0;
        pendingFileUri = null;
        pendingFilePeerAddress = null;
        MultiDeviceManager oldPeers = peers;
        if (oldPeers != null) oldPeers.removeListener(peerListener);
        closeActiveClients();
        if (serviceBound && connection != null) {
            try { unbindService(connection); } catch (Exception ignored) {}
            serviceBound = false;
        }
        service = null;
        peers = null;
        super.onDestroy();
    }
}
