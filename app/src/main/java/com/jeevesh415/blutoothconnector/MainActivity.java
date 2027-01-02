package com.jeevesh415.blutoothconnector;

import android.Manifest;
import android.app.Activity;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.content.ComponentName;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.os.IBinder;
import android.provider.Settings;
import android.view.Gravity;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.jeevesh415.blutoothconnector.control.PermissionsPrefs;
import com.jeevesh415.blutoothconnector.control.RemoteControlAuthorization;
import com.jeevesh415.blutoothconnector.hive.ControllerAccessGate;
import com.jeevesh415.blutoothconnector.hive.DeviceIdentity;
import com.jeevesh415.blutoothconnector.hive.HiveBeaconListener;
import com.jeevesh415.blutoothconnector.media.RtcIceConfig;
import com.jeevesh415.blutoothconnector.protocol.Frame;
import com.jeevesh415.blutoothconnector.protocol.Protocol;
import com.jeevesh415.blutoothconnector.protocol.ReliableCommandClient;
import com.jeevesh415.blutoothconnector.push.UnifiedPushClient;
import com.jeevesh415.blutoothconnector.push.UnifiedPushStore;
import com.jeevesh415.blutoothconnector.push.WakeProtocol;
import com.jeevesh415.blutoothconnector.transport.DeviceSession;
import com.jeevesh415.blutoothconnector.transport.MultiDeviceManager;
import com.jeevesh415.blutoothconnector.transport.TcpControlTransport;
import com.jeevesh415.blutoothconnector.transport.WifiAwarePathManager;
import com.jeevesh415.blutoothconnector.ui.HiveUi;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

public final class MainActivity extends Activity {
    private static final int REQUEST_BLUETOOTH_PERMISSIONS = 100;
    private static final int REQUEST_LOCAL_NETWORK = 101;
    private static final int REQUEST_WIFI_DIRECT = 102;
    private static final int REQUEST_WIFI_AWARE = 103;
    private static final int REQUEST_FILE = 200;
    private static final int REQUEST_SCREEN_CAPTURE = 300;
    private static final int REQUEST_STREAM_PERMISSIONS = 301;
    private static final int REQUEST_ALL_SETUP = 302;

    private String pendingStreamPeer;

    private final ArrayList<BluetoothDevice> devices = new ArrayList<>();
    private final Map<String, ReliableCommandClient> commandClients =
            new ConcurrentHashMap<>();
    private final ArrayList<HiveBeaconListener.DiscoveredNode> discoveredDesktops =
            new ArrayList<>();

    private TextView status;
    private TextView readinessSummary;
    private TextView roleBadge;
    private TextView hiveIdView;
    private android.widget.FrameLayout accessCodeButton;
    private android.widget.ImageView accessCodeIcon;
    private LinearLayout hiveDevicesContainer;
    private final ArrayList<BluetoothDevice> nearbyDevices = new ArrayList<>();
    private android.content.BroadcastReceiver discoveryReceiver;
    private boolean discoveryRegistered;
    private HiveBeaconListener beaconListener;
    private boolean autoConnectAttempted;
    private volatile ConnectionService service;
    private volatile MultiDeviceManager peers;
    private volatile boolean destroyed;
    private boolean serviceBound;
    private boolean pendingWifiDirectStart;
    private boolean pendingWifiAwareStart;
    private volatile long lastDeviceRefreshMs;

    private final MultiDeviceManager.Listener uiListener = new MultiDeviceManager.Listener() {
        @Override public void onConnected(DeviceSession session) {
            if (destroyed) return;
            ReliableCommandClient old =
                    commandClients.remove(session.address());
            if (old != null) old.close();
            if (!destroyed) attachCommandClient(session);
            runOnUiThread(() -> {
                if (destroyed || isFinishing() || isDestroyed()) return;
                updateStatus(
                        "Connected peers: " + peerCount()
                                + "\n" + safeName(session)
                                + "\nRTT EWMA: " + format(session.metrics.ewmaMs()) + " ms"
                                + "\np95: " + session.metrics.p95Ms() + " ms");
                lastDeviceRefreshMs = System.currentTimeMillis();
                refreshHiveDevices();
            });
        }

        @Override public void onFrame(DeviceSession session, Frame frame) {
            if (destroyed) return;
            ReliableCommandClient client = commandClients.get(session.address());
            if (client != null) client.accept(frame);
            long nowMs = System.currentTimeMillis();
            boolean shouldRefreshList = Protocol.CAPABILITIES.equals(frame.type)
                    || nowMs - lastDeviceRefreshMs >= 500L;
            if (shouldRefreshList) {
                lastDeviceRefreshMs = nowMs;
            }
            runOnUiThread(() -> {
                if (destroyed || isFinishing() || isDestroyed()) return;
                updateStatus(
                        "Peers: " + peerCount()
                                + "\nLast: " + safeName(session)
                                + " -> " + frame.type
                                + "\nRTT EWMA: " + format(session.metrics.ewmaMs()) + " ms"
                                + "\np95: " + session.metrics.p95Ms() + " ms");
                if (shouldRefreshList) {
                    refreshHiveDevices();
                }
            });
        }

        @Override public void onDisconnected(DeviceSession session, Exception error) {
            ReliableCommandClient old = commandClients.remove(session.address());
            if (old != null) old.close();
            if (destroyed) return;
            runOnUiThread(() -> {
                if (destroyed || isFinishing() || isDestroyed()) return;
                boolean retrying = session.state == DeviceSession.State.RECONNECTING;
                updateStatus(
                        (retrying ? "Reconnecting: " : "Disconnected: ") + safeName(session)
                                + "\nConnected peers: " + peerCount());
                lastDeviceRefreshMs = System.currentTimeMillis();
                refreshHiveDevices();
            });
        }

        @Override public void onConnectError(BluetoothDevice device, Exception error) {
            if (destroyed) return;
            runOnUiThread(() -> {
                if (destroyed || isFinishing() || isDestroyed()) return;
                updateStatus(
                        "Connect error: " + (device == null ? "IP/TCP" : safeName(device))
                                + "\n" + safeError(error));
            });
        }
    };

    private final ServiceConnection serviceConnection = new ServiceConnection() {
        @Override public void onServiceConnected(ComponentName name, IBinder binder) {
            if (destroyed) return;
            ConnectionService.LocalBinder local =
                    (ConnectionService.LocalBinder) binder;
            ConnectionService localService = local.service();
            service = localService;
            MultiDeviceManager localPeers = localService == null ? null : localService.peers();
            peers = localPeers;
            if (localPeers != null) {
                localPeers.addListener(uiListener);
                for (DeviceSession session : localPeers.sessions()) {
                    attachCommandClient(session);
                }
            }
            if (pendingWifiDirectStart && localService != null) {
                pendingWifiDirectStart = false;
                reportWifiDirectStart(localService);
            }
            if (pendingWifiAwareStart && localService != null) {
                pendingWifiAwareStart = false;
                try {
                    localService.startWifiAware();
                    updateStatus("Wi-Fi Aware transport starting.");
                } catch (Exception error) {
                    updateStatus("Wi-Fi Aware could not start: " + safeError(error));
                }
            }
            if (localService != null) {
                localService.ensureReceiverListening();
                String rxErr = localService.lastReceiverError();
                if (rxErr != null) {
                    updateStatus("BT receiver error: " + rxErr);
                } else if (localService.isReceiverListening()) {
                    updateStatus("● Ready & listening for phones");
                } else {
                    updateStatus(localPeers != null ? "● Ready" : "Starting service…");
                }
            } else {
                updateStatus("Starting service…");
            }
            refreshHiveDevices();
            refreshReadiness();
            autoConnectPairedIfController();
        }

        @Override public void onServiceDisconnected(ComponentName name) {
            MultiDeviceManager oldPeers = peers;
            if (oldPeers != null) oldPeers.removeListener(uiListener);
            service = null;
            peers = null;
            closeCommandClients();
            if (!destroyed && !isFinishing() && !isDestroyed()) {
                updateStatus("Connection service disconnected.");
            }
        }
    };

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        try {
            buildUi();
            if (state == null) {
                UnifiedPushClient.refreshIfRegistered(this);
            }
            if (state == null && !PermissionsPrefs.isSetupCompleted(this)) {
                openPermissionsScreen(true);
                ensureConnectionService();
            } else {
                ensureConnectionService();
            }
        } catch (RuntimeException error) {
            android.util.Log.e("HiveMain", "Startup failed", error);
            HiveUi.showStartupError(this, "MainActivity", error);
        }
    }

    private void openPermissionsScreen(boolean firstRun) {
        try {
            Intent intent = new Intent(this, PermissionsActivity.class);
            if (firstRun) {
                intent.putExtra(PermissionsActivity.EXTRA_FIRST_RUN, true);
            }
            startActivity(intent);
        } catch (Exception error) {
            updateStatus("Could not open Permissions: " + safeError(error));
        }
    }

    private void requestLocalNetworkThenChooseFile() {
        ArrayList<String> missing = new ArrayList<>();


        if (missing.isEmpty()) {
            if (service != null) service.ensureBulkEndpoint();
            openFilePicker();
            return;
        }

        requestPermissions(
                missing.toArray(new String[0]),
                REQUEST_LOCAL_NETWORK);
    }

    @Override public void onRequestPermissionsResult(
            int requestCode, String[] permissions, int[] grantResults) {
        super.onRequestPermissionsResult(requestCode, permissions, grantResults);
        if (requestCode != REQUEST_BLUETOOTH_PERMISSIONS
                && requestCode != REQUEST_LOCAL_NETWORK
                && requestCode != REQUEST_WIFI_DIRECT
                && requestCode != REQUEST_WIFI_AWARE
                && requestCode != REQUEST_STREAM_PERMISSIONS
                && requestCode != REQUEST_ALL_SETUP) {
            return;
        }

        boolean allGranted = grantResults.length > 0;
        for (int result : grantResults) {
            if (result != PackageManager.PERMISSION_GRANTED) {
                allGranted = false;
                break;
            }
        }

        if (requestCode == REQUEST_ALL_SETUP) {
            refreshReadiness();
            if (hasBluetoothPermission()) {
                ensureConnectionService();
                updateStatus(allGranted
                        ? "All permissions granted. Hive is ready to connect."
                        : "Core permissions active. Optional permissions can be granted anytime.");
            } else {
                updateStatus("Bluetooth permission is required to discover and connect devices.");
            }
            return;
        }

        if (requestCode == REQUEST_STREAM_PERMISSIONS) {
            if (allGranted) {
                requestScreenCapture();
            } else {
                status.setText("Network and microphone permissions are required for A/V streaming.");
            }
            return;
        }

        if (requestCode == REQUEST_BLUETOOTH_PERMISSIONS) {
            refreshReadiness();
            if (hasBluetoothPermission()) {
                ensureConnectionService();
                status.setText(allGranted
                        ? "Bluetooth & notifications ready. Connection service starting."
                        : "Bluetooth ready. Connection service starting.");
            } else {
                status.setText(
                        "Bluetooth permissions were not granted.");
            }
            return;
        }

        if (requestCode == REQUEST_WIFI_AWARE) {
            if (allGranted) {
                pendingWifiAwareStart = false;
                if (service == null) {
                    pendingWifiAwareStart = true;
                    ensureConnectionService();
                    status.setText("Connection service starting; Wi-Fi Aware will start when ready.");
                } else {
                    try {
                        service.startWifiAware();
                        updateStatus("Wi-Fi Aware transport starting.");
                    } catch (Exception error) {
                        updateStatus("Wi-Fi Aware could not start: " + safeError(error));
                    }
                }
            } else {
                pendingWifiAwareStart = false;
                status.setText("Wi-Fi Aware permissions were not granted.");
            }
            return;
        }

        if (requestCode == REQUEST_WIFI_DIRECT) {
            if (allGranted) {
                pendingWifiDirectStart = true;
                ensureConnectionService();
                if (service != null) {
                    pendingWifiDirectStart = false;
                    reportWifiDirectStart(service);
                } else {
                    status.setText("Connection service starting; Wi-Fi Direct will start when ready.");
                }
            } else {
                pendingWifiDirectStart = false;
                status.setText(
                        "Wi-Fi Direct permission was not granted.");
            }
            return;
        }

        if (allGranted) {
            if (service != null) service.ensureBulkEndpoint();
            openFilePicker();
        } else {
            status.setText(
                    "Local network permission was not granted.");
        }
    }

    private void reportWifiDirectStart(ConnectionService localService) {
        if (localService == null) return;
        localService.startWifiDirect();
        if (localService.wifiDirect() == null) {
            String err = localService.lastServiceError();
            updateStatus("Wi-Fi Direct failed: " + (err == null ? "unavailable" : err));
        } else {
            updateStatus("Wi-Fi Direct discovery started. Keep Wi-Fi enabled on both devices.");
        }
    }

    private void ensureConnectionService() {
        if (service != null) {
            service.ensureReceiverListening();
            String rxErr = service.lastReceiverError();
            if (rxErr != null) {
                updateStatus("BT receiver error: " + rxErr);
            }
        }
        if (serviceBound) return;
        try {
            serviceBound = ConnectionService.attach(this, serviceConnection);
        } catch (Exception error) {
            serviceBound = false;
            status.setText("Could not start connection service: " + safeError(error));
        }
    }

    private void buildUi() {
        final int bg = HiveUi.BG;
        final int panel = HiveUi.CARD;
        final int panel2 = HiveUi.CARD_ELEVATED;
        final int border = HiveUi.BORDER;
        final int textPrimary = HiveUi.TEXT;
        final int textSecondary = HiveUi.MUTED;

        android.widget.ScrollView scroll = new android.widget.ScrollView(this);
        scroll.setBackgroundColor(bg);
        scroll.setClipToPadding(false);

        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        int side = getResources().getConfiguration().smallestScreenWidthDp >= 600 ? 48 : 18;
        HiveUi.applyEdgeToEdgeInsets(root, side, 20, side, 28);

        // A ScrollView renders only its direct child. Without this attachment,
        // the controls are built off-screen and the launcher appears completely blank.
        scroll.addView(root, new android.widget.ScrollView.LayoutParams(
                LinearLayout.LayoutParams.MATCH_PARENT,
                LinearLayout.LayoutParams.WRAP_CONTENT));

        // --- TOP BAR: Brand logo mark + crisp circular vector icon buttons ---
        LinearLayout topBar = new LinearLayout(this);
        topBar.setOrientation(LinearLayout.HORIZONTAL);
        topBar.setGravity(Gravity.CENTER_VERTICAL);

        android.widget.FrameLayout logoBadge = HiveUi.iconBadgeSolid(
                this, R.drawable.ic_hive_logo, 44, 24, HiveUi.BLUE, android.graphics.Color.WHITE);
        LinearLayout.LayoutParams logoLp = new LinearLayout.LayoutParams(dp(44), dp(44));
        logoLp.rightMargin = dp(12);
        topBar.addView(logoBadge, logoLp);

        LinearLayout titleCol = new LinearLayout(this);
        titleCol.setOrientation(LinearLayout.VERTICAL);
        titleCol.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));

        TextView title = new TextView(this);
        title.setText("Hive");
        title.setTextSize(24);
        title.setTypeface(null, android.graphics.Typeface.BOLD);
        title.setTextColor(textPrimary);
        titleCol.addView(title);

        hiveIdView = new TextView(this);
        hiveIdView.setText("ID  " + DeviceIdentity.getHiveId(this));
        hiveIdView.setTextSize(11);
        hiveIdView.setTypeface(android.graphics.Typeface.MONOSPACE, android.graphics.Typeface.BOLD);
        hiveIdView.setTextColor(HiveUi.CYAN);
        titleCol.addView(hiveIdView);
        topBar.addView(titleCol);

        android.widget.FrameLayout visibleBtn = HiveUi.circleIconButton(
                this, R.drawable.ic_eye, 42, 20, panel2, border, textPrimary,
                "Make device visible", v -> makeDiscoverable());
        LinearLayout.LayoutParams visLp = new LinearLayout.LayoutParams(dp(42), dp(42));
        visLp.rightMargin = dp(8);
        topBar.addView(visibleBtn, visLp);

        accessCodeButton = HiveUi.circleIconButton(
                this, R.drawable.ic_key, 42, 20, panel2, border, HiveUi.AMBER,
                "Access Code", v -> showAccessCodeDialog());
        accessCodeIcon = (android.widget.ImageView) accessCodeButton.getChildAt(0);
        LinearLayout.LayoutParams keyLp = new LinearLayout.LayoutParams(dp(42), dp(42));
        keyLp.rightMargin = dp(8);
        topBar.addView(accessCodeButton, keyLp);

        android.widget.FrameLayout sensorBtn = HiveUi.circleIconButton(
                this, R.drawable.ic_sensors, 42, 20, panel2, border, HiveUi.CYAN,
                "Sensors", v -> {
                    if (!requireControllerAccess()) return;
                    openSensorControlPanel();
                });
        topBar.addView(sensorBtn, new LinearLayout.LayoutParams(dp(42), dp(42)));
        root.addView(topBar);

        addGap(root, 14);

        // --- COMPACT ROLE PILL (tap to unlock/lock Phone A) ---
        roleBadge = new TextView(this);
        roleBadge.setTextSize(12);
        roleBadge.setTypeface(null, android.graphics.Typeface.BOLD);
        roleBadge.setGravity(Gravity.CENTER);
        roleBadge.setPadding(dp(14), dp(10), dp(14), dp(10));
        roleBadge.setBackground(HiveUi.rippleCard(panel2, dp(99), border, dp(1)));
        roleBadge.setOnClickListener(v -> showAccessCodeDialog());
        LinearLayout.LayoutParams roleLp = new LinearLayout.LayoutParams(-1, -2);
        roleLp.bottomMargin = dp(10);
        root.addView(roleBadge, roleLp);

        // --- PERMISSION STATUS BAR (tap to grant missing) ---
        readinessSummary = new TextView(this);
        readinessSummary.setTextSize(11);
        readinessSummary.setTypeface(null, android.graphics.Typeface.BOLD);
        readinessSummary.setTextColor(textPrimary);
        readinessSummary.setGravity(Gravity.CENTER);
        readinessSummary.setPadding(dp(12), dp(9), dp(12), dp(9));
        readinessSummary.setBackground(HiveUi.rippleCard(panel, dp(14), border, dp(1)));
        readinessSummary.setOnClickListener(v -> openPermissionsScreen(false));
        LinearLayout.LayoutParams readyLp = new LinearLayout.LayoutParams(-1, -2);
        readyLp.bottomMargin = dp(4);
        root.addView(readinessSummary, readyLp);

        // --- SECTION: DEVICES ---
        root.addView(HiveUi.sectionHeader(this, "DEVICES"));

        hiveDevicesContainer = new LinearLayout(this);
        hiveDevicesContainer.setOrientation(LinearLayout.VERTICAL);
        root.addView(hiveDevicesContainer);

        // --- 2x2 BIG AIRMIRROR ACTION TILES ---
        root.addView(HiveUi.sectionHeader(this, "QUICK ACTIONS"));

        LinearLayout row1 = HiveUi.tileRow2(
                this,
                HiveUi.heroTile(this, R.drawable.ic_radar, "Scan", "Nearby",
                        HiveUi.CYAN, false, v -> inspectBluetooth()),
                HiveUi.heroTile(this, R.drawable.ic_bolt, "Connect", "Auto Link",
                        HiveUi.BLUE, true, v -> {
                            if (!requireControllerAccess()) return;
                            connectAll();
                        }),
                122);
        root.addView(row1);

        addGap(root, 10);

        LinearLayout row2 = HiveUi.tileRow2(
                this,
                HiveUi.heroTile(this, R.drawable.ic_screen, "Control", "Mirror & Cam",
                        HiveUi.INDIGO, false, v -> {
                            if (!requireControllerAccess()) return;
                            if (peers == null || peers.sessions().isEmpty()) {
                                updateStatus("No device connected");
                                return;
                            }
                            startActivity(new Intent(this, DeviceSessionActivity.class));
                        }),
                HiveUi.heroTile(this, R.drawable.ic_wifi, "Wi-Fi Fast", "Direct Link",
                        HiveUi.TEAL, false, v -> {
                            if (!requireControllerAccess()) return;
                            startWifiDirect();
                        }),
                122);
        root.addView(row2);

        // --- REMOTE INTERNET ACCESS ---
        root.addView(HiveUi.sectionHeader(this, "ANYWHERE"));

        LinearLayout remoteRow = HiveUi.tileRow2(
                this,
                HiveUi.pillChip(this, R.drawable.ic_globe, "Internet",
                        HiveUi.GREEN, v -> showInternetDialog()),
                HiveUi.pillChip(this, R.drawable.ic_relay, "TURN Relay",
                        HiveUi.VIOLET, v -> showTurnRelayDialog()),
                50);
        root.addView(remoteRow);

        addGap(root, 8);
        LinearLayout wakeChip = HiveUi.pillChip(
                this, R.drawable.ic_bell, "Wake Peer (UnifiedPush)",
                HiveUi.AMBER, v -> {
                    if (!requireControllerAccess()) return;
                    showWakePeerDialog();
                });
        root.addView(wakeChip, new LinearLayout.LayoutParams(-1, dp(50)));

        addGap(root, 12);

        // --- 4-ICON QUICK DOCK ---
        LinearLayout dock = new LinearLayout(this);
        dock.setOrientation(LinearLayout.HORIZONTAL);
        dock.addView(HiveUi.dockItem(this, R.drawable.ic_radar, "Ping", HiveUi.CYAN, v -> {
            if (!requireControllerAccess()) return;
            pingAll();
        }), miniLp(true));
        dock.addView(HiveUi.dockItem(this, R.drawable.ic_battery, "State", HiveUi.GREEN, v -> {
            if (!requireControllerAccess()) return;
            queryAllDeviceState();
        }), miniLp(true));
        dock.addView(HiveUi.dockItem(this, R.drawable.ic_accessibility, "Touch", HiveUi.AMBER, v -> {
            try {
                startActivity(new Intent(Settings.ACTION_ACCESSIBILITY_SETTINGS));
            } catch (Exception error) {
                updateStatus("Settings unavailable");
            }
        }), miniLp(true));
        dock.addView(HiveUi.dockItem(this, R.drawable.ic_shield, "Access", HiveUi.INDIGO,
                v -> openPermissionsScreen(false)), miniLp(false));
        root.addView(dock);

        addGap(root, 14);

        // --- COMPACT READ-ONLY STATUS LINE ---
        status = new TextView(this);
        status.setText("● Ready");
        status.setTextSize(12);
        status.setTextColor(textSecondary);
        status.setGravity(Gravity.CENTER);
        status.setPadding(dp(8), dp(6), dp(8), dp(6));
        root.addView(status);

        refreshRoleUi();
        refreshReadiness();
        refreshHiveDevices();

        android.widget.FrameLayout shell = new android.widget.FrameLayout(this);
        shell.addView(scroll, new android.widget.FrameLayout.LayoutParams(-1, -1));
        setContentView(shell);
        HiveUi.styleSystemBars(this, bg);
    }

    private LinearLayout.LayoutParams tileLp(boolean addRightGap) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(0, dp(104), 1f);
        if (addRightGap) lp.rightMargin = dp(10);
        return lp;
    }

    private LinearLayout.LayoutParams miniLp(boolean addRightGap) {
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                0, LinearLayout.LayoutParams.WRAP_CONTENT, 1f);
        if (addRightGap) lp.rightMargin = dp(8);
        return lp;
    }

    private Button roundIconButton(String icon, int bgColor, int strokeColor, int fgColor) {
        Button b = new Button(this);
        b.setText(icon);
        b.setTextSize(19);
        b.setTextColor(fgColor);
        b.setAllCaps(false);
        b.setPadding(0, 0, 0, 0);
        android.graphics.drawable.GradientDrawable shape =
                new android.graphics.drawable.GradientDrawable();
        shape.setShape(android.graphics.drawable.GradientDrawable.OVAL);
        shape.setColor(bgColor);
        shape.setStroke(dp(1), strokeColor);
        b.setBackground(shape);
        b.setElevation(dp(3));
        return b;
    }

    private LinearLayout iconTile(
            String icon, String label, int bgColor, int strokeColor, int fgColor,
            android.view.View.OnClickListener listener) {
        LinearLayout tile = new LinearLayout(this);
        tile.setOrientation(LinearLayout.VERTICAL);
        tile.setGravity(Gravity.CENTER);
        tile.setPadding(dp(12), dp(14), dp(12), dp(14));
        android.graphics.drawable.GradientDrawable shape =
                new android.graphics.drawable.GradientDrawable();
        shape.setColor(bgColor);
        shape.setCornerRadius(dp(22));
        shape.setStroke(dp(1), strokeColor);
        tile.setBackground(shape);
        tile.setElevation(dp(4));
        tile.setClickable(true);
        tile.setFocusable(true);
        tile.setOnClickListener(listener);

        TextView iconView = new TextView(this);
        iconView.setText(icon);
        iconView.setTextSize(30);
        iconView.setGravity(Gravity.CENTER);
        tile.addView(iconView);

        TextView labelView = new TextView(this);
        labelView.setText(label);
        labelView.setTextSize(14);
        labelView.setTypeface(null, android.graphics.Typeface.BOLD);
        labelView.setTextColor(fgColor);
        labelView.setGravity(Gravity.CENTER);
        labelView.setPadding(0, dp(6), 0, 0);
        tile.addView(labelView);
        return tile;
    }

    private LinearLayout miniIconTile(
            String icon, String label, int bgColor, int strokeColor, int fgColor,
            android.view.View.OnClickListener listener) {
        LinearLayout tile = new LinearLayout(this);
        tile.setOrientation(LinearLayout.VERTICAL);
        tile.setGravity(Gravity.CENTER);
        tile.setPadding(dp(6), dp(8), dp(6), dp(8));
        android.graphics.drawable.GradientDrawable shape =
                new android.graphics.drawable.GradientDrawable();
        shape.setColor(bgColor);
        shape.setCornerRadius(dp(16));
        shape.setStroke(dp(1), strokeColor);
        tile.setBackground(shape);
        tile.setElevation(dp(2));
        tile.setClickable(true);
        tile.setFocusable(true);
        tile.setOnClickListener(listener);

        TextView iconView = new TextView(this);
        iconView.setText(icon);
        iconView.setTextSize(20);
        iconView.setGravity(Gravity.CENTER);
        tile.addView(iconView);

        TextView labelView = new TextView(this);
        labelView.setText(label);
        labelView.setTextSize(11);
        labelView.setTypeface(null, android.graphics.Typeface.BOLD);
        labelView.setTextColor(fgColor);
        labelView.setGravity(Gravity.CENTER);
        labelView.setPadding(0, dp(3), 0, 0);
        tile.addView(labelView);
        return tile;
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private LinearLayout card(int color) {
        LinearLayout card = new LinearLayout(this);
        card.setOrientation(LinearLayout.VERTICAL);
        card.setPadding(dp(20), dp(16), dp(20), dp(16));
        android.graphics.drawable.GradientDrawable bg = new android.graphics.drawable.GradientDrawable();
        bg.setColor(color);
        bg.setCornerRadius(22f);
        card.setBackground(bg);
        card.setElevation(dp(2));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(
                -1, -2);
        lp.bottomMargin = dp(10);
        card.setLayoutParams(lp);
        return card;
    }

    private Button actionButton(String label, int background, int foreground) {
        Button b = new Button(this);
        b.setText(label);
        b.setTextSize(14);
        b.setTextColor(foreground);
        b.setAllCaps(false);
        b.setGravity(Gravity.CENTER_VERTICAL);
        b.setPadding(dp(18), dp(4), dp(18), dp(4));
        android.graphics.drawable.GradientDrawable bg =
                new android.graphics.drawable.GradientDrawable();
        bg.setColor(background);
        bg.setCornerRadius(20f);
        b.setBackground(bg);
        b.setElevation(dp(1));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, dp(56));
        lp.bottomMargin = dp(8);
        b.setLayoutParams(lp);
        return b;
    }

    private Button compactButton(String label) {
        Button b = actionButton(label,
                android.graphics.Color.parseColor("#182A42"),
                android.graphics.Color.parseColor("#DCE9F8"));
        b.setTextSize(13);
        b.setBackgroundTintList(null);
        return b;
    }

    private void addGap(LinearLayout root, int height) {
        android.view.View gap = new android.view.View(this);
        root.addView(gap, new LinearLayout.LayoutParams(1, dp(height)));
    }

    private boolean hasBluetoothPermission() {
        return Build.VERSION.SDK_INT < 31
                || checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT)
                == PackageManager.PERMISSION_GRANTED;
    }

    @android.annotation.SuppressLint("MissingPermission")
    private void openSensorControlPanel() {
        MultiDeviceManager localPeers = peers;
        List<DeviceSession> snapshot = localPeers == null ? Collections.emptyList() : localPeers.sessions();
        if (snapshot.isEmpty()) {
            updateStatus("Connect a peer first.");
            return;
        }

        DeviceSession session = snapshot.get(0);
        ReliableCommandClient client = commandClients.get(session.address());
        if (client == null) {
            attachCommandClient(session);
            client = commandClients.get(session.address());
        }
        if (client == null) {
            updateStatus("Sensor control channel is unavailable.");
            return;
        }

        final ReliableCommandClient active = client;
        active.execute(
                session.nextSequence(),
                "sensor.control",
                "list",
                null
        ).whenComplete((frame, error) -> runOnUiThread(() -> {
            if (isFinishing() || isDestroyed()) return;
            if (error != null) {
                updateStatus("Sensor inventory failed: " + safeError(error));
                return;
            }
            if (Protocol.ERROR.equals(frame.type)) {
                updateStatus("Sensor access denied: " + frame.payload.optString("message", "ERROR"));
                return;
            }
            try {
                JSONObject result = frame.payload.optJSONObject("result");
                if (result == null) result = frame.payload;
                JSONArray sensors = result.optJSONArray("sensors");
                if (sensors == null) throw new IllegalStateException("No sensor inventory");

                LinearLayout content = new LinearLayout(this);
                content.setOrientation(LinearLayout.VERTICAL);
                content.setPadding(dp(16), dp(8), dp(16), dp(8));

                TextView summary = new TextView(this);
                summary.setText(
                        sensors.length() + " sensors  •  "
                                + result.optInt("activeCount", 0) + " active");
                summary.setTextSize(14);
                summary.setTextColor(android.graphics.Color.parseColor("#DCE9F8"));
                summary.setPadding(dp(2), dp(2), dp(2), dp(10));
                content.addView(summary);

                LinearLayout primary = new LinearLayout(this);
                primary.setOrientation(LinearLayout.HORIZONTAL);

                Button optimize = compactButton("AUTO\nMAX");
                optimize.setTextSize(12);
                optimize.setOnClickListener(v ->
                        configureAllSensorsForPerformance(session, active));
                primary.addView(optimize, new LinearLayout.LayoutParams(0, dp(56), 1f));

                Button live = compactButton("LIVE\nSTATE");
                live.setTextSize(12);
                live.setOnClickListener(v ->
                        requestSensorSnapshot(session, active));
                LinearLayout.LayoutParams liveLp = new LinearLayout.LayoutParams(0, dp(56), 1f);
                liveLp.leftMargin = dp(6);
                primary.addView(live, liveLp);

                Button fusion = compactButton("IMU\nFUSION");
                fusion.setTextSize(12);
                fusion.setOnClickListener(v ->
                        requestSensorFusion(session, active));
                LinearLayout.LayoutParams fusionLp = new LinearLayout.LayoutParams(0, dp(56), 1f);
                fusionLp.leftMargin = dp(6);
                primary.addView(fusion, fusionLp);

                content.addView(primary);

                Button stop = compactButton("STOP ALL SENSOR STREAMS");
                stop.setOnClickListener(v -> stopAllRemoteSensors(session, active));
                content.addView(stop);

                TextView matrixLabel = new TextView(this);
                matrixLabel.setText("SENSOR MATRIX");
                matrixLabel.setTextSize(11);
                matrixLabel.setTypeface(null, android.graphics.Typeface.BOLD);
                matrixLabel.setTextColor(android.graphics.Color.parseColor("#55D6FF"));
                matrixLabel.setPadding(dp(2), dp(12), dp(2), dp(6));
                content.addView(matrixLabel);

                android.widget.ScrollView listScroll = new android.widget.ScrollView(this);
                LinearLayout list = new LinearLayout(this);
                list.setOrientation(LinearLayout.VERTICAL);

                for (int i = 0; i < sensors.length(); i++) {
                    JSONObject sensor = sensors.getJSONObject(i);
                    int handle = sensor.getInt("handle");
                    String name = sensor.optString("name", "Sensor");
                    int type = sensor.optInt("type", -1);
                    int minDelay = sensor.optInt("minDelayUs", 0);
                    double maxHz = minDelay > 0 ? 1_000_000.0 / minDelay : 0.0;
                    boolean streamable = sensor.optBoolean("streamable", false);

                    LinearLayout row = new LinearLayout(this);
                    row.setOrientation(LinearLayout.HORIZONTAL);
                    row.setGravity(Gravity.CENTER_VERTICAL);
                    row.setPadding(dp(4), dp(8), dp(4), dp(8));

                    TextView label = new TextView(this);
                    String detail = "type " + type
                            + "  •  " + (minDelay > 0
                            ? String.format(java.util.Locale.US, "%.0f Hz max-request", maxHz)
                            : "event driven")
                            + "  •  " + (streamable ? "streamable" : "trigger/event");
                    label.setText(name + "\n" + detail);
                    label.setTextSize(12.5f);
                    label.setTextColor(android.graphics.Color.parseColor("#DCE9F8"));
                    label.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));

                    Button tune = compactButton(streamable ? "TUNE" : "TRIGGER");
                    tune.setTextSize(11);
                    if (streamable) {
                        tune.setOnClickListener(v ->
                                configureRemoteSensor(session, active, handle, name, minDelay));
                    } else {
                        tune.setOnClickListener(v ->
                                triggerRemoteSensor(session, active, handle, name));
                    }

                    row.addView(label);
                    row.addView(tune);
                    list.addView(row);
                }

                listScroll.addView(list);
                content.addView(listScroll, new LinearLayout.LayoutParams(-1, dp(240)));

                new android.app.AlertDialog.Builder(this)
                        .setTitle("Hardware & Sensor Control")
                        .setView(content)
                        .setNegativeButton("Close", null)
                        .show();

                updateStatus("Sensor control ready for " + sensors.length()
                        + " sensors on " + safeName(session) + ".");
            } catch (Exception parseError) {
                updateStatus("Sensor panel error: " + safeError(parseError));
            }
        }));
    }

    private void configureAllSensorsForPerformance(
            DeviceSession session,
            ReliableCommandClient client) {
        client.execute(session.nextSequence(), "sensor.control", "optimize", null)
                .whenComplete((frame, error) -> runOnUiThread(() -> {
                    if (isFinishing() || isDestroyed()) return;
                    if (error != null) {
                        updateStatus("Sensor optimization failed: " + safeError(error));
                        return;
                    }
                    if (Protocol.ERROR.equals(frame.type)) {
                        updateStatus("Sensor error: " + frame.payload.optString("message", "ERROR"));
                        return;
                    }
                    JSONObject result = frame.payload.optJSONObject("result");
                    if (result == null) result = frame.payload;
                    updateStatus("MAX PERFORMANCE • " + result.optInt("requested", 0)
                            + " active • " + result.optInt("skipped", 0) + " skipped");
                }));
    }

    private void triggerRemoteSensor(
            DeviceSession session,
            ReliableCommandClient client,
            int handle,
            String name) {
        try {
            JSONObject payload = new JSONObject().put("handle", handle);
            client.execute(session.nextSequence(), "sensor.control", "trigger", payload)
                    .whenComplete((frame, error) -> runOnUiThread(() -> {
                        if (isFinishing() || isDestroyed()) return;
                        if (error != null) {
                            updateStatus("Trigger failed: " + safeError(error));
                        } else if (Protocol.ERROR.equals(frame.type)) {
                            updateStatus("Trigger denied: " + frame.payload.optString("message", "ERROR"));
                        } else {
                            updateStatus("Trigger armed for " + name + ".");
                        }
                    }));
        } catch (org.json.JSONException error) {
            updateStatus("Could not prepare trigger: " + safeError(error));
        }
    }

    private void configureRemoteSensor(
            DeviceSession session,
            ReliableCommandClient client,
            int handle,
            String name,
            int minDelayUs) {
        if (isFinishing() || isDestroyed()) return;
        final android.widget.LinearLayout editor = new android.widget.LinearLayout(this);
        editor.setOrientation(LinearLayout.VERTICAL);
        editor.setPadding(dp(12), dp(6), dp(12), 0);

        final android.widget.EditText rateInput = new android.widget.EditText(this);
        rateInput.setInputType(
                android.text.InputType.TYPE_CLASS_NUMBER
                        | android.text.InputType.TYPE_NUMBER_FLAG_DECIMAL);
        rateInput.setHint("Sampling rate in Hz");
        if (minDelayUs > 0) {
            rateInput.setText(String.format(java.util.Locale.US, "%.0f", 1_000_000.0 / minDelayUs));
            rateInput.setSelection(rateInput.length());
        }
        editor.addView(rateInput);

        final android.widget.EditText latencyInput = new android.widget.EditText(this);
        latencyInput.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);
        latencyInput.setHint("Batching latency (ms), 0 = immediate");
        latencyInput.setText("0");
        editor.addView(latencyInput);

        new android.app.AlertDialog.Builder(this)
                .setTitle("Tune • " + name)
                .setView(editor)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Apply", (dialog, which) -> {
                    try {
                        double hz = Double.parseDouble(rateInput.getText().toString().trim());
                        long latencyMs = Long.parseLong(latencyInput.getText().toString().trim());
                        if (!(hz > 0) || hz > 10000) {
                            throw new IllegalArgumentException("Rate must be 0 < Hz <= 10000");
                        }
                        if (latencyMs < 0 || latencyMs > 60000) {
                            throw new IllegalArgumentException("Latency must be 0..60000 ms");
                        }

                        int requestedPeriodUs = (int) Math.max(1L, Math.round(1_000_000.0 / hz));
                        int maxLatencyUs = (int) Math.min(Integer.MAX_VALUE, latencyMs * 1000L);

                        JSONObject payload = new JSONObject()
                                .put("handle", handle)
                                .put("periodUs", requestedPeriodUs)
                                .put("maxReportLatencyUs", maxLatencyUs);

                        client.execute(session.nextSequence(), "sensor.control", "configure", payload)
                                .whenComplete((frame, error) -> runOnUiThread(() -> {
                                    if (isFinishing() || isDestroyed()) return;
                                    if (error != null) {
                                        updateStatus("Sensor tuning failed: " + safeError(error));
                                        return;
                                    }
                                    if (Protocol.ERROR.equals(frame.type)) {
                                        updateStatus("Tune rejected: " + frame.payload.optString("message", "ERROR"));
                                        return;
                                    }
                                    JSONObject result = frame.payload.optJSONObject("result");
                                    if (result == null) result = frame.payload;
                                    updateStatus("Configured " + name + " • "
                                            + result.optDouble("effectiveRateHz", hz) + " Hz");
                                }));
                    } catch (Exception error) {
                        updateStatus("Invalid sensor settings: " + safeError(error));
                    }
                })
                .show();
    }

    private void requestSensorSnapshot(
            DeviceSession session,
            ReliableCommandClient client) {
        client.execute(session.nextSequence(), "sensor.control", "snapshot", null)
                .whenComplete((frame, error) -> runOnUiThread(() -> {
                    if (isFinishing() || isDestroyed()) return;
                    if (error != null) {
                        updateStatus("Sensor snapshot failed: " + safeError(error));
                        return;
                    }
                    if (Protocol.ERROR.equals(frame.type)) {
                        updateStatus("Snapshot error: " + frame.payload.optString("message", "ERROR"));
                        return;
                    }
                    JSONObject result = frame.payload.optJSONObject("result");
                    if (result == null) result = frame.payload;
                    updateStatus("LIVE STATE • " + result.optInt("count", 0)
                            + " samples • " + result.optInt("activeCount", 0) + " active");
                }));
    }

    private void requestSensorFusion(
            DeviceSession session,
            ReliableCommandClient client) {
        client.execute(session.nextSequence(), "sensor.control", "fusion", null)
                .whenComplete((frame, error) -> runOnUiThread(() -> {
                    if (isFinishing() || isDestroyed()) return;
                    if (error != null) {
                        updateStatus("IMU fusion unavailable: " + safeError(error));
                        return;
                    }
                    if (Protocol.ERROR.equals(frame.type)) {
                        updateStatus("Fusion error: " + frame.payload.optString("message", "ERROR"));
                        return;
                    }
                    JSONObject result = frame.payload.optJSONObject("result");
                    if (result == null) result = frame.payload;
                    if (!result.optBoolean("available", false)) {
                        updateStatus("IMU fusion waiting for accelerometer/gyro samples.");
                        return;
                    }
                    updateStatus(String.format(
                            java.util.Locale.US,
                            "IMU FUSION • roll %.1f° • pitch %.1f° • yaw %.1f°",
                            result.optDouble("rollDeg", 0.0),
                            result.optDouble("pitchDeg", 0.0),
                            result.optDouble("yawDeg", 0.0)));
                }));
    }

    private void stopAllRemoteSensors(
            DeviceSession session,
            ReliableCommandClient client) {
        client.execute(session.nextSequence(), "sensor.control", "stop", null)
                .whenComplete((frame, error) -> runOnUiThread(() -> {
                    if (isFinishing() || isDestroyed()) return;
                    if (error != null) {
                        updateStatus("Could not stop sensor streams: " + safeError(error));
                    } else if (Protocol.ERROR.equals(frame.type)) {
                        updateStatus("Stop rejected: " + frame.payload.optString("message", "ERROR"));
                    } else {
                        updateStatus("All remote sensor streams stopped.");
                    }
                }));
    }

    private void makeDiscoverable() {
        if (Build.VERSION.SDK_INT >= 31
                && checkSelfPermission(Manifest.permission.BLUETOOTH_ADVERTISE)
                    != PackageManager.PERMISSION_GRANTED) {
            requestAllSetupPermissions();
            return;
        }
        try {
            Intent intent = new Intent(BluetoothAdapter.ACTION_REQUEST_DISCOVERABLE);
            intent.putExtra(BluetoothAdapter.EXTRA_DISCOVERABLE_DURATION, 300);
            startActivity(intent);
            if (service != null) service.ensureReceiverListening();
            updateStatus("Making device visible for 5 min…");
        } catch (SecurityException error) {
            updateStatus("Bluetooth advertise permission required.");
        } catch (Exception error) {
            updateStatus("Discoverable failed: " + safeError(error));
        }
    }

    @android.annotation.SuppressLint("MissingPermission")
    private void inspectBluetooth() {
        inspectBluetooth(true);
    }

    @android.annotation.SuppressLint("MissingPermission")
    private void inspectBluetooth(boolean scanNearby) {
        if (!hasBluetoothPermission()) {
            requestAllSetupPermissions();
            return;
        }

        BluetoothAdapter adapter = BluetoothAdapter.getDefaultAdapter();
        if (adapter == null) {
            updateStatus("Bluetooth unavailable");
            return;
        }
        if (!adapter.isEnabled()) {
            updateStatus("Enable Bluetooth");
            try {
                startActivity(new Intent(BluetoothAdapter.ACTION_REQUEST_ENABLE));
            } catch (Exception error) {
                updateStatus("Could not open Bluetooth prompt: " + safeError(error));
            }
            return;
        }

        devices.clear();
        try {
            java.util.Set<BluetoothDevice> bonded = adapter.getBondedDevices();
            if (bonded != null) devices.addAll(bonded);
        } catch (Exception error) {
            updateStatus("Paired read failed: " + safeError(error));
            return;
        }

        if (!serviceBound) ensureConnectionService();

        boolean connectedPaired = false;
        MultiDeviceManager localPeers = peers;
        if (!devices.isEmpty() && localPeers != null && ControllerAccessGate.isControllerUnlocked(this)) {
            localPeers.connectAll(devices);
            connectedPaired = true;
        }

        if (scanNearby) {
            startNearbyDiscovery(adapter);
            if (connectedPaired) {
                updateStatus("Connecting " + devices.size() + " paired & scanning nearby…");
            }
        } else if (connectedPaired) {
            updateStatus("Connecting " + devices.size() + " paired device(s)…");
        } else if (!devices.isEmpty()) {
            updateStatus("Found " + devices.size() + " paired device(s)");
        } else {
            updateStatus("No paired devices yet. Tap Scan to search nearby.");
        }
        refreshHiveDevices();
    }

    @android.annotation.SuppressLint("MissingPermission")
    private void startNearbyDiscovery(BluetoothAdapter adapter) {
        if (Build.VERSION.SDK_INT >= 31
                && checkSelfPermission(Manifest.permission.BLUETOOTH_SCAN)
                    != PackageManager.PERMISSION_GRANTED) {
            requestAllSetupPermissions();
            return;
        }
        if (Build.VERSION.SDK_INT < 31
                && checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION)
                    != PackageManager.PERMISSION_GRANTED) {
            requestAllSetupPermissions();
            return;
        }
        ensureDiscoveryReceiver();
        nearbyDevices.clear();
        try {
            if (adapter.isDiscovering()) adapter.cancelDiscovery();
            boolean started = adapter.startDiscovery();
            updateStatus(started ? "Searching nearby Bluetooth devices…" : "Discovery unavailable");
        } catch (Exception error) {
            updateStatus("Discovery failed: " + safeError(error));
        }
        refreshHiveDevices();
    }

    private BluetoothDevice extractBluetoothDevice(Intent intent) {
        if (Build.VERSION.SDK_INT >= 33) {
            return intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE, BluetoothDevice.class);
        }
        return intent.getParcelableExtra(BluetoothDevice.EXTRA_DEVICE);
    }

    @android.annotation.SuppressLint("MissingPermission")
    private void ensureDiscoveryReceiver() {
        if (discoveryRegistered) return;
        discoveryReceiver = new android.content.BroadcastReceiver() {
            @Override public void onReceive(android.content.Context ctx, Intent intent) {
                if (destroyed || isFinishing() || isDestroyed() || intent == null) return;
                String action = intent.getAction();
                BluetoothDevice found = extractBluetoothDevice(intent);
                if (found == null || found.getAddress() == null) return;
                if (BluetoothDevice.ACTION_BOND_STATE_CHANGED.equals(action)) {
                    int bondState = intent.getIntExtra(
                            BluetoothDevice.EXTRA_BOND_STATE, BluetoothDevice.BOND_NONE);
                    if (bondState == BluetoothDevice.BOND_BONDED) {
                        nearbyDevices.removeIf(d -> found.getAddress().equals(d.getAddress()));
                        boolean alreadyListed = false;
                        for (BluetoothDevice existing : devices) {
                            if (found.getAddress().equals(existing.getAddress())) {
                                alreadyListed = true;
                                break;
                            }
                        }
                        if (!alreadyListed) devices.add(found);
                        MultiDeviceManager localPeers = peers;
                        if (localPeers != null && ControllerAccessGate.isControllerUnlocked(MainActivity.this)) {
                            try {
                                localPeers.connect(found);
                            } catch (Exception ignored) {}
                        }
                        runOnUiThread(() -> {
                            if (destroyed || isFinishing() || isDestroyed()) return;
                            updateStatus("Paired with " + safeName(found) + " • Connecting…");
                            refreshHiveDevices();
                        });
                    }
                    return;
                }
                if (!BluetoothDevice.ACTION_FOUND.equals(action)) return;
                MultiDeviceManager localPeers = peers;
                if (localPeers != null && localPeers.session(found.getAddress()) != null) return;
                for (BluetoothDevice bonded : devices) {
                    if (found.getAddress().equals(bonded.getAddress())) return;
                }
                for (BluetoothDevice existing : nearbyDevices) {
                    if (found.getAddress().equals(existing.getAddress())) return;
                }
                nearbyDevices.add(found);
                runOnUiThread(() -> {
                    if (destroyed || isFinishing() || isDestroyed()) return;
                    updateStatus("Found nearby: " + safeName(found));
                    refreshHiveDevices();
                });
            }
        };
        android.content.IntentFilter filter = new android.content.IntentFilter();
        filter.addAction(BluetoothDevice.ACTION_FOUND);
        filter.addAction(BluetoothDevice.ACTION_BOND_STATE_CHANGED);
        try {
            if (Build.VERSION.SDK_INT >= 33) {
                registerReceiver(discoveryReceiver, filter, RECEIVER_EXPORTED);
            } else {
                registerReceiver(discoveryReceiver, filter);
            }
            discoveryRegistered = true;
        } catch (RuntimeException error) {
            discoveryRegistered = false;
            updateStatus("Discovery receiver error: " + safeError(error));
        }
    }

    @android.annotation.SuppressLint("MissingPermission")
    private void cancelActiveDiscovery() {
        try {
            BluetoothAdapter adapter = BluetoothAdapter.getDefaultAdapter();
            boolean canScan = Build.VERSION.SDK_INT < 31
                    || checkSelfPermission(Manifest.permission.BLUETOOTH_SCAN)
                        == PackageManager.PERMISSION_GRANTED;
            if (adapter != null && canScan && adapter.isDiscovering()) {
                adapter.cancelDiscovery();
            }
        } catch (Exception ignored) {}
    }

    private void stopDiscoveryReceiver() {
        cancelActiveDiscovery();
        if (discoveryRegistered && discoveryReceiver != null) {
            try { unregisterReceiver(discoveryReceiver); } catch (Exception ignored) {}
            discoveryRegistered = false;
        }
    }

    private void connectAll() {
        if (!hasBluetoothPermission()) {
            status.setText("Bluetooth permission is required.");
            return;
        }
        if (devices.isEmpty()) {
            inspectBluetooth(true);
            return;
        }
        MultiDeviceManager localPeers = peers;
        if (localPeers == null) {
            status.setText("Connection service is still starting.");
            return;
        }

        try {
            localPeers.connectAll(devices);
            updateStatus("Connection attempts started for up to "
                    + MultiDeviceManager.MAX_CLASSIC_PEERS + " peers.");
        } catch (Exception e) {
            status.setText("Could not start multi-device connection: " + safeError(e));
        }
    }

    private void pingAll() {
        MultiDeviceManager localPeers = peers;
        List<DeviceSession> snapshot = localPeers == null ? Collections.emptyList() : localPeers.sessions();
        if (snapshot.isEmpty()) {
            status.setText("No connected peers.");
            return;
        }

        updateStatus("Sending PING to " + snapshot.size() + " peer(s)…");
        Thread t = new Thread(() -> {
            int sent = 0;
            String lastErr = null;
            for (DeviceSession session : snapshot) {
                if (!session.authenticated) continue;
                try {
                    long t0 = System.nanoTime();
                    session.lastPingSentNs = t0;
                    session.sendSequenced(
                            Protocol.VERSION,
                            Protocol.PING,
                            System.currentTimeMillis(),
                            new JSONObject().put("t0", t0));
                    sent++;
                } catch (Exception e) {
                    lastErr = safeError(e);
                }
            }
            final int finalSent = sent;
            final String finalErr = lastErr;
            runOnUiThread(() -> {
                if (destroyed || isFinishing() || isDestroyed()) return;
                if (finalSent == 0 && finalErr != null) {
                    updateStatus("Ping failed: " + finalErr);
                } else if (finalErr != null) {
                    updateStatus("PING sent to " + finalSent + " peer(s) (error: " + finalErr + ").");
                } else {
                    updateStatus("PING sent to " + finalSent + " authenticated peer(s).");
                }
            });
        }, "hive-ping-all");
        t.setDaemon(true);
        t.start();
    }

    private void queryAllDeviceState() {
        MultiDeviceManager localPeers = peers;
        List<DeviceSession> snapshot = localPeers == null ? Collections.emptyList() : localPeers.sessions();
        if (snapshot.isEmpty()) {
            status.setText("No connected peers.");
            return;
        }

        final Map<String, String> replies = Collections.synchronizedMap(new LinkedHashMap<>());
        final int expected = snapshot.size();
        for (DeviceSession session : snapshot) {
            ReliableCommandClient client = commandClients.get(session.address());
            if (client == null) {
                attachCommandClient(session);
                client = commandClients.get(session.address());
            }
            if (client == null) {
                replies.put(session.address(), safeName(session) + ": unavailable");
                continue;
            }

            client.execute(
                    session.nextSequence(),
                    "device.state",
                    "get",
                    null
            ).whenComplete((frame, error) -> runOnUiThread(() -> {
                if (destroyed || isFinishing() || isDestroyed()) return;
                String line;
                if (error != null) {
                    line = safeName(session) + ": failed (" + safeError(error) + ")";
                } else if (Protocol.ERROR.equals(frame.type)) {
                    line = safeName(session) + ": " + frame.payload.optString("message", "ERROR");
                } else {
                    JSONObject res = frame.payload.optJSONObject("result");
                    if (res == null) res = frame.payload;
                    line = safeName(session)
                            + " • " + res.optInt("batteryPercent", -1) + "%"
                            + (res.optBoolean("charging", false) ? " ⚡" : "")
                            + " • API " + res.optInt("androidApi", 0);
                }
                replies.put(session.address(), line);
                StringBuilder sb = new StringBuilder();
                synchronized (replies) {
                    for (String r : replies.values()) {
                        if (sb.length() > 0) sb.append('\n');
                        sb.append(r);
                    }
                }
                if (expected > 1 && replies.size() < expected) {
                    sb.append("\n(").append(replies.size()).append('/').append(expected).append(")");
                }
                updateStatus(sb.toString());
            }));
        }
    }

    private void launchAppOnFirstPeer() {
        MultiDeviceManager localPeers = peers;
        List<DeviceSession> initial = localPeers == null ? Collections.emptyList() : localPeers.sessions();
        if (initial.isEmpty()) {
            status.setText("Connect a peer first.");
            return;
        }

        final android.widget.EditText input = new android.widget.EditText(this);
        input.setHint("package.name");
        input.setSingleLine(true);

        new android.app.AlertDialog.Builder(this)
                .setTitle("Launch package on first peer")
                .setMessage("The remote peer must have explicitly authorized this phone.")
                .setView(input)
                .setNegativeButton("Cancel", null)
                .setPositiveButton("Launch", (dialog, which) -> {
                    MultiDeviceManager currentPeers = peers;
                    List<DeviceSession> snapshot = currentPeers == null
                            ? Collections.emptyList() : currentPeers.sessions();
                    if (snapshot.isEmpty()) {
                        updateStatus("No connected peers.");
                        return;
                    }
                    DeviceSession session = snapshot.get(0);
                    ReliableCommandClient client = commandClients.get(session.address());
                    if (client == null) {
                        attachCommandClient(session);
                        client = commandClients.get(session.address());
                    }
                    if (client == null) return;

                    try {
                        JSONObject payload = new JSONObject()
                                .put("packageName", input.getText().toString().trim());
                        client.execute(
                                session.nextSequence(),
                                "app.control",
                                "launch",
                                payload
                        ).whenComplete((frame, error) -> runOnUiThread(() -> {
                            if (destroyed || isFinishing() || isDestroyed()) return;
                            if (error != null) {
                                updateStatus("Launch failed: " + safeError(error));
                            } else {
                                updateStatus("Remote launch result: "
                                        + frame.payload.toString());
                            }
                        }));
                    } catch (Exception error) {
                        updateStatus("Invalid launch request: " + safeError(error));
                    }
                })
                .show();
    }

    private void openDeviceAdminEnrollment() {
        try {
            Intent intent = new Intent(
                    android.app.admin.DevicePolicyManager.ACTION_ADD_DEVICE_ADMIN);
            intent.putExtra(
                    android.app.admin.DevicePolicyManager.EXTRA_DEVICE_ADMIN,
                    new ComponentName(
                            this,
                            com.jeevesh415.blutoothconnector.admin.BlutoothDeviceAdminReceiver.class));
            intent.putExtra(
                    android.app.admin.DevicePolicyManager.EXTRA_ADD_EXPLANATION,
                    "Enables explicitly authorized peers to use device-admin operations supported by Android.");
            startActivity(intent);
        } catch (Exception error) {
            updateStatus("Device-admin enrollment unavailable: " + safeError(error));
        }
    }

    private void chooseFile() {
        if (peers == null || peers.sessions().isEmpty()) {
            status.setText("Connect at least one peer first.");
            return;
        }
        requestLocalNetworkThenChooseFile();
    }

    private void startWifiDirect() {
        List<String> required = PermissionsPrefs.PermissionPlan.nearbyWifiPermissions(Build.VERSION.SDK_INT);
        ArrayList<String> missing = new ArrayList<>();
        for (String perm : required) {
            if (checkSelfPermission(perm) != PackageManager.PERMISSION_GRANTED) {
                missing.add(perm);
            }
        }

        if (!missing.isEmpty()) {
            pendingWifiDirectStart = true;
            requestPermissions(
                    missing.toArray(new String[0]),
                    REQUEST_WIFI_DIRECT);
            return;
        }

        ConnectionService localService = service;
        if (localService == null) {
            pendingWifiDirectStart = true;
            ensureConnectionService();
            status.setText(
                    "Connection service is starting; Wi-Fi Direct will start when ready.");
            return;
        }

        if (localService.wifiDirect() != null) {
            List<android.net.wifi.p2p.WifiP2pDevice> found = localService.wifiDirect().peers();
            if (!found.isEmpty() && !isFinishing() && !isDestroyed()) {
                String[] labels = new String[found.size()];
                for (int i = 0; i < found.size(); i++) {
                    labels[i] = safeWifiName(found.get(i)) + "  (" + found.get(i).deviceAddress + ")";
                }
                new android.app.AlertDialog.Builder(this)
                        .setTitle("Wi-Fi Direct Peers")
                        .setItems(labels, (d, which) -> {
                            android.net.wifi.p2p.WifiP2pDevice target = found.get(which);
                            try {
                                localService.wifiDirect().connect(target.deviceAddress);
                                updateStatus("Connecting Wi-Fi Direct: " + safeWifiName(target));
                            } catch (Exception err) {
                                updateStatus("Wi-Fi Direct connect failed: " + safeError(err));
                            }
                        })
                        .setNeutralButton("Rescan", (d, w) -> reportWifiDirectStart(localService))
                        .setNegativeButton("Close", null)
                        .show();
                return;
            }
        }

        reportWifiDirectStart(localService);
    }

    private void startWifiAware() {
        if (Build.VERSION.SDK_INT < 31) {
            status.setText("Secure Wi-Fi Aware transport requires Android 12 or newer.");
            return;
        }

        if (!WifiAwarePathManager.isSupported(this)) {
            status.setText("This device does not currently expose Wi-Fi Aware.");
            return;
        }

        List<String> required = PermissionsPrefs.PermissionPlan.nearbyWifiPermissions(Build.VERSION.SDK_INT);
        ArrayList<String> missing = new ArrayList<>();
        for (String perm : required) {
            if (checkSelfPermission(perm) != PackageManager.PERMISSION_GRANTED) {
                missing.add(perm);
            }
        }

        if (!missing.isEmpty()) {
            pendingWifiAwareStart = true;
            requestPermissions(
                    missing.toArray(new String[0]),
                    REQUEST_WIFI_AWARE);
            return;
        }

        ConnectionService localService = service;
        if (localService == null) {
            pendingWifiAwareStart = true;
            ensureConnectionService();
            status.setText(
                    "Connection service is starting; Wi-Fi Aware will start when ready.");
            return;
        }

        try {
            localService.startWifiAware();
            updateStatus(
                    "Wi-Fi Aware transport starting. Both devices must run the app.");
        } catch (Exception error) {
            status.setText(
                    "Wi-Fi Aware could not start: " + safeError(error));
        }
    }

    private void connectFirstWifiDirectPeer() {
        ConnectionService localService = service;
        if (localService == null || localService.wifiDirect() == null) {
            status.setText(
                    "Start Wi-Fi Direct discovery first.");
            return;
        }

        java.util.List<android.net.wifi.p2p.WifiP2pDevice> candidates =
                localService.wifiDirect().peers();
        if (candidates.isEmpty()) {
            status.setText(
                    "No Wi-Fi Direct app peers discovered yet.");
            return;
        }

        android.net.wifi.p2p.WifiP2pDevice device = candidates.get(0);
        localService.wifiDirect().connect(device.deviceAddress);
        updateStatus(
                "Connecting Wi-Fi Direct: " + safeWifiName(device));
    }

    private static String safeWifiName(
            android.net.wifi.p2p.WifiP2pDevice device) {
        if (device == null) return "unknown";
        return device.deviceName == null
                ? "unknown"
                : device.deviceName;
    }

    private void startScreenStream() {
        MultiDeviceManager localPeers = peers;
        List<DeviceSession> snapshot = localPeers == null ? Collections.emptyList() : localPeers.sessions();
        if (service == null || snapshot.isEmpty()) {
            status.setText("Connect at least one peer first.");
            return;
        }
        DeviceSession first = snapshot.get(0);
        pendingStreamPeer = first.address();

        ArrayList<String> missing = new ArrayList<>();
        if (checkSelfPermission(Manifest.permission.RECORD_AUDIO)
                != PackageManager.PERMISSION_GRANTED) {
            missing.add(Manifest.permission.RECORD_AUDIO);
        }

        if (!missing.isEmpty()) {
            requestPermissions(
                    missing.toArray(new String[0]),
                    REQUEST_STREAM_PERMISSIONS);
            return;
        }
        requestScreenCapture();
    }

    private void requestScreenCapture() {
        android.media.projection.MediaProjectionManager manager =
                (android.media.projection.MediaProjectionManager)
                        getSystemService(MEDIA_PROJECTION_SERVICE);
        if (manager == null) {
            pendingStreamPeer = null;
            status.setText("MediaProjection is unavailable.");
            return;
        }
        try {
            startActivityForResult(
                    manager.createScreenCaptureIntent(),
                    REQUEST_SCREEN_CAPTURE);
            status.setText("Approve Android's screen-capture prompt.");
        } catch (Exception error) {
            pendingStreamPeer = null;
            status.setText("Screen capture prompt unavailable: " + safeError(error));
        }
    }

    private void openFilePicker() {
        Intent intent = new Intent(Intent.ACTION_OPEN_DOCUMENT);
        intent.addCategory(Intent.CATEGORY_OPENABLE);
        intent.setType("*/*");
        try {
            startActivityForResult(intent, REQUEST_FILE);
        } catch (Exception error) {
            status.setText("File picker unavailable: " + safeError(error));
        }
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQUEST_SCREEN_CAPTURE) {
            final String targetPeer = pendingStreamPeer;
            pendingStreamPeer = null;
            ConnectionService localService = service;
            if (resultCode != RESULT_OK || data == null || targetPeer == null || localService == null) {
                status.setText("Screen capture was not granted.");
                return;
            }
            try {
                localService.startScreenShare(targetPeer, resultCode, data);
                status.setText("Screen + microphone streaming started.");
            } catch (Exception error) {
                status.setText("Could not start stream: " + safeError(error));
            }
            return;
        }

        if (requestCode != REQUEST_FILE || resultCode != RESULT_OK || data == null
                || data.getData() == null) {
            return;
        }

        final Uri uri = data.getData();
        updateStatus("Staging file…");
        Thread t = new Thread(() -> {
            File staged = null;
            try {
                staged = com.jeevesh415.blutoothconnector.transport.FileStaging.stage(
                        getContentResolver(), uri, getCacheDir());
                if (destroyed || isFinishing() || isDestroyed()) {
                    com.jeevesh415.blutoothconnector.transport.FileStaging.deleteStaged(staged);
                    return;
                }
                sendStagedFile(staged);
            } catch (Exception error) {
                if (staged != null) {
                    com.jeevesh415.blutoothconnector.transport.FileStaging.deleteStaged(staged);
                }
                runOnUiThread(() -> {
                    if (!destroyed && !isFinishing() && !isDestroyed()) {
                        updateStatus("Could not stage file: " + safeError(error));
                    }
                });
            }
        }, "hive-stage-file");
        t.setDaemon(true);
        t.start();
    }

    private void sendStagedFile(File file) {
        MultiDeviceManager localPeers = peers;
        List<DeviceSession> snapshot = localPeers == null ? Collections.emptyList() : localPeers.sessions();
        if (snapshot.isEmpty()) {
            com.jeevesh415.blutoothconnector.transport.FileStaging.deleteStaged(file);
            runOnUiThread(() -> {
                if (!destroyed && !isFinishing() && !isDestroyed()) {
                    updateStatus("No connected peers.");
                }
            });
            return;
        }
        final int total = snapshot.size();
        final AtomicInteger complete = new AtomicInteger(0);

        runOnUiThread(() -> {
            if (!destroyed && !isFinishing() && !isDestroyed()) {
                updateStatus("Sending " + file.getName() + " to " + total + " devices...");
            }
        });

        for (DeviceSession session : snapshot) {
            try {
                localPeers.transferFile(session.address(), file, new MultiDeviceManager.TransferListener() {
                    @Override public void onComplete(DeviceSession peer, long bytes) {
                        int done = complete.incrementAndGet();
                        if (done == total) {
                            com.jeevesh415.blutoothconnector.transport.FileStaging.deleteStaged(file);
                        }
                        runOnUiThread(() -> {
                            if (!destroyed && !isFinishing() && !isDestroyed()) {
                                updateStatus("Transfer complete: " + safeName(peer)
                                        + " (" + bytes + " bytes), " + done + "/" + total);
                            }
                        });
                    }

                    @Override public void onError(DeviceSession peer, Exception error) {
                        int done = complete.incrementAndGet();
                        if (done == total) {
                            com.jeevesh415.blutoothconnector.transport.FileStaging.deleteStaged(file);
                        }
                        runOnUiThread(() -> {
                            if (!destroyed && !isFinishing() && !isDestroyed()) {
                                updateStatus("Transfer failed: " + safeName(peer)
                                        + " - " + safeError(error) + " (" + done + "/" + total + ")");
                            }
                        });
                    }
                });
            } catch (Exception error) {
                int done = complete.incrementAndGet();
                if (done == total) file.delete();
                runOnUiThread(() -> {
                    if (!destroyed && !isFinishing() && !isDestroyed()) {
                        updateStatus("Transfer start failed: " + safeName(session)
                                + " - " + safeError(error));
                    }
                });
            }
        }
    }

    private void authorizeFirstPeer() {
        MultiDeviceManager localPeers = peers;
        List<DeviceSession> snapshot = localPeers == null ? Collections.emptyList() : localPeers.sessions();
        if (snapshot.isEmpty()) {
            status.setText("Connect a peer first.");
            return;
        }
        DeviceSession first = snapshot.get(0);
        try {
            RemoteControlAuthorization.authorize(this, first.address());
            if (service != null) service.refreshCapabilities();
            updateStatus("Remote control authorized for " + safeName(first) + ".");
        } catch (Exception error) {
            status.setText("Could not authorize peer: " + safeError(error));
        }
    }

    private void revokeFirstPeer() {
        MultiDeviceManager localPeers = peers;
        List<DeviceSession> snapshot = localPeers == null ? Collections.emptyList() : localPeers.sessions();
        if (snapshot.isEmpty()) {
            status.setText("Connect a peer first.");
            return;
        }
        DeviceSession first = snapshot.get(0);
        try {
            RemoteControlAuthorization.revoke(this, first.address());
            if (service != null) service.refreshCapabilities();
            updateStatus("Remote control revoked for " + safeName(first) + ".");
        } catch (Exception error) {
            status.setText("Could not revoke peer: " + safeError(error));
        }
    }

    private void attachCommandClient(DeviceSession session) {
        commandClients.computeIfAbsent(
                session.address(),
                ignored -> new ReliableCommandClient(
                        session::sendSequenced,
                        session.metrics::adaptiveTimeoutMs));
    }

    private int peerCount() {
        return peers == null ? 0 : peers.sessions().size();
    }

    private void closeCommandClients() {
        for (ReliableCommandClient client : commandClients.values()) client.close();
        commandClients.clear();
    }

    private void updateStatus(String value) {
        if (status != null) status.setText(value);
    }

    @Override protected void onResume() {
        super.onResume();
        if (service != null && hasBluetoothPermission()) {
            service.ensureReceiverListening();
        }
        refreshRoleUi();
        refreshReadiness();
        refreshHiveDevices();
    }

    private void refreshRoleUi() {
        if (roleBadge == null || accessCodeButton == null) return;
        boolean unlocked = ControllerAccessGate.isControllerUnlocked(this);
        boolean configured = ControllerAccessGate.isConfigured(this);
        if (unlocked) {
            roleBadge.setText("●  CONTROLLER");
            roleBadge.setTextColor(android.graphics.Color.parseColor("#34D399"));
            roleBadge.setBackground(HiveUi.rippleCard(
                    HiveUi.withAlpha(HiveUi.GREEN, 38),
                    dp(99),
                    HiveUi.withAlpha(HiveUi.GREEN, 130),
                    dp(1)));
            if (accessCodeIcon != null) {
                accessCodeIcon.setImageResource(R.drawable.ic_shield);
                accessCodeIcon.setImageTintList(
                        android.content.res.ColorStateList.valueOf(HiveUi.GREEN));
            }
        } else {
            roleBadge.setText(configured || com.jeevesh415.blutoothconnector.hive.HiveMembership.isEnrolled(this)
                    ? "●  NODE  •  TAP FOR CODE"
                    : "●  SET HIVE CODE");
            roleBadge.setTextColor(android.graphics.Color.parseColor("#FBBF24"));
            roleBadge.setBackground(HiveUi.rippleCard(
                    HiveUi.CARD_ELEVATED,
                    dp(99),
                    HiveUi.BORDER,
                    dp(1)));
            if (accessCodeIcon != null) {
                accessCodeIcon.setImageResource(R.drawable.ic_key);
                accessCodeIcon.setImageTintList(
                        android.content.res.ColorStateList.valueOf(HiveUi.AMBER));
            }
        }
    }

    private boolean requireControllerAccess() {
        if (ControllerAccessGate.isControllerUnlocked(this)) {
            return true;
        }
        updateStatus("Enter the hive access code to control devices.");
        showAccessCodeDialog();
        return false;
    }

    private void showAccessCodeDialog() {
        if (isFinishing() || isDestroyed()) return;
        boolean configured = ControllerAccessGate.isConfigured(this);
        boolean unlocked = ControllerAccessGate.isControllerUnlocked(this);
        boolean enrolled = com.jeevesh415.blutoothconnector.hive.HiveMembership.isEnrolled(this);

        if (unlocked) {
            new android.app.AlertDialog.Builder(this)
                    .setTitle("Controller Access Code")
                    .setMessage("Controller mode is unlocked on this device.")
                    .setPositiveButton("Lock Now", (d, w) -> {
                        ControllerAccessGate.lock(this);
                        autoConnectAttempted = false;
                        refreshRoleUi();
                        updateStatus("Controller mode locked. This device is a node again.");
                    })
                    .setNeutralButton("Leave hive", (d, w) -> {
                        ControllerAccessGate.lock(this);
                        com.jeevesh415.blutoothconnector.hive.HiveMembership.leave(this);
                        refreshRoleUi();
                        updateStatus("Left the hive. This device is no longer enrolled.");
                    })
                    .setNegativeButton("Close", null)
                    .show();
            return;
        }
        if (!configured && !enrolled) {
            new android.app.AlertDialog.Builder(this)
                    .setTitle("Hive")
                    .setMessage("Enter your hive code to control enrolled devices, or create a new hive.")
                    .setPositiveButton("Enter my code", (d, w) -> showCodeInputDialog(false))
                    .setNeutralButton("Create a new hive", (d, w) -> showCodeInputDialog(true))
                    .setNegativeButton("Cancel", null)
                    .show();
            return;
        }
        showCodeInputDialog(false);
    }

    private void showCodeInputDialog(boolean settingNewCode) {
        if (isFinishing() || isDestroyed()) return;
        final android.widget.EditText input = new android.widget.EditText(this);
        input.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        input.setHint(settingNewCode
                ? "Choose hive code (min 8 characters)"
                : "Enter hive access code");

        LinearLayout wrap = new LinearLayout(this);
        wrap.setOrientation(LinearLayout.VERTICAL);
        wrap.setPadding(dp(20), dp(12), dp(20), dp(4));
        wrap.addView(input);

        new android.app.AlertDialog.Builder(this)
                .setTitle(settingNewCode ? "Set Hive Access Code" : "Unlock Controller Mode")
                .setMessage(settingNewCode
                        ? "Anyone who knows this code can control enrolled hive devices. Use at least 8 characters."
                        : "Enter the hive code to control enrolled devices from this phone.")
                .setView(wrap)
                .setPositiveButton(settingNewCode ? "Save & Unlock" : "Unlock", (d, w) -> {
                    String entered = input.getText() == null ? "" : input.getText().toString();
                    new Thread(() -> {
                        ControllerAccessGate.Result result = settingNewCode
                                ? ControllerAccessGate.setCode(this, entered)
                                : ControllerAccessGate.unlock(this, entered);
                        runOnUiThread(() -> {
                            refreshRoleUi();
                            updateStatus(result.message);
                            if (result.success) {
                                autoConnectAttempted = false;
                                autoConnectPairedIfController();
                                new Thread(() -> {
                                    com.jeevesh415.blutoothconnector.hive.HiveMembership.discover(MainActivity.this);
                                    runOnUiThread(this::refreshHiveDevices);
                                }, "hive-discover-now").start();
                            }
                        });
                    }, "hive-unlock").start();
                })
                .setNeutralButton(settingNewCode ? null : "Enroll this device", (d, w) -> confirmEnroll())
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void confirmEnroll() {
        final android.widget.EditText input = new android.widget.EditText(this);
        input.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        input.setHint("Hive code");
        new android.app.AlertDialog.Builder(this)
                .setTitle("Enroll this device?")
                .setMessage("This device will join the hive and can be controlled by anyone who knows the code. Confirm only if this is your device.")
                .setView(input)
                .setPositiveButton("Enroll", (d, w) -> {
                    String entered = input.getText() == null ? "" : input.getText().toString();
                    new Thread(() -> {
                        String result = com.jeevesh415.blutoothconnector.hive.HiveMembership.enrollThisDevice(
                                this, entered);
                        runOnUiThread(() -> updateStatus(result != null && result.startsWith("ok")
                                ? "This device is enrolled in the hive."
                                : (result == null ? "Enrollment failed" : result.replace("ERR:", ""))));
                    }, "hive-enroll").start();
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void requestAllSetupPermissions() {
        ArrayList<String> missing = new ArrayList<>();
        if (Build.VERSION.SDK_INT >= 31) {
            addIfMissing(missing, Manifest.permission.BLUETOOTH_SCAN);
            addIfMissing(missing, Manifest.permission.BLUETOOTH_CONNECT);
            addIfMissing(missing, Manifest.permission.BLUETOOTH_ADVERTISE);
        }
        if (Build.VERSION.SDK_INT >= 33) {
            addIfMissing(missing, Manifest.permission.POST_NOTIFICATIONS);
            addIfMissing(missing, Manifest.permission.NEARBY_WIFI_DEVICES);
        } else if (Build.VERSION.SDK_INT >= 26) {
            addIfMissing(missing, Manifest.permission.ACCESS_FINE_LOCATION);
        }
        addIfMissing(missing, Manifest.permission.RECORD_AUDIO);
        addIfMissing(missing, Manifest.permission.CAMERA);

        if (missing.isEmpty()) {
            refreshReadiness();
            ensureConnectionService();
            updateStatus("All runtime permissions are already granted.");
            return;
        }
        requestPermissions(missing.toArray(new String[0]), REQUEST_ALL_SETUP);
    }

    private void addIfMissing(ArrayList<String> missing, String permission) {
        if (checkSelfPermission(permission) != PackageManager.PERMISSION_GRANTED) {
            missing.add(permission);
        }
    }

    private boolean isAccessibilityEnabled() {
        try {
            String enabled = Settings.Secure.getString(
                    getContentResolver(),
                    Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES);
            if (enabled == null || enabled.isEmpty()) return false;
            String expected = new ComponentName(
                    this,
                    com.jeevesh415.blutoothconnector.control.RemoteInputAccessibilityService.class)
                    .flattenToString();
            String expectedShort = new ComponentName(
                    this,
                    com.jeevesh415.blutoothconnector.control.RemoteInputAccessibilityService.class)
                    .flattenToShortString();
            for (String entry : enabled.split(":")) {
                if (expected.equalsIgnoreCase(entry) || expectedShort.equalsIgnoreCase(entry)) {
                    return true;
                }
            }
            return false;
        } catch (Exception e) {
            return false;
        }
    }

    private void refreshReadiness() {
        if (readinessSummary == null) return;
        boolean bt = hasBluetoothPermission();
        boolean notif = Build.VERSION.SDK_INT < 33
                || checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                == PackageManager.PERMISSION_GRANTED;
        boolean wifi = Build.VERSION.SDK_INT >= 33
                ? checkSelfPermission(Manifest.permission.NEARBY_WIFI_DEVICES)
                == PackageManager.PERMISSION_GRANTED
                : checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION)
                == PackageManager.PERMISSION_GRANTED;
        boolean cam = checkSelfPermission(Manifest.permission.CAMERA)
                == PackageManager.PERMISSION_GRANTED;
        boolean mic = checkSelfPermission(Manifest.permission.RECORD_AUDIO)
                == PackageManager.PERMISSION_GRANTED;
        boolean acc = isAccessibilityEnabled();
        boolean standby = PermissionsPrefs.isStandbyEnabled(this);

        readinessSummary.setText(PermissionsPrefs.PermissionPlan.formatReadinessSummary(
                bt, wifi, notif, cam, mic, acc, standby));
        boolean coreOk = bt && wifi && notif;
        readinessSummary.setTextColor(android.graphics.Color.parseColor(
                coreOk ? "#4ADE80" : "#FBBF24"));
    }

    private void refreshHiveDevices() {
        if (hiveDevicesContainer == null) return;
        hiveDevicesContainer.removeAllViews();

        MultiDeviceManager localPeers = peers;
        List<DeviceSession> activeSessions = localPeers == null ? Collections.emptyList() : localPeers.sessions();
        boolean hasActive = !activeSessions.isEmpty();

        ArrayList<BluetoothDevice> unpairedOrIdleBonded = new ArrayList<>();
        for (BluetoothDevice bonded : devices) {
            if (bonded == null || bonded.getAddress() == null) continue;
            if (localPeers == null || localPeers.session(bonded.getAddress()) == null) {
                unpairedOrIdleBonded.add(bonded);
            }
        }

        ArrayList<HiveBeaconListener.DiscoveredNode> desktopSnapshot;
        synchronized (discoveredDesktops) {
            desktopSnapshot = new ArrayList<>(discoveredDesktops);
        }

        java.util.List<com.jeevesh415.blutoothconnector.internet.PairingStore.Peer> internetPeers =
                com.jeevesh415.blutoothconnector.internet.PairingStore.list(this);

        if (!hasActive && unpairedOrIdleBonded.isEmpty()
                && nearbyDevices.isEmpty() && desktopSnapshot.isEmpty()
                && internetPeers.isEmpty()) {
            hiveDevicesContainer.addView(HiveUi.emptyDevicesCard(
                    this,
                    "No devices connected",
                    "Tap to scan nearby phones",
                    v -> inspectBluetooth(true)));
            return;
        }

        for (DeviceSession session : activeSessions) {
            boolean isIp = session.isIpSession();
            String meta = (isIp ? "● IP  •  " : "● Live  •  ")
                    + format(session.metrics.ewmaMs()) + " ms";
            LinearLayout row = HiveUi.deviceCard(
                    this,
                    isIp ? R.drawable.ic_globe : R.drawable.ic_phone,
                    isIp ? HiveUi.CYAN : HiveUi.GREEN,
                    safeName(session),
                    meta,
                    android.graphics.Color.parseColor("#34D399"),
                    v -> {
                        if (!requireControllerAccess()) return;
                        openSessionControls(session);
                    });
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
            lp.bottomMargin = dp(8);
            hiveDevicesContainer.addView(row, lp);
        }

        for (BluetoothDevice bonded : unpairedOrIdleBonded) {
            LinearLayout row = HiveUi.deviceCard(
                    this,
                    R.drawable.ic_phone,
                    HiveUi.TEAL,
                    safeName(bonded),
                    "Paired  •  Tap to connect",
                    HiveUi.MUTED,
                    v -> {
                        if (!requireControllerAccess()) return;
                        if (!hasBluetoothPermission()) {
                            requestAllSetupPermissions();
                            return;
                        }
                        if (peers == null) {
                            ensureConnectionService();
                            updateStatus("Connection service starting; try again.");
                            return;
                        }
                        try {
                            peers.connect(bonded);
                            updateStatus("Connecting to " + safeName(bonded) + "…");
                        } catch (Exception err) {
                            updateStatus("Connect failed: " + safeError(err));
                        }
                    });
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
            lp.bottomMargin = dp(8);
            hiveDevicesContainer.addView(row, lp);
        }

        for (BluetoothDevice found : nearbyDevices) {
            if (localPeers != null && localPeers.session(found.getAddress()) != null) continue;
            LinearLayout row = HiveUi.deviceCard(
                    this,
                    R.drawable.ic_phone,
                    HiveUi.BLUE,
                    safeName(found),
                    "Tap to pair & connect",
                    android.graphics.Color.parseColor("#60A5FA"),
                    v -> {
                        if (!hasBluetoothPermission()) {
                            requestAllSetupPermissions();
                            return;
                        }
                        try {
                            cancelActiveDiscovery();
                            ensureDiscoveryReceiver();
                            if (Build.VERSION.SDK_INT >= 31
                                    && checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT)
                                        != PackageManager.PERMISSION_GRANTED) {
                                requestAllSetupPermissions();
                                return;
                            }
                            found.createBond();
                            updateStatus("Pairing with " + safeName(found) + "…");
                        } catch (SecurityException err) {
                            updateStatus("Bluetooth permission required.");
                        } catch (Exception err) {
                            updateStatus("Pair failed: " + safeError(err));
                        }
                    });
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
            lp.bottomMargin = dp(8);
            hiveDevicesContainer.addView(row, lp);
        }

        for (HiveBeaconListener.DiscoveredNode node : desktopSnapshot) {
            String meta = node.host + ":" + node.tcpPort + "  •  Unverified LAN beacon";
            LinearLayout row = HiveUi.deviceCard(
                    this,
                    R.drawable.ic_screen,
                    HiveUi.INDIGO,
                    node.name + "  (" + node.kindLabel() + ")",
                    meta,
                    HiveUi.MUTED,
                    v -> showRemoteIpDialog(node.host, node.tcpPort));
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
            lp.bottomMargin = dp(8);
            hiveDevicesContainer.addView(row, lp);
        }

        for (com.jeevesh415.blutoothconnector.internet.PairingStore.Peer peer : internetPeers) {
            if (peer.endpointId == null || peer.endpointId.isEmpty()) continue;
            DeviceSession live = localPeers == null ? null : localPeers.session("iroh:" + peer.endpointId);
            if (live != null) continue;
            boolean desktop = peer.desktop();
            LinearLayout row = HiveUi.deviceCard(
                    this,
                    desktop ? R.drawable.ic_screen : R.drawable.ic_globe,
                    HiveUi.CYAN,
                    peer.name,
                    peer.server() ? "Server  •  Tap to control"
                            : peer.screen() ? peer.kind + "  •  Tap to control"
                            : "Internet  •  Tap to connect",
                    HiveUi.MUTED,
                    v -> openInternetPeer(peer));
            LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(-1, -2);
            lp.bottomMargin = dp(8);
            hiveDevicesContainer.addView(row, lp);
        }
    }

    private void openSessionControls(DeviceSession session) {
        if (session == null) return;
        for (com.jeevesh415.blutoothconnector.internet.PairingStore.Peer peer
                : com.jeevesh415.blutoothconnector.internet.PairingStore.list(this)) {
            if ((peer.desktop() || peer.screen()) && (("iroh:" + peer.endpointId).equals(session.address())
                    || (session.remoteHiveId != null && session.remoteHiveId.equals(peer.hiveId)))) {
                startActivity(new Intent(this, DesktopViewerActivity.class)
                        .putExtra("endpoint_id", peer.endpointId)
                        .putExtra("kind", peer.kind));
                return;
            }
            if (peer.server() && (("iroh:" + peer.endpointId).equals(session.address())
                    || peer.endpointId.equals(session.remoteHiveId))) {
                startActivity(new Intent(this, ServerViewerActivity.class)
                        .putExtra("endpoint_id", peer.endpointId)
                        .putExtra("name", peer.name));
                return;
            }
        }
        startActivity(new Intent(this, DeviceSessionActivity.class)
                .putExtra("peer_address", session.address()));
    }

    private void openInternetPeer(com.jeevesh415.blutoothconnector.internet.PairingStore.Peer peer) {
        if (!requireControllerAccess()) return;
        if (service == null) {
            ensureConnectionService();
            updateStatus("Connection service starting; try again.");
            return;
        }
        new Thread(() -> {
            try {
                service.connectInternetPeer(peer);
                if (peer.server()) {
                    runOnUiThread(() -> startActivity(new Intent(this, ServerViewerActivity.class)
                            .putExtra("endpoint_id", peer.endpointId)
                            .putExtra("name", peer.name)));
                    return;
                }
                if (peer.screen()) {
                    runOnUiThread(() -> startActivity(new Intent(this, DesktopViewerActivity.class)
                            .putExtra("endpoint_id", peer.endpointId)
                            .putExtra("kind", peer.kind)));
                    return;
                }
                DeviceSession session = null;
                for (int i = 0; i < 40 && session == null; i++) {
                    MultiDeviceManager local = peers;
                    session = local == null ? null : local.session("iroh:" + peer.endpointId);
                    if (session == null) Thread.sleep(150);
                }
                DeviceSession ready = session;
                runOnUiThread(() -> {
                    refreshHiveDevices();
                    if (ready != null) {
                        startActivity(new Intent(this, DeviceSessionActivity.class)
                                .putExtra("peer_address", ready.address()));
                    } else {
                        updateStatus("Connecting to " + peer.name + " over the internet…");
                    }
                });
            } catch (Exception error) {
                runOnUiThread(() -> updateStatus("Internet connect failed: " + safeError(error)));
            }
        }, "hive-iroh-open").start();
    }

    @Override protected void onStart() {
        super.onStart();
        if (beaconListener == null) {
            beaconListener = new HiveBeaconListener(nodes -> runOnUiThread(() -> {
                if (destroyed || isFinishing() || isDestroyed()) return;
                synchronized (discoveredDesktops) {
                    discoveredDesktops.clear();
                    discoveredDesktops.addAll(nodes);
                }
                refreshHiveDevices();
            }));
            beaconListener.start();
        }
    }

    @Override protected void onStop() {
        cancelActiveDiscovery();
        if (beaconListener != null) {
            beaconListener.close();
            beaconListener = null;
        }
        synchronized (discoveredDesktops) {
            discoveredDesktops.clear();
        }
        super.onStop();
    }

    private void autoConnectPairedIfController() {
        if (autoConnectAttempted || peers == null) return;
        if (!hasBluetoothPermission()) return;
        if (!ControllerAccessGate.isControllerUnlocked(this)) return;
        autoConnectAttempted = true;
        try {
            inspectBluetooth(false);
        } catch (Exception error) {
            updateStatus("Auto-connect skipped: " + safeError(error));
        }
    }

    private void showInternetDialog() {
        if (isFinishing() || isDestroyed()) return;
        String status = service == null ? "Connection service starting…" : service.internetStatus();
        new android.app.AlertDialog.Builder(this)
                .setTitle("Internet is the primary path")
                .setMessage(status + "\n\nAfter the first pairing, devices reconnect over the internet automatically. Bluetooth and local Wi-Fi stay available as fallback.")
                .setPositiveButton("Pair with code", (d, w) -> showPairCodeDialog())
                .setNeutralButton("Show my code", (d, w) -> showMyPairingCode())
                .setNegativeButton("Close", null)
                .show();
    }

    private void showMyPairingCode() {
        final String alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
        byte[] raw = com.jeevesh415.blutoothconnector.internet.InternetCrypto.randomBytes(16);
        StringBuilder sb = new StringBuilder(19);
        for (int i = 0; i < 16; i++) {
            if (i > 0 && i % 4 == 0) sb.append('-');
            sb.append(alphabet.charAt((raw[i] & 0xff) % alphabet.length()));
        }
        String code = sb.toString();
        com.jeevesh415.blutoothconnector.internet.HiveNetBridge.openPairing();
        new android.app.AlertDialog.Builder(this)
                .setTitle("Pairing code")
                .setMessage("Show this code on the other device:\n\n" + code
                        + "\n\nConfirm the request on this phone when it appears.")
                .setPositiveButton("OK", null)
                .show();
        new Thread(() -> {
            for (int i = 0; i < 3; i++) {
                String published = com.jeevesh415.blutoothconnector.internet.HiveNetBridge.publishPairing(
                        code, android.os.Build.MODEL);
                if (published != null && published.startsWith("ERR:") && i == 0) {
                    runOnUiThread(() -> updateStatus(published));
                }
                try { Thread.sleep(30_000); } catch (InterruptedException e) { return; }
            }
        }, "hive-pair-publish").start();
        pollPairingConfirmation();
    }

    private void showPairCodeDialog() {
        android.widget.EditText input = new android.widget.EditText(this);
        input.setHint("16-char pairing code");
        new android.app.AlertDialog.Builder(this)
                .setTitle("Enter pairing code")
                .setView(input)
                .setPositiveButton("Pair", (d, w) -> {
                    String code = input.getText() == null ? "" : input.getText().toString().trim();
                    new Thread(() -> {
                        String resolved = com.jeevesh415.blutoothconnector.internet.HiveNetBridge.resolvePairing(code);
                        if (resolved == null || resolved.startsWith("ERR:")) {
                            runOnUiThread(() -> updateStatus(resolved == null ? "Pairing failed" : resolved));
                            return;
                        }
                        String[] parts = resolved.split("\\|", 3);
                        String endpointId = parts[0];
                        String name = parts.length > 1 ? parts[1] : endpointId;
                        String resolvedKind = parts.length > 2 ? parts[2] : "phone";
                        String result = com.jeevesh415.blutoothconnector.internet.HiveNetBridge.requestPair(
                                endpointId, android.os.Build.MODEL);
                        if (result != null && result.startsWith("ERR:")) {
                            runOnUiThread(() -> updateStatus(result));
                            return;
                        }
                        com.jeevesh415.blutoothconnector.internet.HiveNetBridge.allow(endpointId);
                        String kind = "desktop".equals(resolvedKind) ? "desktop" : "phone";
                        com.jeevesh415.blutoothconnector.internet.PairingStore.Peer peer =
                                new com.jeevesh415.blutoothconnector.internet.PairingStore.Peer(
                                        endpointId, name,
                                        com.jeevesh415.blutoothconnector.internet.InternetCrypto.randomBytes(32),
                                        "", 0, endpointId, kind);
                        com.jeevesh415.blutoothconnector.internet.PairingStore.put(this, peer);
                        if (service != null) service.connectInternetPeer(peer);
                        runOnUiThread(() -> {
                            refreshHiveDevices();
                            updateStatus("Paired with " + name + " over the internet.");
                            openInternetPeer(peer);
                        });
                    }, "hive-pair").start();
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void pollPairingConfirmation() {
        new Thread(() -> {
            for (int i = 0; i < 60; i++) {
                String peer = com.jeevesh415.blutoothconnector.internet.HiveNetBridge.pollPairRequest();
                if (peer != null && !peer.isEmpty()) {
                    runOnUiThread(() -> new android.app.AlertDialog.Builder(this)
                            .setTitle("Allow this device?")
                            .setMessage("Enroll this device into the hive?\n" + peer)
                            .setPositiveButton("Allow", (d, w) -> {
                                com.jeevesh415.blutoothconnector.internet.HiveNetBridge.confirmPair(peer, true);
                                com.jeevesh415.blutoothconnector.internet.PairingStore.put(
                                        this,
                                        new com.jeevesh415.blutoothconnector.internet.PairingStore.Peer(
                                                peer, peer,
                                                com.jeevesh415.blutoothconnector.internet.InternetCrypto.randomBytes(32),
                                                "", 0, peer));
                                updateStatus("Enrollment confirmed. A controller with the hive code can control this device.");
                                refreshHiveDevices();
                            })
                            .setNegativeButton("Deny", (d, w) ->
                                    com.jeevesh415.blutoothconnector.internet.HiveNetBridge.confirmPair(peer, false))
                            .show());
                    return;
                }
                try { Thread.sleep(500); } catch (InterruptedException e) { return; }
            }
        }, "hive-pair-wait").start();
    }

    private void showRemoteIpDialog() {
        showRemoteIpDialog("", TcpControlTransport.DEFAULT_PORT);
    }

    private void showRemoteIpDialog(String prefillHost, int prefillPort) {
        if (isFinishing() || isDestroyed()) return;
        ConnectionService localService = service;
        boolean listening = localService != null && localService.isTcpListening();
        int activePort = localService == null ? 0 : localService.tcpPort();

        LinearLayout wrap = new LinearLayout(this);
        wrap.setOrientation(LinearLayout.VERTICAL);
        wrap.setPadding(dp(20), dp(12), dp(20), dp(4));

        TextView info = new TextView(this);
        info.setText(listening
                ? "● IP listener active on port " + activePort + "\nEnter peer Tailscale / WireGuard / LAN IP to connect."
                : "Listener stopped. Start it on Phone B, then connect from Phone A using its Tailscale / LAN IP.");
        info.setTextSize(12);
        info.setPadding(0, 0, 0, dp(10));
        wrap.addView(info);

        final android.widget.EditText hostInput = new android.widget.EditText(this);
        hostInput.setHint("Peer IP or hostname (e.g. 100.x.y.z)");
        hostInput.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                | android.text.InputType.TYPE_TEXT_VARIATION_URI);
        if (prefillHost != null && !prefillHost.isEmpty()) {
            hostInput.setText(prefillHost);
        }
        wrap.addView(hostInput);

        final android.widget.EditText portInput = new android.widget.EditText(this);
        portInput.setHint("Port (default " + TcpControlTransport.DEFAULT_PORT + ")");
        portInput.setInputType(android.text.InputType.TYPE_CLASS_NUMBER);
        int initialPort = prefillPort >= 1 && prefillPort <= 65535
                ? prefillPort : TcpControlTransport.DEFAULT_PORT;
        portInput.setText(String.valueOf(initialPort));
        wrap.addView(portInput);

        new android.app.AlertDialog.Builder(this)
                .setTitle("Remote IP / Tailscale")
                .setView(wrap)
                .setPositiveButton("Connect", (d, w) -> {
                    if (!requireControllerAccess()) return;
                    ensureConnectionService();
                    ConnectionService svc = service;
                    if (svc == null) {
                        updateStatus("Connection service starting; try Connect again.");
                        return;
                    }
                    String host = hostInput.getText() == null ? "" : hostInput.getText().toString().trim();
                    int port = parsePort(portInput.getText() == null ? "" : portInput.getText().toString());
                    if (!TcpControlTransport.isValidHost(host) || port < 1 || port > 65535) {
                        updateStatus("Invalid IP/host or port.");
                        return;
                    }
                    updateStatus("Connecting to " + host + ":" + port + "…");
                    try {
                        svc.connectTcp(host, port);
                    } catch (Exception error) {
                        updateStatus("IP connect failed: " + safeError(error));
                    }
                })
                .setNeutralButton("Start Listener", (d, w) -> {
                    ensureConnectionService();
                    ConnectionService svc = service;
                    if (svc == null) {
                        updateStatus("Connection service starting; try Start Listener again.");
                        return;
                    }
                    int port = parsePort(portInput.getText() == null ? "" : portInput.getText().toString());
                    if (port < 1 || port > 65535) {
                        updateStatus("Invalid TCP port.");
                        return;
                    }
                    Thread t = new Thread(() -> {
                        try {
                            svc.startTcpReceiver(port);
                            int boundPort = svc.tcpPort();
                            runOnUiThread(() -> {
                                if (!destroyed && !isFinishing() && !isDestroyed()) {
                                    if (boundPort != port) {
                                        updateStatus("● Already listening on TCP port " + boundPort
                                                + " (requested " + port + ")");
                                    } else {
                                        updateStatus("● Listening on TCP port " + boundPort);
                                    }
                                }
                            });
                        } catch (Exception error) {
                            runOnUiThread(() -> {
                                if (!destroyed && !isFinishing() && !isDestroyed()) {
                                    updateStatus("TCP listener failed: " + safeError(error));
                                }
                            });
                        }
                    }, "hive-tcp-start");
                    t.setDaemon(true);
                    t.start();
                })
                .setNegativeButton("Close", null)
                .show();
    }

    private void showTurnRelayDialog() {
        if (isFinishing() || isDestroyed()) return;
        final boolean hadSavedPassword = RtcIceConfig.hasConfiguredPassword(this);

        LinearLayout wrap = new LinearLayout(this);
        wrap.setOrientation(LinearLayout.VERTICAL);
        wrap.setPadding(dp(20), dp(12), dp(20), dp(4));

        TextView note = new TextView(this);
        note.setText("Optional STUN/TURN relay for WebRTC across strict mobile NATs. Stored locally on this device.");
        note.setTextSize(12);
        note.setPadding(0, 0, 0, dp(10));
        wrap.addView(note);

        final android.widget.EditText urlInput = new android.widget.EditText(this);
        urlInput.setHint("turn:relay.example.com:3478");
        urlInput.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                | android.text.InputType.TYPE_TEXT_VARIATION_URI);
        urlInput.setText(RtcIceConfig.configuredUrl(this));
        wrap.addView(urlInput);

        final android.widget.EditText userInput = new android.widget.EditText(this);
        userInput.setHint("Username (optional)");
        userInput.setText(RtcIceConfig.configuredUsername(this));
        wrap.addView(userInput);

        final android.widget.EditText passInput = new android.widget.EditText(this);
        passInput.setHint(hadSavedPassword ? "Leave blank to keep saved password" : "Password (optional)");
        passInput.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                | android.text.InputType.TYPE_TEXT_VARIATION_PASSWORD);
        wrap.addView(passInput);

        new android.app.AlertDialog.Builder(this)
                .setTitle("TURN / STUN Relay")
                .setView(wrap)
                .setPositiveButton("Save", (d, w) -> {
                    try {
                        String url = urlInput.getText() == null ? "" : urlInput.getText().toString();
                        String user = userInput.getText() == null ? "" : userInput.getText().toString();
                        String pass = passInput.getText() == null ? "" : passInput.getText().toString();
                        if (!url.trim().isEmpty() && pass.isEmpty() && hadSavedPassword) {
                            pass = RtcIceConfig.configuredPassword(this);
                        }
                        RtcIceConfig.save(this, url, user, pass);
                        updateStatus(url.trim().isEmpty()
                                ? "TURN relay cleared; using default STUN."
                                : "TURN relay saved for next WebRTC session.");
                    } catch (Exception error) {
                        updateStatus("Invalid relay settings: " + safeError(error));
                    }
                })
                .setNeutralButton("Clear", (d, w) -> {
                    RtcIceConfig.clear(this);
                    updateStatus("TURN relay cleared; using default STUN.");
                })
                .setNegativeButton("Cancel", null)
                .show();
    }

    private void showWakePeerDialog() {
        if (isFinishing() || isDestroyed()) return;
        java.util.List<WakeProtocol.WakeInvite> saved = UnifiedPushStore.listPeerInvites(this);

        LinearLayout wrap = new LinearLayout(this);
        wrap.setOrientation(LinearLayout.VERTICAL);
        wrap.setPadding(dp(20), dp(12), dp(20), dp(4));

        TextView note = new TextView(this);
        note.setText("Paste Phone B's Wake Code once (from Access → Wake-Up). Only a tiny wake knock travels over UnifiedPush; all data stays direct P2P.");
        note.setTextSize(12);
        note.setPadding(0, 0, 0, dp(8));
        wrap.addView(note);

        final android.widget.EditText inviteInput = new android.widget.EditText(this);
        inviteInput.setHint("Paste Phone B Wake Code JSON");
        inviteInput.setMaxLines(3);
        if (!saved.isEmpty()) {
            inviteInput.setText(WakeProtocol.encodeInvite(saved.get(0)));
        }
        wrap.addView(inviteInput);

        final android.widget.EditText callbackInput = new android.widget.EditText(this);
        callbackInput.setHint("Optional: my IP/Tailscale host for direct dial-back");
        callbackInput.setInputType(android.text.InputType.TYPE_CLASS_TEXT
                | android.text.InputType.TYPE_TEXT_VARIATION_URI);
        wrap.addView(callbackInput);

        final String[] mediaOptions = {"none", "camera", "mic", "screen"};
        final String[] mediaLabels = {
            "Connect (auto-wake)",
            "Camera (tap on Phone B)",
            "Microphone (tap on Phone B)",
            "Screen Share (tap on Phone B)"
        };
        final android.widget.Spinner mediaSpinner = new android.widget.Spinner(this);
        android.widget.ArrayAdapter<String> adapter = new android.widget.ArrayAdapter<>(
                this, android.R.layout.simple_spinner_dropdown_item, mediaLabels);
        mediaSpinner.setAdapter(adapter);
        wrap.addView(mediaSpinner);

        android.app.AlertDialog.Builder builder = new android.app.AlertDialog.Builder(this)
                .setTitle("Wake Peer (UnifiedPush)")
                .setView(wrap)
                .setPositiveButton("Wake Now", (d, w) -> {
                    String rawInvite = inviteInput.getText() == null ? "" : inviteInput.getText().toString();
                    String callbackHost = callbackInput.getText() == null ? "" : callbackInput.getText().toString().trim();
                    int idx = Math.max(0, Math.min(mediaOptions.length - 1, mediaSpinner.getSelectedItemPosition()));
                    String media = mediaOptions[idx];
                    WakeProtocol.WakeInvite invite;
                    try {
                        invite = WakeProtocol.parseInvite(rawInvite);
                        UnifiedPushStore.savePeerInvite(this, invite);
                    } catch (Exception error) {
                        updateStatus("Invalid Wake Code: " + safeError(error));
                        return;
                    }
                    if (!callbackHost.isEmpty() && !TcpControlTransport.isValidHost(callbackHost)) {
                        updateStatus("Invalid callback host.");
                        return;
                    }
                    sendWakeKnockAsync(invite, callbackHost, media);
                })
                .setNegativeButton("Close", null);

        if (saved.size() > 1) {
            builder.setNeutralButton("Saved (" + saved.size() + ")", (d, w) -> {
                String callbackHost = callbackInput.getText() == null ? "" : callbackInput.getText().toString().trim();
                int idx = Math.max(0, Math.min(mediaOptions.length - 1, mediaSpinner.getSelectedItemPosition()));
                String media = mediaOptions[idx];
                String[] names = new String[saved.size()];
                for (int i = 0; i < saved.size(); i++) names[i] = saved.get(i).deviceId;
                new android.app.AlertDialog.Builder(this)
                        .setTitle("Select Saved Peer")
                        .setItems(names, (d2, which) -> {
                            if (!callbackHost.isEmpty() && !TcpControlTransport.isValidHost(callbackHost)) {
                                updateStatus("Invalid callback host.");
                                return;
                            }
                            WakeProtocol.WakeInvite picked = saved.get(which);
                            sendWakeKnockAsync(picked, callbackHost, media);
                        })
                        .setNegativeButton("Cancel", null)
                        .show();
            });
        }
        builder.show();
    }

    private void sendWakeKnockAsync(
            WakeProtocol.WakeInvite invite, String callbackHost, String media) {
        final String myId = DeviceIdentity.getHiveId(this);
        final ConnectionService localService = service;
        final boolean tcpListening = localService != null && localService.isTcpListening();
        final String effectiveCallbackHost = (!callbackHost.isEmpty() && tcpListening) ? callbackHost : "";
        final int callbackPort = (!effectiveCallbackHost.isEmpty()) ? localService.tcpPort() : 0;
        final boolean droppedCallback = !callbackHost.isEmpty() && !tcpListening;
        updateStatus(droppedCallback
                ? "TCP listener stopped; sending wake to " + invite.deviceId + " without dial-back…"
                : "Sending wake knock to " + invite.deviceId + "…");
        Thread t = new Thread(() -> {
            WakeProtocol.SendResult res;
            try {
                byte[] knock = WakeProtocol.createKnock(
                        invite.secretBase64Url,
                        myId,
                        effectiveCallbackHost,
                        callbackPort,
                        media,
                        System.currentTimeMillis());
                res = WakeProtocol.sendKnock(invite, knock);
            } catch (Exception error) {
                res = new WakeProtocol.SendResult(0, safeError(error));
            }
            final WakeProtocol.SendResult finalRes = res;
            runOnUiThread(() -> {
                if (destroyed || isFinishing() || isDestroyed()) return;
                if (finalRes.isOk()) {
                    updateStatus("● Wake sent to " + invite.deviceId
                            + " (HTTP " + finalRes.httpStatus + ")"
                            + (droppedCallback ? " (no dial-back; listener stopped)" : " — waiting for peer…"));
                } else {
                    updateStatus("Wake failed for " + invite.deviceId + ": " + finalRes.message);
                }
            });
        }, "hive-wake-send");
        t.setDaemon(true);
        t.start();
    }

    private static int parsePort(String raw) {
        String s = raw == null ? "" : raw.trim();
        if (s.isEmpty()) return TcpControlTransport.DEFAULT_PORT;
        try {
            return Integer.parseInt(s);
        } catch (NumberFormatException ignored) {
            return -1;
        }
    }

    private static String safeName(DeviceSession session) {
        if (session == null) return "unknown";
        if (session.isIpSession()) {
            String name = session.displayName();
            return name == null || name.isEmpty() ? session.address() : name;
        }
        return safeName(session.device);
    }

    @android.annotation.SuppressLint("MissingPermission")
    private static String safeName(BluetoothDevice device) {
        if (device == null) return "unknown";
        try {
            String name = device.getName();
            return name == null ? "unknown" : name;
        } catch (Exception e) {
            return "unknown";
        }
    }

    private static String safeError(Throwable error) {
        if (error == null) return "unknown error";
        String message = error.getMessage();
        return message == null ? error.getClass().getSimpleName() : message;
    }

    private static String format(double value) {
        return Double.isNaN(value)
                ? "-"
                : String.format(java.util.Locale.US, "%.1f", value);
    }

    @Override protected void onDestroy() {
        destroyed = true;
        stopDiscoveryReceiver();
        MultiDeviceManager oldPeers = peers;
        if (oldPeers != null) oldPeers.removeListener(uiListener);
        closeCommandClients();
        if (serviceBound) {
            try { unbindService(serviceConnection); } catch (Exception ignored) {}
            serviceBound = false;
        }
        service = null;
        peers = null;
        super.onDestroy();
    }
}
