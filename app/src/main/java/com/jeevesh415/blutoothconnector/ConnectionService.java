package com.jeevesh415.blutoothconnector;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.Service;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.content.pm.ServiceInfo;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkRequest;
import android.os.Binder;
import android.os.Build;
import android.os.IBinder;

import com.jeevesh415.blutoothconnector.capability.AppControlCapability;
import com.jeevesh415.blutoothconnector.capability.CapabilityManifest;
import com.jeevesh415.blutoothconnector.capability.CapabilityRegistry;
import com.jeevesh415.blutoothconnector.capability.ClipboardCapability;
import com.jeevesh415.blutoothconnector.capability.DeviceInfoCapability;
import com.jeevesh415.blutoothconnector.capability.DevicePolicyCapability;
import com.jeevesh415.blutoothconnector.capability.DeviceStateCapability;
import com.jeevesh415.blutoothconnector.capability.FlashlightCapability;
import com.jeevesh415.blutoothconnector.capability.RemoteControlCapability;
import com.jeevesh415.blutoothconnector.capability.RingPhoneCapability;
import com.jeevesh415.blutoothconnector.capability.SensorControlCapability;
import com.jeevesh415.blutoothconnector.capability.TransferFilesCapability;
import com.jeevesh415.blutoothconnector.capability.UiInspectCapability;
import com.jeevesh415.blutoothconnector.control.BulkTransferAuthorization;
import com.jeevesh415.blutoothconnector.control.PermissionsPrefs;
import com.jeevesh415.blutoothconnector.control.RemoteControlAuthorization;
import com.jeevesh415.blutoothconnector.control.RemoteInputAccessibilityService;
import com.jeevesh415.blutoothconnector.media.RtcPeerManager;
import com.jeevesh415.blutoothconnector.protocol.CommandRouter;
import com.jeevesh415.blutoothconnector.protocol.Frame;
import com.jeevesh415.blutoothconnector.protocol.Protocol;
import com.jeevesh415.blutoothconnector.push.UnifiedPushReceiver;
import com.jeevesh415.blutoothconnector.security.SessionAuthenticator;
import com.jeevesh415.blutoothconnector.transport.BluetoothL2capBulkTransport;
import com.jeevesh415.blutoothconnector.transport.BulkTransferProtocol;
import com.jeevesh415.blutoothconnector.transport.DeviceSession;
import com.jeevesh415.blutoothconnector.transport.MultiDeviceManager;
import com.jeevesh415.blutoothconnector.transport.TcpBulkEndpoint;
import com.jeevesh415.blutoothconnector.transport.TcpControlTransport;
import com.jeevesh415.blutoothconnector.transport.WifiAwarePathManager;
import com.jeevesh415.blutoothconnector.transport.WifiDirectPathManager;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

public final class ConnectionService extends Service {
    public static final String ACTION_STOP_SHARING =
            "com.jeevesh415.blutoothconnector.ACTION_STOP_SHARING";
    public static final String ACTION_HIVE_SCREEN =
            "com.jeevesh415.blutoothconnector.ACTION_HIVE_SCREEN";
    public static final String ACTION_START_STANDBY =
            "com.jeevesh415.blutoothconnector.ACTION_START_STANDBY";
    public static final String ACTION_STOP_STANDBY =
            "com.jeevesh415.blutoothconnector.ACTION_STOP_STANDBY";
    public static final String ACTION_WAKE_SESSION =
            "com.jeevesh415.blutoothconnector.ACTION_WAKE_SESSION";
    public static final String EXTRA_WAKE_FROM_ID = "wake_from_id";
    public static final String EXTRA_WAKE_HOST = "wake_host";
    public static final String EXTRA_WAKE_PORT = "wake_port";
    public static final String EXTRA_WAKE_MEDIA = "wake_media";
    private static final long WAKE_IDLE_TIMEOUT_MS = 90_000L;
    private static final long WAKE_DISCONNECT_GRACE_MS = 15_000L;
    private static final String CHANNEL = "connection";
    private static final int NOTIFICATION_ID = 7;
    private static final int COMMAND_WORKERS = 4;
    private static final int MAX_PENDING_COMMANDS = 64;
    private static final int MAX_ECHOED_REQUEST_ID = 128;

    public static boolean attach(
            android.content.Context context,
            android.content.ServiceConnection connection) {
        Intent intent = new Intent(context, ConnectionService.class);
        if (PermissionsPrefs.isStandbyEnabled(context)) {
            intent.setAction(ACTION_START_STANDBY);
            try {
                if (Build.VERSION.SDK_INT >= 26) context.startForegroundService(intent);
                else context.startService(intent);
            } catch (Exception ignored) {
                // Fall back to bound-only attachment when background FGS start is blocked.
            }
        }
        return context.bindService(intent, connection, BIND_AUTO_CREATE);
    }

    private final IBinder binder = new LocalBinder();
    private final CapabilityRegistry registry = new CapabilityRegistry();
    private final CommandRouter router = new CommandRouter(registry);
    private final Object lifecycleLock = new Object();

    private volatile MultiDeviceManager peers;
    private com.jeevesh415.blutoothconnector.media.HiveScreenPublisher hiveScreen;
    private volatile BluetoothAdapter bluetoothAdapter;
    private volatile TcpBulkEndpoint bulk;
    private volatile BluetoothL2capBulkTransport bluetoothBulk;
    private volatile WifiDirectPathManager wifiDirect;
    private volatile WifiAwarePathManager wifiAware;
    private volatile com.jeevesh415.blutoothconnector.internet.InternetPresence internetPresence;
    private volatile String internetStatus = "Internet starting…";
    private volatile String irohEndpointId = "";
    private volatile RtcPeerManager rtc;
    private volatile boolean destroyed;
    private ConnectivityManager connectivityManager;
    private ConnectivityManager.NetworkCallback networkCallback;
    private android.content.BroadcastReceiver bluetoothStateReceiver;
    private volatile String lastReceiverError;
    private volatile String lastTcpError;
    private volatile String lastServiceError;
    private volatile boolean standbyActive;
    private volatile boolean wakeSessionActive;
    private final android.os.Handler wakeHandler =
            new android.os.Handler(android.os.Looper.getMainLooper());
    private final Runnable wakeStopRunnable = () -> {
        boolean shouldStop;
        synchronized (lifecycleLock) {
            MultiDeviceManager mgr = peers;
            boolean hasPeers = mgr != null && !mgr.sessions().isEmpty();
            if (!standbyActive && !hasAnyActiveMediaShareLocked() && !hasPeers) {
                wakeSessionActive = false;
                shouldStop = true;
            } else {
                shouldStop = false;
            }
        }
        if (shouldStop) {
            stopForegroundCompat();
            stopSelf();
        }
    };
    private final java.util.Set<String> activeScreenPeers =
            java.util.concurrent.ConcurrentHashMap.newKeySet();
    private final java.util.Set<String> activeCameraPeers =
            java.util.concurrent.ConcurrentHashMap.newKeySet();
    private final java.util.Set<String> activeAudioPeers =
            java.util.concurrent.ConcurrentHashMap.newKeySet();

    private final ThreadPoolExecutor commandExecutor =
            new ThreadPoolExecutor(
                    COMMAND_WORKERS,
                    COMMAND_WORKERS,
                    0L,
                    TimeUnit.MILLISECONDS,
                    new ArrayBlockingQueue<>(MAX_PENDING_COMMANDS),
                    task -> {
                        Thread thread = new Thread(task, "connection-command");
                        thread.setDaemon(true);
                        return thread;
                    },
                    new ThreadPoolExecutor.AbortPolicy());

    public final class LocalBinder extends Binder {
        public ConnectionService service() {
            return ConnectionService.this;
        }
    }

    public MultiDeviceManager peers() {
        return peers;
    }

    public String lastServiceError() {
        return lastServiceError;
    }

    private boolean runAsync(Runnable task) {
        if (destroyed) return false;
        try {
            commandExecutor.execute(task);
            return true;
        } catch (RejectedExecutionException rejected) {
            if (!destroyed) {
                lastServiceError = "Service busy; command dropped";
            }
            return false;
        }
    }

    public synchronized RtcPeerManager rtc() {
        if (destroyed) {
            throw new IllegalStateException("Connection service destroyed");
        }
        if (rtc == null) {
            rtc = new RtcPeerManager(
                    this,
                    new RtcPeerManager.Listener() {
                        @Override public void onRemoteVideo(
                                String peerAddress,
                                org.webrtc.VideoTrack track) {}

                        @Override public void onState(
                                String peerAddress,
                                String state) {
                            if (isTerminalRtcState(state)) {
                                clearPeerMediaState(peerAddress);
                            }
                        }

                        @Override public void onError(
                                String peerAddress,
                                Exception error) {
                            lastServiceError = formatError(error);
                        }
                    });
        }
        return rtc;
    }

    private static boolean isTerminalRtcState(String state) {
        if (state == null) return false;
        return "closed".equalsIgnoreCase(state)
                || "failed".equalsIgnoreCase(state)
                || "stopped".equalsIgnoreCase(state)
                || "peer:FAILED".equals(state)
                || "peer:CLOSED".equals(state)
                || "ice:FAILED".equals(state)
                || "ice:CLOSED".equals(state)
                || "mediaProjection:stopped".equals(state);
    }

    private void ensureServiceStarted() {
        try {
            startService(new Intent(this, ConnectionService.class));
        } catch (IllegalStateException ignored) {
            // Caller is foregrounded by active share or already started via FGS.
        } catch (Exception error) {
            lastServiceError = formatError(error);
        }
    }

    private static final class PeerMediaSnapshot {
        final boolean screen;
        final boolean camera;
        final boolean audio;

        PeerMediaSnapshot(boolean screen, boolean camera, boolean audio) {
            this.screen = screen;
            this.camera = camera;
            this.audio = audio;
        }
    }

    private PeerMediaSnapshot snapshotMedia(String peerAddress) {
        synchronized (lifecycleLock) {
            return new PeerMediaSnapshot(
                    activeScreenPeers.contains(peerAddress),
                    activeCameraPeers.contains(peerAddress),
                    activeAudioPeers.contains(peerAddress));
        }
    }

    private void restoreMedia(String peerAddress, PeerMediaSnapshot snap) {
        synchronized (lifecycleLock) {
            if (snap.screen) activeScreenPeers.add(peerAddress);
            else activeScreenPeers.remove(peerAddress);
            if (snap.camera) activeCameraPeers.add(peerAddress);
            else activeCameraPeers.remove(peerAddress);
            if (snap.audio) activeAudioPeers.add(peerAddress);
            else activeAudioPeers.remove(peerAddress);
        }
    }

    public void startScreenShare(
            String peerAddress,
            int resultCode,
            Intent projectionData) {
        MultiDeviceManager manager = peers;
        if (manager == null || destroyed) {
            throw new IllegalStateException("Connection service not ready");
        }
        if (resultCode != android.app.Activity.RESULT_OK) {
            throw new SecurityException("Screen capture consent was not granted");
        }
        if (projectionData == null) {
            throw new IllegalArgumentException("projectionData");
        }
        if (checkSelfPermission(android.Manifest.permission.RECORD_AUDIO)
                != PackageManager.PERMISSION_GRANTED) {
            throw new SecurityException(
                    "Microphone permission is required for screen-share publishing");
        }

        DeviceSession target = manager.session(peerAddress);
        if (target == null) {
            throw new IllegalArgumentException("Peer is not connected");
        }
        if (!target.authenticated) {
            throw new SecurityException("Peer session is not authenticated");
        }

        ensureServiceStarted();
        PeerMediaSnapshot prev = snapshotMedia(peerAddress);
        synchronized (lifecycleLock) {
            activeScreenPeers.add(peerAddress);
            activeAudioPeers.add(peerAddress);
        }
        try {
            syncForegroundServiceType();
            rtc().startPublisher(target, projectionData, 1280, 720, 30);
            synchronized (lifecycleLock) {
                activeCameraPeers.remove(peerAddress);
            }
            syncForegroundServiceTypeSafe();
        } catch (RuntimeException error) {
            restoreMedia(peerAddress, prev);
            syncForegroundServiceTypeSafe();
            throw error;
        }
    }

    public void stopScreenShare(String peerAddress) {
        RtcPeerManager manager = rtc;
        if (manager != null && peerAddress != null) {
            manager.stop(peerAddress);
        }
        clearPeerMediaState(peerAddress);
    }

    public void startCameraShare(String peerAddress, boolean preferBack, int width, int height, int fps) {
        MultiDeviceManager manager = peers;
        if (manager == null || destroyed) {
            throw new IllegalStateException("Connection service not ready");
        }
        if (checkSelfPermission(android.Manifest.permission.CAMERA)
                != PackageManager.PERMISSION_GRANTED) {
            throw new SecurityException("CAMERA permission must be granted on this device first");
        }
        DeviceSession target = manager.session(peerAddress);
        if (target == null) {
            throw new IllegalArgumentException("Peer is not connected");
        }
        if (!target.authenticated) {
            throw new SecurityException("Peer session is not authenticated");
        }
        boolean includeMic = checkSelfPermission(android.Manifest.permission.RECORD_AUDIO)
                == PackageManager.PERMISSION_GRANTED;
        int safeW = Math.max(320, Math.min(1920, width));
        int safeH = Math.max(240, Math.min(1080, height));
        int safeFps = Math.max(10, Math.min(30, fps));

        ensureServiceStarted();
        PeerMediaSnapshot prev = snapshotMedia(peerAddress);
        synchronized (lifecycleLock) {
            activeCameraPeers.add(peerAddress);
            if (includeMic) {
                activeAudioPeers.add(peerAddress);
            }
        }
        try {
            syncForegroundServiceType();
            rtc().startCameraPublisher(target, preferBack, includeMic, safeW, safeH, safeFps);
            synchronized (lifecycleLock) {
                activeScreenPeers.remove(peerAddress);
                if (!includeMic) activeAudioPeers.remove(peerAddress);
            }
            syncForegroundServiceTypeSafe();
        } catch (RuntimeException error) {
            restoreMedia(peerAddress, prev);
            syncForegroundServiceTypeSafe();
            throw error;
        }
    }

    /**
     * Starts a transparent, explicitly authorized microphone-only stream.
     * Always runs with a visible foreground-service notification and Android's
     * system microphone privacy indicator. Never covert or hidden.
     */
    public void startAudioShare(String peerAddress) {
        MultiDeviceManager manager = peers;
        if (manager == null || destroyed) {
            throw new IllegalStateException("Connection service not ready");
        }
        if (checkSelfPermission(android.Manifest.permission.RECORD_AUDIO)
                != PackageManager.PERMISSION_GRANTED) {
            throw new SecurityException("RECORD_AUDIO permission must be granted on this device first");
        }
        DeviceSession target = manager.session(peerAddress);
        if (target == null) {
            throw new IllegalArgumentException("Peer is not connected");
        }
        if (!target.authenticated) {
            throw new SecurityException("Peer session is not authenticated");
        }

        ensureServiceStarted();
        PeerMediaSnapshot prev = snapshotMedia(peerAddress);
        synchronized (lifecycleLock) {
            activeAudioPeers.add(peerAddress);
        }
        try {
            syncForegroundServiceType();
            rtc().startAudioPublisher(target);
            synchronized (lifecycleLock) {
                activeScreenPeers.remove(peerAddress);
                activeCameraPeers.remove(peerAddress);
            }
            syncForegroundServiceTypeSafe();
        } catch (RuntimeException error) {
            restoreMedia(peerAddress, prev);
            syncForegroundServiceTypeSafe();
            throw error;
        }
    }

    private void clearPeerMediaState(String peerAddress) {
        boolean shouldStop;
        synchronized (lifecycleLock) {
            if (peerAddress != null) {
                activeScreenPeers.remove(peerAddress);
                activeCameraPeers.remove(peerAddress);
                activeAudioPeers.remove(peerAddress);
            }
            shouldStop = !hasAnyActiveMediaShareLocked() && !standbyActive && !wakeSessionActive;
        }
        if (shouldStop) {
            stopForegroundCompat();
            stopSelf();
        } else {
            syncForegroundServiceTypeSafe();
        }
    }

    private boolean hasAnyActiveMediaShareLocked() {
        return !activeScreenPeers.isEmpty()
                || !activeCameraPeers.isEmpty()
                || !activeAudioPeers.isEmpty();
    }

    private boolean hasAnyActiveMediaShare() {
        synchronized (lifecycleLock) {
            return hasAnyActiveMediaShareLocked();
        }
    }

    public boolean isStandbyRunning() {
        return standbyActive;
    }

    public void setStandbyEnabled(boolean enabled) {
        if (enabled) {
            Intent intent = new Intent(this, ConnectionService.class)
                    .setAction(ACTION_START_STANDBY);
            try {
                if (Build.VERSION.SDK_INT >= 26) startForegroundService(intent);
                else startService(intent);
            } catch (Exception error) {
                lastServiceError = formatError(error);
                throw new IllegalStateException("Could not start standby service", error);
            }
            PermissionsPrefs.setStandbyEnabled(this, true);
            synchronized (lifecycleLock) {
                standbyActive = true;
            }
            syncForegroundServiceTypeSafe();
        } else {
            PermissionsPrefs.setStandbyEnabled(this, false);
            boolean shouldStop;
            synchronized (lifecycleLock) {
                standbyActive = false;
                shouldStop = !hasAnyActiveMediaShareLocked() && !wakeSessionActive;
            }
            if (shouldStop) {
                stopForegroundCompat();
                stopSelf();
            } else {
                syncForegroundServiceTypeSafe();
            }
        }
    }

    private void syncForegroundServiceType() {
        boolean hasScreen;
        boolean hasCamera;
        boolean hasAudio;
        boolean standby;
        boolean wake;
        synchronized (lifecycleLock) {
            hasScreen = !activeScreenPeers.isEmpty();
            hasCamera = !activeCameraPeers.isEmpty();
            hasAudio = !activeAudioPeers.isEmpty();
            standby = standbyActive;
            wake = wakeSessionActive;
        }
        if (!hasScreen && !hasCamera && !hasAudio && !standby && !wake) {
            stopForegroundCompat();
            return;
        }
        Notification notif = notification(hasScreen || hasCamera, hasAudio, wake && !standby,
                hasScreen || hasCamera || hasAudio);
        if (Build.VERSION.SDK_INT < 29) {
            startForeground(NOTIFICATION_ID, notif);
            return;
        }
        int fgsType = ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE;
        boolean hasMicPerm = checkSelfPermission(android.Manifest.permission.RECORD_AUDIO)
                == PackageManager.PERMISSION_GRANTED;
        boolean hasCamPerm = checkSelfPermission(android.Manifest.permission.CAMERA)
                == PackageManager.PERMISSION_GRANTED;
        if (hasScreen) {
            fgsType |= ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PROJECTION;
            if (Build.VERSION.SDK_INT >= 30 && hasMicPerm) {
                fgsType |= ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE;
            }
        }
        if (hasCamera && Build.VERSION.SDK_INT >= 30 && hasCamPerm) {
            fgsType |= ServiceInfo.FOREGROUND_SERVICE_TYPE_CAMERA;
        }
        if (hasAudio && Build.VERSION.SDK_INT >= 30 && hasMicPerm) {
            fgsType |= ServiceInfo.FOREGROUND_SERVICE_TYPE_MICROPHONE;
        }
        startForeground(NOTIFICATION_ID, notif, fgsType);
    }

    private void postMinimalForegroundForImmediateStop() {
        try {
            Notification notif = notification(false, false, false, false);
            if (Build.VERSION.SDK_INT >= 29) {
                startForeground(
                        NOTIFICATION_ID,
                        notif,
                        ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE);
            } else {
                startForeground(NOTIFICATION_ID, notif);
            }
        } catch (Exception ignored) {}
    }

    private void stopForegroundCompat() {
        try {
            if (Build.VERSION.SDK_INT >= 24) {
                stopForeground(STOP_FOREGROUND_REMOVE);
            } else {
                stopForeground(true);
            }
        } catch (Exception ignored) {}
    }

    private void syncForegroundServiceTypeSafe() {
        try {
            syncForegroundServiceType();
        } catch (Exception error) {
            lastServiceError = formatError(error);
        }
    }

    private void downgradeForegroundServiceType() {
        synchronized (lifecycleLock) {
            activeScreenPeers.clear();
            activeCameraPeers.clear();
            activeAudioPeers.clear();
        }
        syncForegroundServiceTypeSafe();
    }

    public synchronized void startWifiDirect() {
        if (destroyed) return;
        if (wifiDirect != null) {
            if (!wifiDirect.isStarted()) {
                wifiDirect.start();
            }
            return;
        }

        try {
            wifiDirect = new WifiDirectPathManager(
                    this,
                    new WifiDirectPathManager.Listener() {
                        @Override public void onPeerDiscovered(
                                android.net.wifi.p2p.WifiP2pDevice device) {}

                        @Override public void onConnected(
                                android.net.wifi.p2p.WifiP2pInfo info,
                                Network network,
                                String ipv4) {
                            refreshCapabilities();
                        }

                        @Override public void onDisconnected() {
                            refreshCapabilities();
                        }

                        @Override public void onError(Exception error) {
                            lastServiceError = formatError(error);
                        }
                    });
            wifiDirect.start();
        } catch (Exception error) {
            lastServiceError = formatError(error);
            if (wifiDirect != null) {
                try { wifiDirect.close(); } catch (Exception ignored) {}
            }
            wifiDirect = null;
        }
    }

    public WifiDirectPathManager wifiDirect() {
        return wifiDirect;
    }

    public WifiAwarePathManager wifiAware() {
        return wifiAware;
    }

    public void startWifiAware() {
        if (destroyed) return;
        ensureBulkEndpoint();
        synchronized (this) {
            if (destroyed || wifiAware != null) return;
            TcpBulkEndpoint localBulk = bulk;
            if (localBulk == null || localBulk.port() <= 0) {
                throw new IllegalStateException("Bulk server is not available");
            }
            byte[] token = localBulk.authorizationToken();
            if (token == null) {
                throw new IllegalStateException("Bulk authorization key is not available");
            }

            try {
                wifiAware = new WifiAwarePathManager(
                        this,
                        localBulk.port(),
                        token,
                        new WifiAwarePathManager.Listener() {
                            @Override public void onPathAvailable(
                                    Network network,
                                    String localIpv6,
                                    int peerPort) {
                                refreshCapabilities();
                            }

                            @Override public void onPathLost() {
                                refreshCapabilities();
                            }

                            @Override public void onError(Exception error) {
                                lastServiceError = formatError(error);
                            }
                        });
                wifiAware.start();
            } catch (Exception error) {
                if (wifiAware != null) {
                    try { wifiAware.close(); } catch (Exception ignored) {}
                }
                wifiAware = null;
                throw new IllegalStateException("Could not start Wi-Fi Aware transport", error);
            } finally {
                Arrays.fill(token, (byte) 0);
            }
        }
    }

    public boolean hasBluetoothConnectPermission() {
        return Build.VERSION.SDK_INT < 31
                || checkSelfPermission(android.Manifest.permission.BLUETOOTH_CONNECT)
                == PackageManager.PERMISSION_GRANTED;
    }

    @SuppressWarnings("deprecation")
    private BluetoothAdapter resolveBluetoothAdapter() {
        try {
            android.bluetooth.BluetoothManager bm =
                    getSystemService(android.bluetooth.BluetoothManager.class);
            if (bm != null) {
                BluetoothAdapter adapter = bm.getAdapter();
                if (adapter != null) return adapter;
            }
        } catch (RuntimeException error) {
            lastServiceError = formatError(error);
        }
        try {
            return BluetoothAdapter.getDefaultAdapter();
        } catch (RuntimeException error) {
            lastServiceError = formatError(error);
            return null;
        }
    }

    private void registerCapabilitySafe(
            java.util.function.Supplier<com.jeevesh415.blutoothconnector.capability.Capability> factory) {
        try {
            registry.register(factory.get());
        } catch (RuntimeException error) {
            android.util.Log.w("HiveService", "Capability unavailable: " + formatError(error));
            lastServiceError = formatError(error);
        }
    }

    private synchronized void ensureBluetoothBulkStarted() {
        if (destroyed || !hasBluetoothConnectPermission()) return;
        BluetoothAdapter adapter = bluetoothAdapter;
        if (adapter == null) return;
        if (bluetoothBulk != null && bluetoothBulk.available()) return;
        if (bluetoothBulk != null) {
            try { bluetoothBulk.close(); } catch (Exception ignored) {}
        }
        bluetoothBulk = new BluetoothL2capBulkTransport(adapter);
        try {
            bluetoothBulk.start(
                    new File(getFilesDir(), "transfers"),
                    new BluetoothL2capBulkTransport.Listener() {
                        @Override public void onTransferComplete(File file) {}

                        @Override public void onError(Exception error) {
                            lastServiceError = formatError(error);
                        }
                    });
        } catch (RuntimeException error) {
            lastServiceError = formatError(error);
        }
    }

    @Override public void onCreate() {
        super.onCreate();
        createNotificationChannel();

        synchronized (lifecycleLock) {
            standbyActive = PermissionsPrefs.isStandbyEnabled(this);
        }
        if (standbyActive) {
            syncForegroundServiceTypeSafe();
        }

        registerCapabilitySafe(DeviceInfoCapability::new);
        registerCapabilitySafe(() -> new DeviceStateCapability(this));
        registerCapabilitySafe(RemoteControlCapability::new);
        registerCapabilitySafe(() -> new AppControlCapability(this));
        registerCapabilitySafe(() -> new DevicePolicyCapability(this));
        registerCapabilitySafe(UiInspectCapability::new);
        registerCapabilitySafe(() -> new SensorControlCapability(this));
        registerCapabilitySafe(() -> new FlashlightCapability(this));
        registerCapabilitySafe(() -> new ClipboardCapability(this));
        registerCapabilitySafe(() -> new RingPhoneCapability(this));
        registerCapabilitySafe(() -> new TransferFilesCapability(this));

        BluetoothAdapter adapter = resolveBluetoothAdapter();
        this.bluetoothAdapter = adapter;
        ensureBulkEndpoint();
        if (adapter == null) {
            lastServiceError = "Bluetooth adapter unavailable";
            registerNetworkTopologyMonitor();
            return;
        }

        try {
            peers = new MultiDeviceManager(
                    this,
                    adapter,
                    new MultiDeviceManager.Listener() {
                        @Override public void onConnected(DeviceSession session) {
                            wakeHandler.removeCallbacks(wakeStopRunnable);
                            // Capabilities are withheld until the signed handshake completes.
                        }

                        @Override public void onFrame(DeviceSession session, Frame frame) {
                            handleFrame(session, frame);
                        }

                        @Override public void onDisconnected(
                                DeviceSession session,
                                Exception error) {
                            RtcPeerManager localRtc = rtc;
                            if (localRtc != null) {
                                localRtc.stop(session.address());
                            }
                            clearPeerMediaState(session.address());
                            boolean scheduleGrace;
                            synchronized (lifecycleLock) {
                                MultiDeviceManager mgr = peers;
                                scheduleGrace = wakeSessionActive && !standbyActive
                                        && !hasAnyActiveMediaShareLocked()
                                        && (mgr == null || mgr.sessions().isEmpty());
                            }
                            if (scheduleGrace) {
                                wakeHandler.removeCallbacks(wakeStopRunnable);
                                wakeHandler.postDelayed(wakeStopRunnable, WAKE_DISCONNECT_GRACE_MS);
                            }
                        }

                        @Override public void onConnectError(
                                BluetoothDevice device,
                                Exception error) {
                            lastServiceError = formatError(error);
                        }
                    });
        } catch (RuntimeException error) {
            android.util.Log.e("HiveService", "MultiDeviceManager init failed", error);
            lastServiceError = formatError(error);
            peers = null;
        }

        // Defer Bluetooth socket accept startup until runtime permission is granted.
        registerBluetoothStateMonitor();
        if (hasBluetoothConnectPermission()) {
            runAsync(this::ensureReceiverListening);
        }
        commandExecutor.execute(this::ensureInternetPrimary);
        registerNetworkTopologyMonitor();
    }

    private void ensureInternetPrimary() {
        MultiDeviceManager manager = peers;
        if (manager == null) return;
        try {
            com.jeevesh415.blutoothconnector.internet.HiveNetBridge.installContext(this);
            java.io.File secret = new java.io.File(getFilesDir(), "hive-iroh.key");
            java.io.File inbox = hiveInboxDir();
            String started = com.jeevesh415.blutoothconnector.internet.HiveNetBridge.start(secret, inbox);
            if (started != null && !started.startsWith("ERR:")) {
                for (com.jeevesh415.blutoothconnector.internet.PairingStore.Peer peer
                        : com.jeevesh415.blutoothconnector.internet.PairingStore.list(this)) {
                    if (peer.endpointId != null && !peer.endpointId.isEmpty()) {
                        com.jeevesh415.blutoothconnector.internet.HiveNetBridge.allow(peer.endpointId);
                    }
                }
                irohEndpointId = started;
                if (com.jeevesh415.blutoothconnector.hive.HiveMembership.isEnrolled(this)) {
                    com.jeevesh415.blutoothconnector.internet.HiveNetBridge.hiveSetPublic(
                            com.jeevesh415.blutoothconnector.hive.HiveMembership.publicKeyHex(this));
                }
                internetStatus = "Internet ready • iroh " + started;
                startIrohSessionPump(manager);
                startHiveScreenPump();
            } else if (started != null) {
                internetStatus = started;
            }
        } catch (Exception error) {
            lastServiceError = formatError(error);
        }
        if (internetPresence == null) {
            internetPresence = new com.jeevesh415.blutoothconnector.internet.InternetPresence(
                    this,
                    manager,
                    status -> internetStatus = status);
            internetPresence.start();
        }
    }

    private java.io.File hiveInboxDir() {
        java.io.File inbox = new java.io.File(getFilesDir(), "transfers");
        //noinspection ResultOfMethodCallIgnored
        inbox.mkdirs();
        return inbox;
    }

    public java.io.File inboxDir() {
        return hiveInboxDir();
    }

    private void startIrohSessionPump(MultiDeviceManager manager) {
        commandExecutor.execute(() -> {
            while (!destroyed) {
                try {
                    String incoming = com.jeevesh415.blutoothconnector.internet.HiveNetBridge.pollIncomingSession();
                    if (incoming != null && !incoming.isEmpty()) {
                        String[] parts = incoming.split("\\|", 2);
                        long sessionId = Long.parseLong(parts[0]);
                        String peerId = parts.length > 1 ? parts[1] : "";
                        String name = peerId;
                        String kind = "phone";
                        for (com.jeevesh415.blutoothconnector.internet.PairingStore.Peer peer
                                : com.jeevesh415.blutoothconnector.internet.PairingStore.list(this)) {
                            if (peerId.equals(peer.endpointId)) {
                                name = peer.name;
                                kind = peer.kind;
                                break;
                            }
                        }
                        com.jeevesh415.blutoothconnector.internet.IrohSessionStream stream =
                                new com.jeevesh415.blutoothconnector.internet.IrohSessionStream(sessionId);
                        manager.attachIrohSession("iroh:" + peerId, name, stream.input(), stream.output(), true);
                    } else {
                        Thread.sleep(150);
                    }
                } catch (Exception ignored) {
                    try { Thread.sleep(300); } catch (InterruptedException e) { return; }
                }
            }
        });
    }

    private void startHiveScreenPump() {
        if (hiveScreen == null) hiveScreen = new com.jeevesh415.blutoothconnector.media.HiveScreenPublisher(this);
        commandExecutor.execute(() -> {
            while (!destroyed) {
                try {
                    if (hiveScreen != null) hiveScreen.requestConsentIfNeeded();
                    Thread.sleep(500);
                } catch (InterruptedException e) {
                    return;
                } catch (Exception ignored) {}
            }
        });
    }

    public void startHiveScreenShare(int resultCode, Intent projectionData) {
        if (hiveScreen == null) hiveScreen = new com.jeevesh415.blutoothconnector.media.HiveScreenPublisher(this);
        synchronized (lifecycleLock) {
            activeScreenPeers.add("hive-controller");
        }
        ensureServiceStarted();
        syncForegroundServiceType();
        if (!hiveScreen.start(resultCode, projectionData)) {
            synchronized (lifecycleLock) {
                activeScreenPeers.remove("hive-controller");
            }
        }
        syncForegroundServiceTypeSafe();
    }

    public void connectInternetPeer(com.jeevesh415.blutoothconnector.internet.PairingStore.Peer peer) {
        if (peer == null || peer.endpointId == null || peer.endpointId.isEmpty()) return;
        MultiDeviceManager manager = peers;
        if (manager == null) return;
        com.jeevesh415.blutoothconnector.internet.HiveNetBridge.allow(peer.endpointId);
        if (peer.desktop() || peer.server() || peer.screen()) return;
        manager.connectIroh(peer.endpointId, peer.name);
    }

    public String internetStatus() {
        return internetStatus;
    }

    @SuppressWarnings("MissingPermission")
    private synchronized void registerNetworkTopologyMonitor() {
        if (destroyed || networkCallback != null) return;

        connectivityManager = getSystemService(ConnectivityManager.class);
        if (connectivityManager == null) return;

        networkCallback = new ConnectivityManager.NetworkCallback() {
            @Override public void onAvailable(Network network) {
                refreshCapabilities();
            }

            @Override public void onLost(Network network) {
                refreshCapabilities();
            }

            @Override public void onLinkPropertiesChanged(
                    Network network,
                    android.net.LinkProperties properties) {
                refreshCapabilities();
            }
        };

        try {
            connectivityManager.registerNetworkCallback(
                    new NetworkRequest.Builder().build(),
                    networkCallback);
        } catch (Exception error) {
            networkCallback = null;
        }
    }

    private synchronized void unregisterNetworkTopologyMonitor() {
        if (connectivityManager == null || networkCallback == null) return;
        try {
            connectivityManager.unregisterNetworkCallback(networkCallback);
        } catch (Exception ignored) {}
        networkCallback = null;
        connectivityManager = null;
    }

    public void ensureBulkEndpoint() {
        TcpBulkEndpoint candidate;
        synchronized (this) {
            if (destroyed || bulk != null) return;
            candidate = new TcpBulkEndpoint();
            try {
                candidate.start(
                        new File(getFilesDir(), "transfers"),
                        new TcpBulkEndpoint.Listener() {
                            @Override public void onTransferComplete(File file) {}

                            @Override public void onError(Exception error) {
                                lastServiceError = formatError(error);
                            }
                        });
                bulk = candidate;
            } catch (Exception error) {
                lastServiceError = formatError(error);
                try { candidate.close(); } catch (Exception ignored) {}
                return;
            }
        }
        refreshCapabilities();
    }

    public void refreshCapabilities() {
        refreshCapabilities(false);
    }

    public void refreshCapabilitiesAndRotateBulkToken() {
        refreshCapabilities(true);
    }

    private void refreshCapabilities(boolean rotateBulkToken) {
        if (destroyed) return;
        if (rotateBulkToken) {
            WifiAwarePathManager awareToClose;
            synchronized (this) {
                if (destroyed) return;
                if (bluetoothBulk != null) bluetoothBulk.rotateAuthorizationToken();
                if (bulk != null) bulk.rotateAuthorizationToken();
                awareToClose = wifiAware;
                wifiAware = null;
            }
            if (awareToClose != null) {
                try { awareToClose.close(); } catch (Exception ignored) {}
            }
        }

        // Never write capabilities on the caller thread (main looper / NetworkCallback).
        runAsync(() -> {
            MultiDeviceManager manager = peers;
            if (manager == null || destroyed) return;
            for (DeviceSession session : manager.sessions()) {
                if (session.authenticated) {
                    sendCapabilities(session);
                }
            }
        });
    }

    private void handleFrame(DeviceSession session, Frame frame) {
        try {
            if (Protocol.HELLO.equals(frame.type)) {
                handleHello(session, frame);
                return;
            }
            if (Protocol.AUTH.equals(frame.type)) {
                handleAuth(session, frame);
                return;
            }
            if (Protocol.AUTH_OK.equals(frame.type)) {
                handleAuthOk(session, frame);
                return;
            }
            if (Protocol.PAIR_INTERNET.equals(frame.type)) {
                if (!session.authenticated) {
                    throw new SecurityException("Internet pairing requires an authenticated session");
                }
                handlePairInternet(session, frame);
                return;
            }
            if (Protocol.HIVE_CHALLENGE.equals(frame.type)
                    || Protocol.HIVE_PROOF.equals(frame.type)
                    || Protocol.HIVE_ENROLL.equals(frame.type)) {
                if (!session.authenticated) {
                    throw new SecurityException("Hive frames require an authenticated session");
                }
                handleHiveFrame(session, frame);
                return;
            }

            if (!session.authenticated) {
                throw new SecurityException("Session is not authenticated");
            }
            if (!session.replayGuard.accept(frame.sequence)) {
                throw new SecurityException("Replay or out-of-order frame rejected");
            }

            if (Protocol.CAPABILITIES.equals(frame.type)) {
                MultiDeviceManager manager = peers;
                if (manager != null) {
                    manager.updateAuthenticatedCapabilities(session, frame);
                }
                syncAwarePeerKey(session, frame);
                return;
            }

            if (Protocol.PONG.equals(frame.type)) {
                MultiDeviceManager manager = peers;
                if (manager != null) {
                    manager.updateAuthenticatedPong(session, frame);
                }
                return;
            }

            if (Protocol.PING.equals(frame.type)) {
                session.sendSequenced(
                        Protocol.VERSION,
                        Protocol.PONG,
                        System.currentTimeMillis(),
                        new JSONObject().put("t0", frame.payload.optLong("t0", 0)));
                return;
            }

            if (Protocol.RTC_CAMERA_START.equals(frame.type)) {
                if (com.jeevesh415.blutoothconnector.hive.HiveMembership.isEnrolled(this) && !session.hiveProved) {
                    throw new SecurityException("Controller proof of the hive code is required");
                }
                if (!RemoteControlAuthorization.isAuthorized(this, session.address())) {
                    throw new SecurityException("Peer is not authorized for remote camera access");
                }
                boolean preferBack = !"front".equalsIgnoreCase(frame.payload.optString("facing", "back"));
                int width = frame.payload.optInt("width", 1280);
                int height = frame.payload.optInt("height", 720);
                int fps = frame.payload.optInt("fps", 30);
                startCameraShare(session.address(), preferBack, width, height, fps);
                return;
            }

            if (Protocol.RTC_AUDIO_START.equals(frame.type)) {
                if (com.jeevesh415.blutoothconnector.hive.HiveMembership.isEnrolled(this) && !session.hiveProved) {
                    throw new SecurityException("Controller proof of the hive code is required");
                }
                if (!RemoteControlAuthorization.isAuthorized(this, session.address())) {
                    throw new SecurityException("Peer is not authorized for microphone sharing");
                }
                startAudioShare(session.address());
                return;
            }

            if (Protocol.RTC_OFFER.equals(frame.type)
                    || Protocol.RTC_ANSWER.equals(frame.type)
                    || Protocol.RTC_ICE.equals(frame.type)
                    || Protocol.RTC_CONTROL.equals(frame.type)
                    || Protocol.RTC_CAMERA_SWITCH.equals(frame.type)
                    || Protocol.RTC_PAUSE.equals(frame.type)
                    || Protocol.RTC_QUALITY.equals(frame.type)
                    || Protocol.RTC_STOP.equals(frame.type)) {
                if (com.jeevesh415.blutoothconnector.hive.HiveMembership.isEnrolled(this) && !session.hiveProved) {
                    throw new SecurityException("Controller proof of the hive code is required");
                }
                if ((Protocol.RTC_CONTROL.equals(frame.type)
                        || Protocol.RTC_CAMERA_SWITCH.equals(frame.type)
                        || Protocol.RTC_PAUSE.equals(frame.type)
                        || Protocol.RTC_QUALITY.equals(frame.type))
                        && !RemoteControlAuthorization.isAuthorized(this, session.address())) {
                    throw new SecurityException("Peer is not authorized for remote control");
                }
                rtc().handle(session, frame);
                return;
            }

            if (Protocol.COMMAND.equals(frame.type)) {
                if (com.jeevesh415.blutoothconnector.hive.HiveMembership.isEnrolled(this)
                        && !session.hiveProved) {
                    throw new SecurityException("Controller proof of the hive code is required");
                }
                if (!runAsync(() -> handleCommand(session, frame))) {
                    throw new IllegalStateException("Service busy; command rejected");
                }
            }
        } catch (Exception error) {
            sendProtocolError(session, frame, error);
        }
    }

    private void handleHello(DeviceSession session, Frame frame) throws Exception {
        String encodedKey = frame.payload.optString("identityKey", "");
        String encodedNonce = frame.payload.optString("authNonce", "");
        String encodedEphKey = frame.payload.optString("ephKey", "");
        if (encodedKey.isEmpty() || encodedNonce.isEmpty() || encodedEphKey.isEmpty()) {
            throw new SecurityException("Peer did not present complete application identity and ephemeral key");
        }

        byte[] remoteKey = Base64.getDecoder().decode(encodedKey);
        byte[] remoteNonce = Base64.getDecoder().decode(encodedNonce);
        byte[] remoteEphKey = Base64.getDecoder().decode(encodedEphKey);
        if (remoteKey.length == 0
                || remoteKey.length > SessionAuthenticator.MAX_PUBLIC_KEY_BYTES
                || remoteNonce.length != SessionAuthenticator.NONCE_BYTES
                || SessionAuthenticator.parseAndValidateP256PublicKey(remoteKey) == null
                || SessionAuthenticator.parseAndValidateP256PublicKey(remoteEphKey) == null) {
            throw new SecurityException("Invalid peer identity or ephemeral P-256 key material");
        }

        if (session.remoteIdentityKey != null
                || session.remoteAuthNonce != null
                || session.remoteEphemeralKey != null
                || session.localAuthSent) {
            if (session.remoteIdentityKey == null
                    || session.remoteAuthNonce == null
                    || session.remoteEphemeralKey == null
                    || !MessageDigest.isEqual(session.remoteIdentityKey, remoteKey)
                    || !MessageDigest.isEqual(session.remoteAuthNonce, remoteNonce)
                    || !MessageDigest.isEqual(session.remoteEphemeralKey, remoteEphKey)) {
                throw new SecurityException(
                        "Peer attempted to renegotiate an authenticated identity");
            }
            if (session.authenticated || session.localAuthSent) {
                return;
            }
        }

        String identityKey = SessionAuthenticator.identityPeerKey(remoteKey);
        byte[] pinnedById = SessionAuthenticator.pinnedPeer(this, identityKey);
        if (pinnedById != null && !MessageDigest.isEqual(pinnedById, remoteKey)) {
            throw new SecurityException("Peer application identity changed");
        }
        byte[] pinnedByAddr = SessionAuthenticator.pinnedPeer(this, session.address());
        if (pinnedByAddr != null && !MessageDigest.isEqual(pinnedByAddr, remoteKey)) {
            throw new SecurityException("Peer application identity changed");
        }

        session.remoteIdentityKey = remoteKey;
        session.remoteAuthNonce = remoteNonce;
        session.remoteEphemeralKey = remoteEphKey;
        String hiveId = frame.payload.optString("hiveId", "");
        if (!hiveId.isEmpty()) session.remoteHiveId = hiveId;
        sendAuth(session);
    }

    private void sendAuth(DeviceSession session) throws Exception {
        byte[] remoteKey = session.remoteIdentityKey;
        byte[] remoteNonce = session.remoteAuthNonce;
        byte[] remoteEphKey = session.remoteEphemeralKey;
        java.security.KeyPair localEph = session.localEphemeralKeyPair;
        if (remoteKey == null || remoteNonce == null || remoteEphKey == null || localEph == null) {
            return;
        }

        byte[] localKey = SessionAuthenticator.publicKey(this);
        byte[] localEphPub = localEph.getPublic().getEncoded();
        byte[] transcript = SessionAuthenticator.transcript(
                localKey, session.localAuthNonce, localEphPub,
                remoteKey, remoteNonce, remoteEphKey);
        byte[] signature = SessionAuthenticator.sign(this, transcript);

        session.sendSequenced(
                Protocol.VERSION,
                Protocol.AUTH,
                System.currentTimeMillis(),
                new JSONObject()
                        .put("identityKey", Base64.getEncoder().encodeToString(localKey))
                        .put("signature", Base64.getEncoder().encodeToString(signature)));
        session.localAuthSent = true;
        Arrays.fill(localKey, (byte) 0);
        Arrays.fill(transcript, (byte) 0);
        Arrays.fill(signature, (byte) 0);
    }

    private void handleAuth(DeviceSession session, Frame frame) throws Exception {
        if (session.remoteAuthVerified) return;
        if (session.remoteIdentityKey == null
                || session.remoteAuthNonce == null
                || session.remoteEphemeralKey == null
                || session.localEphemeralKeyPair == null) {
            throw new SecurityException("AUTH before HELLO");
        }

        byte[] presentedKey = Base64.getDecoder().decode(
                frame.payload.optString("identityKey", ""));
        byte[] signature = Base64.getDecoder().decode(
                frame.payload.optString("signature", ""));
        if (!MessageDigest.isEqual(presentedKey, session.remoteIdentityKey)) {
            throw new SecurityException("AUTH identity does not match HELLO");
        }

        byte[] localKey = SessionAuthenticator.publicKey(this);
        byte[] localEphPub = session.localEphemeralKeyPair.getPublic().getEncoded();
        byte[] transcript = SessionAuthenticator.transcript(
                localKey, session.localAuthNonce, localEphPub,
                session.remoteIdentityKey, session.remoteAuthNonce, session.remoteEphemeralKey);
        byte[][] sessionKeys = null;
        try {
            if (!SessionAuthenticator.verify(presentedKey, transcript, signature)) {
                throw new SecurityException("Peer identity signature invalid");
            }
            String pinKey = session.isIpSession()
                    ? SessionAuthenticator.identityPeerKey(presentedKey)
                    : session.address();
            SessionAuthenticator.pinPeer(this, pinKey, presentedKey);

            sessionKeys = SessionAuthenticator.deriveSessionKeys(
                    session.localEphemeralKeyPair.getPrivate(),
                    session.remoteEphemeralKey,
                    localKey,
                    presentedKey,
                    transcript);
            // Install RX key before sending AUTH_OK so peer's encrypted CAPABILITIES can arrive safely.
            if (!session.irohTransport) session.connection.setPendingRxKey(sessionKeys[1]);

            // Send AUTH_OK in plaintext before switching TX to AES-256-GCM.
            session.sendSequenced(
                    Protocol.VERSION,
                    Protocol.AUTH_OK,
                    System.currentTimeMillis(),
                    new JSONObject().put(
                            "fingerprint",
                            SessionAuthenticator.publicKeyFingerprint(localKey)));
            if (!session.irohTransport) session.connection.enableTxEncryption(sessionKeys[0]);
            session.remoteAuthVerified = true;
            maybeAuthenticate(session);
        } finally {
            Arrays.fill(localKey, (byte) 0);
            Arrays.fill(transcript, (byte) 0);
            Arrays.fill(signature, (byte) 0);
            if (sessionKeys != null) {
                Arrays.fill(sessionKeys[0], (byte) 0);
                Arrays.fill(sessionKeys[1], (byte) 0);
            }
        }
    }

    private void handleAuthOk(DeviceSession session, Frame frame) {
        if (!session.localAuthSent) {
            throw new SecurityException("AUTH_OK before local AUTH sent");
        }
        if (session.authOkReceived) return;
        byte[] remoteKey = session.remoteIdentityKey;
        if (remoteKey == null) {
            throw new SecurityException("AUTH_OK without peer identity");
        }
        String expectedFp = SessionAuthenticator.publicKeyFingerprint(remoteKey);
        String actualFp = frame.payload.optString("fingerprint", "");
        if (!expectedFp.equalsIgnoreCase(actualFp)) {
            throw new SecurityException("AUTH_OK fingerprint mismatch");
        }
        session.authOkReceived = true;
        maybeAuthenticate(session);
    }

    private void maybeAuthenticate(DeviceSession session) {
        if (!session.authenticated
                && session.localAuthSent
                && session.remoteAuthVerified
                && session.authOkReceived) {
            if (!session.irohTransport) session.connection.requireEncryptedRx();
            if (session.isIpSession() && session.remoteIdentityKey != null) {
                MultiDeviceManager manager = peers;
                if (manager != null) {
                    manager.rekeySession(session, SessionAuthenticator.identityPeerKey(session.remoteIdentityKey));
                }
            }
            session.clearEphemeralKeys();
            session.authenticated = true;
            boolean enrolled = com.jeevesh415.blutoothconnector.hive.HiveMembership.isEnrolled(this);
            runAsync(() -> sendCapabilities(session));
            if (!enrolled || session.hiveProved) {
                offerInternetPairing(session);
            }
            offerHiveChallenge(session);
        }
    }

    private void offerHiveChallenge(DeviceSession session) {
        if (!com.jeevesh415.blutoothconnector.hive.HiveMembership.isEnrolled(this)) return;
        try {
            byte[] nonce = com.jeevesh415.blutoothconnector.internet.InternetCrypto.randomBytes(16);
            session.hiveNonceHex = com.jeevesh415.blutoothconnector.hive.HiveMembership.hex(nonce);
            session.sendSequenced(
                    Protocol.VERSION,
                    Protocol.HIVE_CHALLENGE,
                    System.currentTimeMillis(),
                    new JSONObject().put("nonce", session.hiveNonceHex));
        } catch (Exception ignored) {}
    }

    private void offerHiveEnrollment(DeviceSession session) {
        if (!com.jeevesh415.blutoothconnector.hive.ControllerAccessGate.isControllerUnlocked(this)
                || !com.jeevesh415.blutoothconnector.hive.HiveMembership.hasControllerCode()) {
            return;
        }
        try {
            String[] parts = com.jeevesh415.blutoothconnector.hive.HiveMembership.enrollPayload(this).split("\\|", -1);
            if (parts.length < 4) return;
            session.sendSequenced(
                    Protocol.VERSION,
                    Protocol.HIVE_ENROLL,
                    System.currentTimeMillis(),
                    new JSONObject()
                            .put("salt", parts[0])
                            .put("pub", parts[1])
                            .put("topic", parts[2])
                            .put("bootstrap", parts[3]));
        } catch (Exception ignored) {}
    }

    private void handleHiveFrame(DeviceSession session, Frame frame) throws Exception {
        if (Protocol.HIVE_ENROLL.equals(frame.type)) {
            if (!session.authenticated) {
                throw new SecurityException("Hive enrollment requires an authenticated session");
            }
            throw new SecurityException("Enroll this device by entering the hive code on the device itself");
        }
        if (Protocol.HIVE_CHALLENGE.equals(frame.type)) {
            if (!com.jeevesh415.blutoothconnector.hive.ControllerAccessGate.isControllerUnlocked(this)) return;
            String nonce = frame.payload.optString("nonce", "");
            String nodeId = session.address() == null ? "" : session.address();
            String controllerId = irohEndpointId == null ? "" : irohEndpointId;
            String signature = com.jeevesh415.blutoothconnector.hive.HiveMembership.signProof(
                    this, nonce, nodeId, controllerId);
            if (signature == null || signature.isEmpty() || signature.startsWith("ERR:")) return;
            session.sendSequenced(
                    Protocol.VERSION,
                    Protocol.HIVE_PROOF,
                    System.currentTimeMillis(),
                    new JSONObject()
                            .put("sig", signature)
                            .put("controller", controllerId)
                            .put("node", nodeId));
            return;
        }
        if (Protocol.HIVE_PROOF.equals(frame.type)) {
            String nonce = session.hiveNonceHex == null ? "" : session.hiveNonceHex;
            session.hiveNonceHex = null;
            if (nonce.isEmpty()) {
                throw new SecurityException("Unexpected hive proof without active challenge");
            }
            String signature = frame.payload.optString("sig", "");
            String controllerId = frame.payload.optString("controller", "");
            String nodeId = frame.payload.optString("node", session.address());
            if (!com.jeevesh415.blutoothconnector.hive.HiveMembership.verifyProof(
                    this, signature, nonce, nodeId, controllerId)) {
                throw new SecurityException("Hive controller proof rejected");
            }
            session.hiveProved = true;
            RemoteControlAuthorization.authorize(this, session.address());
            BulkTransferAuthorization.authorize(this, session.address());
            offerInternetPairing(session);
            refreshCapabilities();
        }
    }

    private void offerInternetPairing(DeviceSession session) {
        try {
            String peerId = session.remoteHiveId;
            if (peerId == null || peerId.isEmpty()) {
                peerId = session.address();
            }
            String remoteEndpoint = "";
            if (session.address() != null && session.address().startsWith("iroh:")) {
                remoteEndpoint = session.address().substring(5);
            }
            com.jeevesh415.blutoothconnector.internet.PairingStore.Peer existing = findPairing(peerId, remoteEndpoint);
            byte[] secret = existing != null
                    ? existing.secret
                    : com.jeevesh415.blutoothconnector.internet.InternetCrypto.randomBytes(32);
            String endpoint = existing != null && existing.endpointId != null && !existing.endpointId.isEmpty()
                    ? existing.endpointId
                    : remoteEndpoint;
            String kind = existing != null ? existing.kind : "phone";
            com.jeevesh415.blutoothconnector.internet.PairingStore.put(
                    this,
                    new com.jeevesh415.blutoothconnector.internet.PairingStore.Peer(
                            peerId,
                            session.displayName() == null ? peerId : session.displayName(),
                            secret,
                            session.tcpHost,
                            session.tcpPort,
                            endpoint,
                            kind));
            session.sendSequenced(
                    Protocol.VERSION,
                    Protocol.PAIR_INTERNET,
                    System.currentTimeMillis(),
                    new JSONObject()
                            .put("hiveId", com.jeevesh415.blutoothconnector.hive.DeviceIdentity.getHiveId(this))
                            .put("secret", android.util.Base64.encodeToString(secret, android.util.Base64.NO_WRAP))
                            .put("endpointId", irohEndpointId == null ? "" : irohEndpointId));
        } catch (Exception ignored) {}
    }

    private void handlePairInternet(DeviceSession session, Frame frame) throws Exception {
        String peerId = frame.payload.optString("hiveId", session.remoteHiveId);
        String encoded = frame.payload.optString("secret", "");
        if (peerId == null || peerId.isEmpty() || encoded.isEmpty()) {
            throw new SecurityException("Internet pairing payload missing");
        }
        byte[] secret = android.util.Base64.decode(encoded, android.util.Base64.DEFAULT);
        if (secret.length != 32) {
            throw new SecurityException("Internet pairing secret invalid");
        }
        session.remoteHiveId = peerId;
        String endpoint = frame.payload.optString("endpointId", "");
        if (endpoint.isEmpty() && session.address() != null && session.address().startsWith("iroh:")) {
            endpoint = session.address().substring(5);
        }
        com.jeevesh415.blutoothconnector.internet.PairingStore.Peer existing = findPairing(peerId, endpoint);
        if ((endpoint == null || endpoint.isEmpty()) && existing != null) {
            endpoint = existing.endpointId;
        }
        if (existing != null && existing.secret != null && existing.secret.length == 32
                && !java.security.MessageDigest.isEqual(existing.secret, secret)
                && existing.endpointId != null && !existing.endpointId.isEmpty()) {
            secret = existing.secret;
        }
        com.jeevesh415.blutoothconnector.internet.PairingStore.put(
                this,
                new com.jeevesh415.blutoothconnector.internet.PairingStore.Peer(
                        peerId,
                        session.displayName() == null ? peerId : session.displayName(),
                        secret,
                        session.tcpHost,
                        session.tcpPort,
                        endpoint,
                        existing == null ? "phone" : existing.kind));
        if (endpoint != null && !endpoint.isEmpty()) {
            com.jeevesh415.blutoothconnector.internet.HiveNetBridge.allow(endpoint);
        }
    }

    private com.jeevesh415.blutoothconnector.internet.PairingStore.Peer findPairing(
            String hiveId, String endpointId) {
        for (com.jeevesh415.blutoothconnector.internet.PairingStore.Peer peer
                : com.jeevesh415.blutoothconnector.internet.PairingStore.list(this)) {
            if (hiveId != null && hiveId.equals(peer.hiveId)) return peer;
            if (endpointId != null && !endpointId.isEmpty() && endpointId.equals(peer.endpointId)) {
                return peer;
            }
        }
        return null;
    }

    private void syncAwarePeerKey(DeviceSession session, Frame frame) {
        WifiAwarePathManager localAware = wifiAware;
        if (localAware == null) return;
        if (com.jeevesh415.blutoothconnector.hive.HiveMembership.isEnrolled(this) && !session.hiveProved) {
            return;
        }
        if (!BulkTransferAuthorization.isAuthorized(this, session.address())) {
            return;
        }
        JSONArray endpoints = frame.payload.optJSONArray("bulkEndpoints");
        if (endpoints == null) return;

        for (int i = 0; i < endpoints.length(); i++) {
            JSONObject item = endpoints.optJSONObject(i);
            if (item == null || !"wifi-aware".equals(item.optString("transport", ""))) {
                continue;
            }
            String encoded = item.optString("token", "");
            if (encoded.isEmpty()) return;
            try {
                byte[] remoteToken = BulkTransferProtocol.decodeToken(encoded);
                localAware.setPeerBulkToken(remoteToken);
                Arrays.fill(remoteToken, (byte) 0);
            } catch (Exception ignored) {}
            return;
        }
    }

    private void sendProtocolError(DeviceSession session, Frame frame, Exception error) {
        try {
            String requestId = frame == null ? "" : frame.payload.optString("requestId", "");
            if (requestId.length() > MAX_ECHOED_REQUEST_ID) {
                requestId = "";
            }
            session.sendSequenced(
                    Protocol.VERSION,
                    Protocol.ERROR,
                    System.currentTimeMillis(),
                    new JSONObject()
                            .put("requestId", requestId)
                            .put("status", "error")
                            .put("code", "ROUTER_ERROR")
                            .put("message", formatError(error)));
        } catch (Exception ignored) {}
        if (session != null && !session.authenticated) {
            MultiDeviceManager manager = peers;
            if (manager != null) {
                manager.closeUnauthenticated(session, error);
            }
        }
    }

    private void handleCommand(DeviceSession session, Frame frame) {
        synchronized (session.commandLock) {
            try {
                Frame result = router.route(frame, session.address(), this);
                session.sendSequenced(
                        result.version,
                        result.type,
                        result.timestampMs,
                        result.payload);
            } catch (Exception error) {
                sendProtocolError(session, frame, error);
            }
        }
    }

    private void sendCapabilities(DeviceSession session) {
        try {
            WifiDirectPathManager localDirect = wifiDirect;
            WifiAwarePathManager localAware = wifiAware;
            TcpBulkEndpoint localBulk = bulk;
            BluetoothL2capBulkTransport localBtBulk = bluetoothBulk;

            JSONArray transports = new JSONArray()
                    .put("bluetooth-rfcomm")
                    .put("tcp-local");
            if (isTcpListening() || session.isIpSession()) {
                transports.put("tcp-ip");
            }
            if (localDirect != null) {
                transports.put("wifi-direct");
            }
            if (localAware != null && localAware.localIpv6() != null) {
                transports.put("wifi-aware");
            }

            JSONArray capabilities = new JSONArray()
                    .put("transport.ping")
                    .put("device.info")
                    .put("device.state");

            boolean enrolled = com.jeevesh415.blutoothconnector.hive.HiveMembership.isEnrolled(this);
            boolean provedOk = !enrolled || session.hiveProved;
            boolean authorized = provedOk && RemoteControlAuthorization.isAuthorized(this, session.address());
            boolean bulkAuthorized = provedOk && BulkTransferAuthorization.isAuthorized(this, session.address());
            if (bulkAuthorized) {
                capabilities.put("bulk.file-transfer");
            }
            if (authorized && bulkAuthorized) {
                capabilities.put("files.manage");
            }
            if (authorized) {
                capabilities.put("app.control");
                capabilities.put("device.policy");
                capabilities.put("sensor.control");
                capabilities.put("device.torch");
                capabilities.put("device.clipboard");
                capabilities.put("device.ring");
            }
            if (authorized && RemoteInputAccessibilityService.instance() != null) {
                capabilities.put("remote.control");
                capabilities.put("ui.inspect");
            }

            JSONArray features = new JSONArray()
                    .put(Protocol.FEATURE_CAPABILITY_MANIFEST_V1)
                    .put(Protocol.FEATURE_MULTIPATH_PATH_ID_V1)
                    .put(Protocol.FEATURE_RTC_CONTROL_V3)
                    .put(Protocol.FEATURE_RTC_CAMERA_V1)
                    .put(Protocol.FEATURE_RTC_AUDIO_V1);

            JSONArray capabilityManifest = new JSONArray();
            for (CapabilityManifest.Entry entry : CapabilityManifest.from(registry)) {
                capabilityManifest.put(new JSONObject()
                        .put("id", entry.id)
                        .put("version", entry.version)
                        .put("requiresExplicitAuthorization", entry.requiresExplicitAuthorization)
                        .put("requiresBulkAuthorization", entry.requiresBulkAuthorization));
            }

            JSONObject payload = new JSONObject()
                    .put("protocol", Protocol.VERSION)
                    .put("maxBluetoothPeers", MultiDeviceManager.MAX_CLASSIC_PEERS)
                    .put("transports", transports)
                    .put("features", features)
                    .put("capabilities", capabilities)
                    .put("capabilityManifest", capabilityManifest);

            JSONArray endpoints = new JSONArray();
            if (bulkAuthorized && localBtBulk != null && localBtBulk.available()) {
                byte[] bluetoothToken = localBtBulk.authorizationToken();
                if (bluetoothToken != null) {
                    try {
                        endpoints.put(new JSONObject()
                                .put("host", "")
                                .put("port", -1)
                                .put("psm", localBtBulk.psm())
                                .put("token", BulkTransferProtocol.encodeToken(bluetoothToken))
                                .put("transport", BluetoothL2capBulkTransport.TRANSPORT));
                    } finally {
                        Arrays.fill(bluetoothToken, (byte) 0);
                    }
                }
            }

            if (bulkAuthorized && localBulk != null) {
                for (TcpBulkEndpoint.Endpoint endpoint : localBulk.endpoints()) {
                    endpoints.put(new JSONObject()
                            .put("host", endpoint.host)
                            .put("port", endpoint.port)
                            .put("token", endpoint.tokenBase64)
                            .put("transport", endpoint.transport));
                }
                if (localAware != null) {
                    String localIpv6 = localAware.localIpv6();
                    if (localIpv6 != null) {
                        byte[] awareToken = localBulk.authorizationToken();
                        if (awareToken != null) {
                            try {
                                endpoints.put(new JSONObject()
                                        .put("host", localIpv6)
                                        .put("port", localBulk.port())
                                        .put("token", BulkTransferProtocol.encodeToken(awareToken))
                                        .put("transport", "wifi-aware"));
                            } finally {
                                Arrays.fill(awareToken, (byte) 0);
                            }
                        }
                    }
                }
            }

            payload.put("bulkEndpoints", endpoints);
            session.sendSequenced(
                    Protocol.VERSION,
                    Protocol.CAPABILITIES,
                    System.currentTimeMillis(),
                    payload);
        } catch (Exception ignored) {}
    }

    private void createNotificationChannel() {
        try {
            NotificationManager nm = getSystemService(NotificationManager.class);
            if (nm == null) return;
            nm.createNotificationChannel(new NotificationChannel(
                    CHANNEL,
                    "Bluetooth connection",
                    NotificationManager.IMPORTANCE_LOW));
        } catch (RuntimeException error) {
            lastServiceError = formatError(error);
        }
    }

    private Notification notification(
            boolean sharingVideo, boolean sharingAudio, boolean wakeOnly, boolean showStopAction) {
        String contentText;
        if (sharingVideo) {
            contentText = "Screen/camera sharing is active";
        } else if (sharingAudio) {
            contentText = "Microphone sharing is active";
        } else if (wakeOnly) {
            contentText = "Wake session active • auto-stops when idle";
        } else {
            contentText = "Multi-device connection service is active";
        }
        Notification.Builder builder = new Notification.Builder(this, CHANNEL)
                .setContentTitle("Bluetooth Connector Hive")
                .setContentText(contentText)
                .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
                .setOngoing(true);
        if (showStopAction) {
            Intent stopIntent = new Intent(this, ConnectionService.class)
                    .setAction(ACTION_STOP_SHARING);
            android.app.PendingIntent stopPending = android.app.PendingIntent.getService(
                    this,
                    1,
                    stopIntent,
                    android.app.PendingIntent.FLAG_UPDATE_CURRENT
                            | android.app.PendingIntent.FLAG_IMMUTABLE);
            Notification.Action stopAction = new Notification.Action.Builder(
                    android.graphics.drawable.Icon.createWithResource(
                            this, android.R.drawable.ic_media_pause),
                    "Stop Sharing",
                    stopPending).build();
            builder.addAction(stopAction);
        }
        return builder.build();
    }

    public boolean isReceiverListening() {
        MultiDeviceManager manager = peers;
        return manager != null && manager.isReceiverListening();
    }

    public String lastReceiverError() {
        return lastReceiverError;
    }

    public String lastTcpError() {
        return lastTcpError;
    }

    public synchronized void ensureReceiverListening() {
        if (destroyed) return;
        if (!hasBluetoothConnectPermission()) {
            lastReceiverError = null;
            return;
        }
        ensureBluetoothBulkStarted();
        MultiDeviceManager manager = peers;
        if (manager == null) return;
        if (manager.isReceiverListening()) {
            lastReceiverError = null;
            return;
        }
        try {
            manager.startReceiver();
            lastReceiverError = null;
        } catch (Exception error) {
            lastReceiverError = formatError(error);
        }
    }

    public void startTcpReceiver(int port) throws Exception {
        if (destroyed) {
            throw new IllegalStateException("Connection service destroyed");
        }
        synchronized (this) {
            MultiDeviceManager manager = peers;
            if (manager == null || destroyed) {
                throw new IllegalStateException("Connection service not ready");
            }
            try {
                manager.startTcpReceiver(port);
                lastTcpError = null;
            } catch (Exception error) {
                lastTcpError = formatError(error);
                throw error;
            }
        }
        refreshCapabilities();
    }

    public boolean isTcpListening() {
        MultiDeviceManager manager = peers;
        return manager != null && manager.isTcpListening();
    }

    public int tcpPort() {
        MultiDeviceManager manager = peers;
        return manager == null ? 0 : manager.tcpPort();
    }

    public void connectTcp(String host, int port) {
        MultiDeviceManager manager = peers;
        if (manager == null || destroyed) {
            throw new IllegalStateException("Connection service not ready");
        }
        manager.connectTcp(host, port);
    }

    private void stopAllActiveShares() {
        RtcPeerManager localRtc = rtc;
        if (localRtc != null) {
            localRtc.stopAll();
        }
        downgradeForegroundServiceType();
    }

    private synchronized void registerBluetoothStateMonitor() {
        if (destroyed || bluetoothStateReceiver != null) return;
        android.content.BroadcastReceiver receiver = new android.content.BroadcastReceiver() {
            @Override public void onReceive(android.content.Context ctx, Intent intent) {
                if (intent == null || !BluetoothAdapter.ACTION_STATE_CHANGED.equals(intent.getAction())) {
                    return;
                }
                int state = intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR);
                if (state == BluetoothAdapter.STATE_ON && hasBluetoothConnectPermission()) {
                    runAsync(ConnectionService.this::ensureReceiverListening);
                }
            }
        };
        android.content.IntentFilter filter =
                new android.content.IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED);
        try {
            if (Build.VERSION.SDK_INT >= 33) {
                registerReceiver(receiver, filter, RECEIVER_EXPORTED);
            } else {
                registerReceiver(receiver, filter);
            }
            bluetoothStateReceiver = receiver;
        } catch (RuntimeException error) {
            lastServiceError = formatError(error);
            bluetoothStateReceiver = null;
        }
    }

    private synchronized void unregisterBluetoothStateMonitor() {
        if (bluetoothStateReceiver == null) return;
        try { unregisterReceiver(bluetoothStateReceiver); } catch (Exception ignored) {}
        bluetoothStateReceiver = null;
    }

    @Override public int onStartCommand(Intent intent, int flags, int startId) {
        String action = intent == null ? null : intent.getAction();
        if (ACTION_HIVE_SCREEN.equals(action) && intent != null) {
            Intent projection = intent.getParcelableExtra("projection");
            startHiveScreenShare(intent.getIntExtra("resultCode", 0), projection);
            return START_STICKY;
        }
        if (ACTION_STOP_SHARING.equals(action)) {
            if (hiveScreen != null) hiveScreen.stop();
            synchronized (lifecycleLock) { activeScreenPeers.remove("hive-controller"); }
            stopAllActiveShares();
            boolean shouldStop;
            synchronized (lifecycleLock) {
                wakeSessionActive = false;
                shouldStop = !standbyActive && !PermissionsPrefs.isStandbyEnabled(this);
            }
            wakeHandler.removeCallbacks(wakeStopRunnable);
            if (shouldStop) {
                postMinimalForegroundForImmediateStop();
                stopForegroundCompat();
                stopSelf(startId);
                return START_NOT_STICKY;
            }
            return START_STICKY;
        }
        if (ACTION_STOP_STANDBY.equals(action)) {
            PermissionsPrefs.setStandbyEnabled(this, false);
            boolean shouldStop;
            synchronized (lifecycleLock) {
                standbyActive = false;
                shouldStop = !hasAnyActiveMediaShareLocked() && !wakeSessionActive;
            }
            if (shouldStop) {
                postMinimalForegroundForImmediateStop();
                stopForegroundCompat();
                stopSelf(startId);
            } else {
                syncForegroundServiceTypeSafe();
            }
            return START_NOT_STICKY;
        }
        if (ACTION_WAKE_SESSION.equals(action)) {
            final String wakeFromId = intent.getStringExtra(EXTRA_WAKE_FROM_ID);
            final String wakeMedia = intent.getStringExtra(EXTRA_WAKE_MEDIA);
            synchronized (lifecycleLock) {
                wakeSessionActive = true;
            }
            try {
                syncForegroundServiceType();
            } catch (Exception error) {
                lastServiceError = formatError(error);
                synchronized (lifecycleLock) {
                    wakeSessionActive = false;
                }
                UnifiedPushReceiver.postWakeNotification(this, wakeFromId, wakeMedia, false);
                stopForegroundCompat();
                stopSelf(startId);
                return START_NOT_STICKY;
            }
            registerBluetoothStateMonitor();
            final String wakeHost = intent.getStringExtra(EXTRA_WAKE_HOST);
            final int wakePort = intent.getIntExtra(EXTRA_WAKE_PORT, 0);
            runAsync(() -> {
                ensureReceiverListening();
                if (wakeHost != null && !wakeHost.isEmpty()
                        && wakePort >= 1 && wakePort <= 65535
                        && TcpControlTransport.isValidHost(wakeHost)) {
                    try {
                        connectTcp(wakeHost, wakePort);
                    } catch (Exception ignored) {}
                }
            });
            wakeHandler.removeCallbacks(wakeStopRunnable);
            wakeHandler.postDelayed(wakeStopRunnable, WAKE_IDLE_TIMEOUT_MS);
            return START_NOT_STICKY;
        }
        boolean wantStandby = ACTION_START_STANDBY.equals(action)
                || PermissionsPrefs.isStandbyEnabled(this);
        if (wantStandby) {
            synchronized (lifecycleLock) {
                standbyActive = true;
            }
            try {
                syncForegroundServiceType();
            } catch (Exception error) {
                lastServiceError = formatError(error);
                synchronized (lifecycleLock) {
                    standbyActive = false;
                }
                stopForegroundCompat();
                stopSelf(startId);
                return START_NOT_STICKY;
            }
            registerBluetoothStateMonitor();
            runAsync(this::ensureReceiverListening);
            return START_STICKY;
        }
        boolean shouldStop;
        synchronized (lifecycleLock) {
            shouldStop = !hasAnyActiveMediaShareLocked() && !wakeSessionActive;
        }
        if (shouldStop) {
            postMinimalForegroundForImmediateStop();
            stopForegroundCompat();
            stopSelf(startId);
        }
        return START_NOT_STICKY;
    }

    @Override public void onDestroy() {
        RtcPeerManager localRtc;
        WifiDirectPathManager localDirect;
        WifiAwarePathManager localAware;
        MultiDeviceManager localPeers;
        TcpBulkEndpoint localBulk;
        BluetoothL2capBulkTransport localBtBulk;
        if (internetPresence != null) internetPresence.close();

        synchronized (this) {
            destroyed = true;
            wakeHandler.removeCallbacks(wakeStopRunnable);
            unregisterNetworkTopologyMonitor();
            unregisterBluetoothStateMonitor();
            localRtc = rtc;
            rtc = null;
            localDirect = wifiDirect;
            wifiDirect = null;
            localAware = wifiAware;
            wifiAware = null;
            localPeers = peers;
            peers = null;
            localBulk = bulk;
            bulk = null;
            localBtBulk = bluetoothBulk;
            bluetoothBulk = null;
        }
        synchronized (lifecycleLock) {
            activeScreenPeers.clear();
            activeCameraPeers.clear();
            activeAudioPeers.clear();
            wakeSessionActive = false;
            standbyActive = false;
        }
        stopForegroundCompat();

        commandExecutor.shutdownNow();
        try {
            commandExecutor.awaitTermination(200, TimeUnit.MILLISECONDS);
        } catch (InterruptedException ignored) {
            Thread.currentThread().interrupt();
        }

        registry.closeAll();
        if (localRtc != null) localRtc.close();
        if (localDirect != null) localDirect.close();
        if (localAware != null) localAware.close();
        if (localPeers != null) localPeers.close();
        if (localBulk != null) localBulk.close();
        if (localBtBulk != null) localBtBulk.close();

        super.onDestroy();
    }

    @Override public IBinder onBind(Intent intent) {
        return binder;
    }

    private static String formatError(Exception error) {
        if (error == null) return "Unknown error";
        String msg = error.getMessage();
        return (msg == null || msg.isEmpty()) ? error.getClass().getSimpleName() : msg;
    }
}
