package com.jeevesh415.blutoothconnector;

import android.app.Activity;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.content.ComponentName;
import android.content.Intent;
import android.content.ServiceConnection;
import android.content.pm.PackageManager;
import android.net.Uri;
import android.os.Bundle;
import android.os.IBinder;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;

import com.jeevesh415.blutoothconnector.hive.ControllerAccessGate;
import com.jeevesh415.blutoothconnector.protocol.Protocol;
import com.jeevesh415.blutoothconnector.transport.DeviceSession;
import com.jeevesh415.blutoothconnector.transport.MultiDeviceManager;

import org.json.JSONObject;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Set;

public final class WebDashboardActivity extends Activity {
    private volatile WebView webView;
    private volatile ConnectionService service;
    private volatile MultiDeviceManager peers;
    private volatile boolean bound;

    private final ServiceConnection connection = new ServiceConnection() {
        @Override public void onServiceConnected(ComponentName name, IBinder binder) {
            ConnectionService.LocalBinder local = (ConnectionService.LocalBinder) binder;
            ConnectionService svc = local.service();
            service = svc;
            peers = svc == null ? null : svc.peers();
            bound = svc != null && peers != null;
            pushStatus();
        }

        @Override public void onServiceDisconnected(ComponentName name) {
            bound = false;
            service = null;
            peers = null;
            pushStatus();
        }
    };

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        WebView view = new WebView(this);
        webView = view;
        WebSettings settings = view.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setDomStorageEnabled(true);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setAllowFileAccessFromFileURLs(false);
        settings.setAllowUniversalAccessFromFileURLs(false);
        settings.setJavaScriptCanOpenWindowsAutomatically(false);
        settings.setSupportMultipleWindows(false);
        view.setWebViewClient(new WebViewClient() {
            @Override
            public boolean shouldOverrideUrlLoading(WebView v, WebResourceRequest request) {
                return !isTrustedDashboardAsset(request.getUrl());
            }

            @Override
            public boolean shouldOverrideUrlLoading(WebView v, String url) {
                return !isTrustedDashboardAsset(Uri.parse(url));
            }

            @Override
            public WebResourceResponse shouldInterceptRequest(WebView v, WebResourceRequest request) {
                if (!isTrustedDashboardAsset(request.getUrl())) {
                    return new WebResourceResponse(
                            "text/plain",
                            "UTF-8",
                            403,
                            "Forbidden",
                            null,
                            new ByteArrayInputStream("Blocked".getBytes(StandardCharsets.UTF_8)));
                }
                return super.shouldInterceptRequest(v, request);
            }
        });
        view.addJavascriptInterface(new Bridge(), "AndroidBridge");
        android.widget.FrameLayout shell = new android.widget.FrameLayout(this);
        shell.setBackgroundColor(com.jeevesh415.blutoothconnector.ui.HiveUi.BG);
        com.jeevesh415.blutoothconnector.ui.HiveUi.applyEdgeToEdgeInsets(shell, 0, 0, 0, 0);
        shell.addView(view, new android.widget.FrameLayout.LayoutParams(-1, -1));
        setContentView(shell);
        com.jeevesh415.blutoothconnector.ui.HiveUi.styleSystemBars(
                this, com.jeevesh415.blutoothconnector.ui.HiveUi.BG);

        try {
            ConnectionService.attach(this, connection);
        } catch (Exception ignored) {
            pushStatus();
        }
        view.loadUrl("file:///android_asset/web/index.html");
    }

    private static boolean isTrustedDashboardAsset(Uri uri) {
        if (uri == null || !"file".equalsIgnoreCase(uri.getScheme())) {
            return false;
        }
        String authority = uri.getAuthority();
        if (authority != null && !authority.isEmpty()) {
            return false;
        }
        String path = uri.getPath();
        if (path == null || !path.startsWith("/android_asset/web/")) {
            return false;
        }
        for (String segment : path.split("/")) {
            if ("..".equals(segment)) return false;
        }
        return true;
    }

    private void pushStatus() {
        final WebView view = webView;
        if (view == null) return;
        final String status = JSONObject.quote(statusText());
        view.post(() -> {
            if (webView == view) {
                view.evaluateJavascript("setStatus(" + status + ")", null);
            }
        });
    }

    private String statusText() {
        MultiDeviceManager localPeers = peers;
        if (!bound || localPeers == null) return "Connection service unavailable.";
        List<DeviceSession> list = localPeers.sessions();
        StringBuilder out = new StringBuilder();
        out.append("Connected peers: ").append(list.size()).append("\n");
        for (DeviceSession s : list) {
            out.append("- ").append(s.address())
                    .append("  RTT=").append(String.format(Locale.US, "%.1f", s.metrics.ewmaMs()))
                    .append(" ms\n");
        }
        return out.toString().trim();
    }

    private boolean requireControllerAccess() {
        return ControllerAccessGate.isControllerUnlocked(this);
    }

    public final class Bridge {
        @android.webkit.JavascriptInterface
        public String status() {
            return statusText();
        }

        @android.webkit.JavascriptInterface
        public String scan() {
            BluetoothAdapter adapter = BluetoothAdapter.getDefaultAdapter();
            if (adapter == null) return "Bluetooth unavailable.";
            if (android.os.Build.VERSION.SDK_INT >= 31
                    && checkSelfPermission(android.Manifest.permission.BLUETOOTH_CONNECT)
                    != PackageManager.PERMISSION_GRANTED) {
                return "Bluetooth permission is required. Open the native screen once to grant it.";
            }
            try {
                StringBuilder out = new StringBuilder("Paired devices: ");
                Set<BluetoothDevice> devices = adapter.getBondedDevices();
                if (devices == null) return "No paired devices.";
                out.append(devices.size());
                for (BluetoothDevice device : devices) {
                    out.append("\n- ").append(device.getName()).append(" [")
                            .append(device.getAddress()).append("]");
                }
                return out.toString();
            } catch (Exception e) {
                return "Bluetooth scan failed: " + e.getMessage();
            }
        }

        @android.webkit.JavascriptInterface
        public String connect() {
            if (!requireControllerAccess()) {
                return "Controller Access Code is locked. Unlock Phone A mode first.";
            }
            MultiDeviceManager localPeers = peers;
            if (localPeers == null) return "Connection service is not ready.";
            BluetoothAdapter adapter = BluetoothAdapter.getDefaultAdapter();
            if (adapter == null) return "Bluetooth unavailable.";
            if (android.os.Build.VERSION.SDK_INT >= 31
                    && checkSelfPermission(android.Manifest.permission.BLUETOOTH_CONNECT)
                    != PackageManager.PERMISSION_GRANTED) {
                return "Bluetooth permission is required.";
            }
            try {
                Set<BluetoothDevice> bonded = adapter.getBondedDevices();
                if (bonded == null || bonded.isEmpty()) return "No paired devices.";
                ArrayList<BluetoothDevice> devices = new ArrayList<>(bonded);
                localPeers.connectAll(devices);
                return "Connection attempts started for " + devices.size() + " paired devices.";
            } catch (Exception e) {
                return "Connect failed: " + e.getMessage();
            }
        }

        @android.webkit.JavascriptInterface
        public String ping() {
            if (!requireControllerAccess()) {
                return "Controller Access Code is locked. Unlock Phone A mode first.";
            }
            MultiDeviceManager localPeers = peers;
            if (localPeers == null || localPeers.sessions().isEmpty()) return "No connected peers.";
            try {
                localPeers.broadcast(new com.jeevesh415.blutoothconnector.protocol.Frame(
                        Protocol.VERSION,
                        Protocol.PING,
                        0,
                        System.currentTimeMillis(),
                        new JSONObject().put("source", "web-dashboard")));
                return "PING sent to " + localPeers.sessions().size() + " peers.";
            } catch (Exception e) {
                return "PING failed: " + e.getMessage();
            }
        }

        @android.webkit.JavascriptInterface
        public String wifi() {
            if (!requireControllerAccess()) {
                return "Controller Access Code is locked. Unlock Phone A mode first.";
            }
            ConnectionService localService = service;
            if (localService == null) return "Connection service is not ready.";
            localService.startWifiDirect();
            return "Wi-Fi Direct discovery requested.";
        }

        @android.webkit.JavascriptInterface
        public String wifiPeer() {
            if (!requireControllerAccess()) {
                return "Controller Access Code is locked. Unlock Phone A mode first.";
            }
            ConnectionService localService = service;
            if (localService == null || localService.wifiDirect() == null) {
                return "Start Wi-Fi Direct discovery first.";
            }
            List<android.net.wifi.p2p.WifiP2pDevice> candidates =
                    localService.wifiDirect().peers();
            if (candidates.isEmpty()) return "No discovered Wi-Fi Direct peers.";
            localService.wifiDirect().connect(candidates.get(0).deviceAddress);
            return "Connecting to " + candidates.get(0).deviceName;
        }
    }

    @Override protected void onDestroy() {
        if (bound) {
            try { unbindService(connection); } catch (Exception ignored) {}
            bound = false;
        }
        WebView view = webView;
        webView = null;
        if (view != null) {
            try { view.removeJavascriptInterface("AndroidBridge"); } catch (Exception ignored) {}
            try { view.stopLoading(); } catch (Exception ignored) {}
            view.destroy();
        }
        service = null;
        peers = null;
        super.onDestroy();
    }
}
