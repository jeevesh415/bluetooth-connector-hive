package com.jeevesh415.blutoothconnector.internet;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;

import com.jeevesh415.blutoothconnector.hive.DeviceIdentity;
import com.jeevesh415.blutoothconnector.transport.MultiDeviceManager;
import com.jeevesh415.blutoothconnector.transport.TcpControlTransport;

import org.json.JSONObject;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Internet-first presence: when the device is online, paired peers find each
 * other through ntfy signaling and an optional self-hosted rendezvous relay.
 */
public final class InternetPresence implements AutoCloseable {
    public interface StatusListener {
        void onInternetStatus(String status);
    }

    private final Context context;
    private final MultiDeviceManager peers;
    private final StatusListener listener;
    private final AtomicBoolean running = new AtomicBoolean();
    private Thread worker;

    public InternetPresence(Context context, MultiDeviceManager peers, StatusListener listener) {
        this.context = context.getApplicationContext();
        this.peers = peers;
        this.listener = listener;
    }

    public synchronized void start() {
        if (!running.compareAndSet(false, true)) return;
        worker = new Thread(this::loop, "hive-internet-presence");
        worker.setDaemon(true);
        worker.start();
    }

    private void loop() {
        while (running.get()) {
            try {
                if (!internetAvailable()) {
                    notifyStatus("Internet unavailable; using Bluetooth / local Wi-Fi fallback");
                } else {
                    tick();
                }
            } catch (Exception error) {
                notifyStatus("Internet reconnect: " + error.getMessage());
            }
            try { Thread.sleep(5000); } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }

    private void tick() throws Exception {
        List<PairingStore.Peer> paired = PairingStore.list(context);
        if (paired.isEmpty()) {
            notifyStatus("Internet ready. Pair a device once to auto-connect later.");
            return;
        }
        String localId = DeviceIdentity.getHiveId(context);
        String rendezvous = PairingStore.rendezvous(context);
        int connected = 0;
        for (PairingStore.Peer peer : paired) {
            if (alreadyConnected(peer)) {
                connected++;
                continue;
            }
            publishPresence(peer, localId);
            JSONObject remote = pollPresence(peer);
            if (tryDirect(peer, remote, localId)) {
                connected++;
                continue;
            }
            if (rendezvous != null && !rendezvous.isEmpty() && tryRelay(peer, rendezvous, localId)) {
                connected++;
            }
        }
        notifyStatus("Internet primary • paired " + paired.size()
                + " • connected " + connected
                + (rendezvous == null || rendezvous.isEmpty()
                ? " • set a rendezvous relay for CGNAT"
                : " • relay " + rendezvous));
    }

    private boolean alreadyConnected(PairingStore.Peer peer) {
        if (peers == null) return false;
        return peers.sessions().stream().anyMatch(s ->
                s.displayName() != null && s.displayName().contains(peer.hiveId));
    }

    private boolean tryDirect(PairingStore.Peer peer, JSONObject remote, String localId) {
        String host = remote == null ? peer.lastHost : remote.optString("host", peer.lastHost);
        int port = remote == null ? peer.lastPort : remote.optInt("port", peer.lastPort);
        if (port == TcpControlTransport.DEFAULT_PORT) port = OverlayListener.PORT;
        if (host == null || host.isEmpty() || port < 1) return false;
        Socket socket = new Socket();
        try {
            socket.connect(new InetSocketAddress(host, port), 4000);
            InternetOverlay overlay = InternetOverlay.handshake(socket, peer.secret, localId);
            peers.attachInternetSocket(socket, overlay.input, overlay.output, overlay.remoteId);
            PairingStore.put(context, new PairingStore.Peer(
                    peer.hiveId, peer.name, peer.secret, host, port));
            return true;
        } catch (Exception ignored) {
            try { socket.close(); } catch (Exception ignoredClose) {}
            return false;
        }
    }

    private boolean tryRelay(PairingStore.Peer peer, String rendezvous, String localId) {
        String host = rendezvous;
        int port = 47824;
        int colon = rendezvous.lastIndexOf(':');
        if (colon > 0) {
            host = rendezvous.substring(0, colon);
            try { port = Integer.parseInt(rendezvous.substring(colon + 1)); }
            catch (NumberFormatException ignored) { port = 47824; }
        }
        Socket socket = new Socket();
        try {
            socket.connect(new InetSocketAddress(host, port), 5000);
            OutputStream out = socket.getOutputStream();
            out.write(("RELAY " + localId + " " + peer.hiveId + "\n").getBytes(StandardCharsets.US_ASCII));
            out.flush();
            BufferedReader reader = new BufferedReader(
                    new InputStreamReader(socket.getInputStream(), StandardCharsets.US_ASCII));
            String line = reader.readLine();
            if (line != null && line.startsWith("WAIT")) {
                line = reader.readLine();
            }
            if (line == null || !line.startsWith("OK")) {
                socket.close();
                return false;
            }
            InternetOverlay overlay = InternetOverlay.handshake(socket, peer.secret, localId);
            peers.attachInternetSocket(socket, overlay.input, overlay.output, overlay.remoteId);
            return true;
        } catch (Exception ignored) {
            try { socket.close(); } catch (Exception ignoredClose) {}
            return false;
        }
    }

    private void publishPresence(PairingStore.Peer peer, String localId) {
        try {
            JSONObject body = new JSONObject()
                    .put("id", localId)
                    .put("host", localCandidateHost())
                    .put("port", OverlayListener.PORT)
                    .put("ts", System.currentTimeMillis());
            byte[] plain = body.toString().getBytes(StandardCharsets.UTF_8);
            byte[] record = InternetCrypto.encrypt(presenceKey(peer.secret), plain);
            httpPost("https://ntfy.sh/" + InternetCrypto.pairingTopic(peer.secret),
                    InternetCrypto.hex(record));
        } catch (Exception ignored) {}
    }

    private JSONObject pollPresence(PairingStore.Peer peer) {
        try {
            String raw = httpGet("https://ntfy.sh/" + InternetCrypto.pairingTopic(peer.secret)
                    + "/json?poll=1&since=2m");
            if (raw == null || raw.isEmpty()) return null;
            String[] lines = raw.split("\n");
            for (int i = lines.length - 1; i >= 0; i--) {
                JSONObject event = new JSONObject(lines[i]);
                String message = event.optString("message", "");
                if (message.isEmpty()) continue;
                JSONObject decoded = tryDecodePresence(peer, message);
                if (decoded != null) return decoded;
            }
        } catch (Exception ignored) {}
        return null;
    }

    private JSONObject tryDecodePresence(PairingStore.Peer peer, String message) {
        try {
            byte[] plain = InternetCrypto.decrypt(presenceKey(peer.secret), InternetCrypto.unhex(message));
            JSONObject obj = new JSONObject(new String(plain, StandardCharsets.UTF_8));
            if (peer.hiveId.equals(obj.optString("id"))) return obj;
        } catch (Exception ignored) {}
        return null;
    }

    private static byte[] presenceKey(byte[] secret) {
        return InternetCrypto.hmac(secret, "hive-presence-v1".getBytes(StandardCharsets.US_ASCII));
    }

    private String localCandidateHost() {
        try {
            java.util.Enumeration<java.net.NetworkInterface> ifaces =
                    java.net.NetworkInterface.getNetworkInterfaces();
            while (ifaces.hasMoreElements()) {
                java.net.NetworkInterface nif = ifaces.nextElement();
                if (!nif.isUp() || nif.isLoopback()) continue;
                java.util.Enumeration<java.net.InetAddress> addrs = nif.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    java.net.InetAddress addr = addrs.nextElement();
                    if (addr instanceof java.net.Inet4Address && !addr.isLoopbackAddress()) {
                        return addr.getHostAddress();
                    }
                }
            }
        } catch (Exception ignored) {}
        return "";
    }

    private boolean internetAvailable() {
        try {
            ConnectivityManager cm = context.getSystemService(ConnectivityManager.class);
            if (cm == null) return false;
            Network network = cm.getActiveNetwork();
            if (network == null) return false;
            NetworkCapabilities caps = cm.getNetworkCapabilities(network);
            return caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET);
        } catch (Exception error) {
            return false;
        }
    }

    private static void httpPost(String url, String body) throws Exception {
        HttpURLConnection conn = (HttpURLConnection) new URL(url).openConnection();
        conn.setConnectTimeout(4000);
        conn.setReadTimeout(4000);
        conn.setDoOutput(true);
        conn.setRequestMethod("POST");
        byte[] bytes = body.getBytes(StandardCharsets.US_ASCII);
        conn.getOutputStream().write(bytes);
        conn.getInputStream().close();
        conn.disconnect();
    }

    private static String httpGet(String url) throws Exception {
        HttpURLConnection conn = (HttpURLConnection) new URL(url).openConnection();
        conn.setConnectTimeout(4000);
        conn.setReadTimeout(4000);
        StringBuilder out = new StringBuilder();
        try (BufferedReader reader = new BufferedReader(
                new InputStreamReader(conn.getInputStream(), StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                out.append(line).append('\n');
            }
        } finally {
            conn.disconnect();
        }
        return out.toString();
    }

    private void notifyStatus(String status) {
        if (listener != null) listener.onInternetStatus(status);
    }

    @Override public synchronized void close() {
        running.set(false);
        if (worker != null) worker.interrupt();
    }
}
