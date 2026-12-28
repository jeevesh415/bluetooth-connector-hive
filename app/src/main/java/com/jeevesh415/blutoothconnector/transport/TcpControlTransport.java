package com.jeevesh415.blutoothconnector.transport;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * IP/TCP framed control transport enabling worldwide peer connectivity over
 * Tailscale, WireGuard, LAN, or direct IP alongside Bluetooth RFCOMM.
 *
 * Security is strictly enforced at the protocol layer above this transport:
 * every session completes the ECDSA-P256 mutual nonce handshake, TOFU pinning,
 * replay guard, and explicit user authorization before any sensitive capability runs.
 */
public final class TcpControlTransport implements AutoCloseable {
    public static final int DEFAULT_PORT = 47823;
    private static final int CONNECT_TIMEOUT_MS = 8_000;
    private static final int SOCKET_READ_TIMEOUT_MS = 35_000;
    private static final int MAX_HOST_LEN = 253;

    public interface Listener {
        void onConnected(String peerKey, String displayName, Socket socket, boolean incoming);
        void onError(String peerKey, Exception error);
    }

    private final Listener listener;
    private final AtomicBoolean closed = new AtomicBoolean();
    private final ExecutorService executor = Executors.newCachedThreadPool(r -> {
        Thread t = new Thread(r, "hive-tcp-ctrl");
        t.setDaemon(true);
        return t;
    });
    private volatile ServerSocket serverSocket;
    private volatile int listeningPort;

    public TcpControlTransport(Listener listener) {
        if (listener == null) throw new IllegalArgumentException("listener");
        this.listener = listener;
    }

    public static String formatPeerKey(String host, int port) {
        return "ip:" + host.trim().toLowerCase(java.util.Locale.US) + ":" + port;
    }

    public static boolean isValidHost(String host) {
        if (host == null) return false;
        String h = host.trim();
        if (h.isEmpty() || h.length() > MAX_HOST_LEN) return false;
        for (int i = 0; i < h.length(); i++) {
            char c = h.charAt(i);
            if (c <= 0x20 || c == 0x7F || c == '/' || c == '\\') return false;
        }
        return true;
    }

    public synchronized void startServer(int port) throws IOException {
        if (closed.get()) throw new IOException("TCP transport closed");
        int targetPort = port <= 0 ? DEFAULT_PORT : port;
        if (targetPort > 65535) throw new IllegalArgumentException("Invalid TCP port: " + targetPort);
        if (serverSocket != null && !serverSocket.isClosed()) {
            return;
        }
        ServerSocket ss = new ServerSocket();
        ss.setReuseAddress(true);
        ss.bind(new InetSocketAddress(targetPort));
        serverSocket = ss;
        listeningPort = ss.getLocalPort();

        Thread acceptThread = new Thread(() -> {
            while (!closed.get() && !ss.isClosed()) {
                try {
                    Socket sock = ss.accept();
                    configureSocket(sock);
                    InetSocketAddress remote = (InetSocketAddress) sock.getRemoteSocketAddress();
                    String host = remote == null || remote.getAddress() == null
                            ? "unknown"
                            : remote.getAddress().getHostAddress();
                    int rPort = remote == null ? 0 : remote.getPort();
                    String key = "ip:" + host.trim().toLowerCase(java.util.Locale.US);
                    listener.onConnected(key, host + ":" + rPort, sock, true);
                } catch (IOException e) {
                    if (!closed.get() && !ss.isClosed()) {
                        listener.onError("tcp-accept", e);
                    }
                }
            }
        }, "hive-tcp-accept");
        acceptThread.setDaemon(true);
        acceptThread.start();
    }

    public boolean isListening() {
        ServerSocket ss = serverSocket;
        return ss != null && !ss.isClosed();
    }

    public int listeningPort() {
        return listeningPort;
    }

    public void connect(String rawHost, int rawPort) {
        if (closed.get()) return;
        final String host = rawHost == null ? "" : rawHost.trim();
        final int port = rawPort <= 0 ? DEFAULT_PORT : rawPort;
        final String key = formatPeerKey(host, port);
        if (!isValidHost(host) || port < 1 || port > 65535) {
            listener.onError(key, new IllegalArgumentException("Invalid host or port"));
            return;
        }
        executor.execute(() -> {
            Socket sock = new Socket();
            try {
                sock.connect(new InetSocketAddress(host, port), CONNECT_TIMEOUT_MS);
                configureSocket(sock);
                listener.onConnected(key, host + ":" + port, sock, false);
            } catch (Exception error) {
                try { sock.close(); } catch (IOException ignored) {}
                listener.onError(key, error);
            }
        });
    }

    private static void configureSocket(Socket sock) {
        try { sock.setTcpNoDelay(true); } catch (Exception ignored) {}
        try { sock.setKeepAlive(true); } catch (Exception ignored) {}
        try { sock.setSoTimeout(SOCKET_READ_TIMEOUT_MS); } catch (Exception ignored) {}
    }

    @Override public void close() {
        if (!closed.compareAndSet(false, true)) return;
        ServerSocket ss = serverSocket;
        serverSocket = null;
        listeningPort = 0;
        if (ss != null) {
            try { ss.close(); } catch (IOException ignored) {}
        }
        executor.shutdownNow();
    }
}
