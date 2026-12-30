package com.jeevesh415.blutoothconnector.transport;

import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.Locale;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * IP/TCP framed control transport enabling worldwide peer connectivity over
 * Tailscale, WireGuard, LAN, or direct IP alongside Bluetooth RFCOMM.
 *
 * Security is strictly enforced above this transport: every session completes
 * the ECDSA-P256 mutual nonce handshake + ephemeral ECDH-P256 key exchange
 * upgrading FramedConnection to AES-256-GCM before any sensitive capability runs.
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
    private final ThreadPoolExecutor executor = new ThreadPoolExecutor(
            2, 16, 30L, TimeUnit.SECONDS,
            new ArrayBlockingQueue<>(32),
            r -> {
                Thread t = new Thread(r, "hive-tcp-ctrl");
                t.setDaemon(true);
                return t;
            },
            new ThreadPoolExecutor.AbortPolicy());
    private volatile ServerSocket serverSocket;
    private volatile int listeningPort;

    public TcpControlTransport(Listener listener) {
        if (listener == null) throw new IllegalArgumentException("listener");
        this.listener = listener;
    }

    private static String normalizeBracketedHost(String host) {
        String h = host == null ? "" : host.trim().toLowerCase(Locale.US);
        if (h.startsWith("[") && h.endsWith("]")) {
            return h;
        }
        return h.indexOf(':') >= 0 ? "[" + h + "]" : h;
    }

    public static String formatPeerKey(String host, int port) {
        return "ip:" + normalizeBracketedHost(host) + ":" + port;
    }

    public static boolean isValidHost(String host) {
        if (host == null) return false;
        String h = host.trim();
        if (h.isEmpty() || h.length() > MAX_HOST_LEN) return false;
        if (h.startsWith("[") && h.endsWith("]")) {
            h = h.substring(1, h.length() - 1);
            if (h.isEmpty() || h.indexOf(':') < 0) return false;
            return isValidIpv6Chars(h);
        }
        if (h.indexOf(':') >= 0) {
            return isValidIpv6Chars(h);
        }
        for (int i = 0; i < h.length(); i++) {
            char c = h.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9')
                    || c == '.' || c == '-';
            if (!ok) return false;
        }
        return !h.startsWith("-") && !h.endsWith("-")
                && !h.startsWith(".") && !h.endsWith(".");
    }

    private static boolean isValidIpv6Chars(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            boolean hex = (c >= '0' && c <= '9')
                    || (c >= 'a' && c <= 'f')
                    || (c >= 'A' && c <= 'F');
            if (!hex && c != ':' && c != '.' && c != '%') {
                return false;
            }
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
            int consecutiveErrors = 0;
            try {
                while (!closed.get() && !ss.isClosed() && serverSocket == ss) {
                    try {
                        Socket sock = ss.accept();
                        consecutiveErrors = 0;
                        configureSocket(sock);
                        InetSocketAddress remote = (InetSocketAddress) sock.getRemoteSocketAddress();
                        String host = remote == null || remote.getAddress() == null
                                ? "unknown"
                                : remote.getAddress().getHostAddress();
                        int rPort = remote == null ? 0 : remote.getPort();
                        String key = "ip:" + normalizeBracketedHost(host);
                        listener.onConnected(key, normalizeBracketedHost(host) + ":" + rPort, sock, true);
                    } catch (IOException e) {
                        if (closed.get() || ss.isClosed() || serverSocket != ss) {
                            break;
                        }
                        consecutiveErrors++;
                        listener.onError("tcp-accept", e);
                        if (consecutiveErrors >= 10) {
                            break;
                        }
                        try {
                            Thread.sleep(Math.min(2000L, 150L * consecutiveErrors));
                        } catch (InterruptedException ie) {
                            Thread.currentThread().interrupt();
                            break;
                        }
                    }
                }
            } finally {
                synchronized (TcpControlTransport.this) {
                    if (serverSocket == ss) {
                        serverSocket = null;
                        listeningPort = 0;
                    }
                }
                try { ss.close(); } catch (IOException ignored) {}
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
        try {
            executor.execute(() -> {
                Socket sock = new Socket();
                try {
                    String connectHost = (host.startsWith("[") && host.endsWith("]"))
                            ? host.substring(1, host.length() - 1)
                            : host;
                    sock.connect(new InetSocketAddress(connectHost, port), CONNECT_TIMEOUT_MS);
                    configureSocket(sock);
                    listener.onConnected(key, normalizeBracketedHost(host) + ":" + port, sock, false);
                } catch (Exception error) {
                    try { sock.close(); } catch (IOException ignored) {}
                    listener.onError(key, error);
                }
            });
        } catch (RejectedExecutionException busy) {
            listener.onError(key, new IOException("TCP connector queue full", busy));
        }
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
