package com.jeevesh415.blutoothconnector.hive;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Lightweight UDP listener for {@code HIVE1} auto-discovery beacons broadcast by
 * desktop {@code hive-agent --beacon} nodes on port 47822.
 */
public final class HiveBeaconListener implements AutoCloseable {
    public static final int DISCOVERY_PORT = 47822;
    private static final byte[] MAGIC = "HIVE1".getBytes(StandardCharsets.US_ASCII);
    private static final int MAX_NAME_LEN = 64;
    private static final long STALE_MS = 10_000L;

    public static final class DiscoveredNode {
        public final String host;
        public final int tcpPort;
        public final int nodeKind; // 1 = Android, 2 = Desktop
        public final String name;
        public final long lastSeenMs;

        DiscoveredNode(String host, int tcpPort, int nodeKind, String name, long lastSeenMs) {
            this.host = host;
            this.tcpPort = tcpPort;
            this.nodeKind = nodeKind;
            this.name = name;
            this.lastSeenMs = lastSeenMs;
        }

        public String key() {
            return host + ":" + tcpPort;
        }

        public String kindLabel() {
            return nodeKind == 2 ? "Desktop" : "Android";
        }
    }

    public interface Listener {
        void onNodesChanged(java.util.Collection<DiscoveredNode> nodes);
    }

    private final Listener listener;
    private final AtomicBoolean running = new AtomicBoolean();
    private final Map<String, DiscoveredNode> nodes = new ConcurrentHashMap<>();
    private DatagramSocket socket;
    private Thread thread;

    public HiveBeaconListener(Listener listener) {
        this.listener = listener;
    }

    public synchronized void start() {
        if (!running.compareAndSet(false, true)) return;
        thread = new Thread(this::runLoop, "hive-beacon-listener");
        thread.setDaemon(true);
        thread.start();
    }

    private void runLoop() {
        DatagramSocket localSocket = null;
        try {
            localSocket = new DatagramSocket(null);
            localSocket.setReuseAddress(true);
            localSocket.bind(new InetSocketAddress(DISCOVERY_PORT));
            localSocket.setSoTimeout(2000);
            synchronized (this) {
                socket = localSocket;
            }
            byte[] buf = new byte[128];
            while (running.get()) {
                try {
                    DatagramPacket packet = new DatagramPacket(buf, buf.length);
                    localSocket.receive(packet);
                    DiscoveredNode node = decodeBeacon(
                            packet.getData(),
                            packet.getLength(),
                            packet.getAddress().getHostAddress(),
                            System.currentTimeMillis());
                    if (node != null) {
                        nodes.put(node.key(), node);
                        pruneAndNotify();
                    }
                } catch (java.net.SocketTimeoutException timeout) {
                    pruneAndNotify();
                }
            }
        } catch (Exception ignored) {
            // Port may be unavailable or closed during shutdown.
        } finally {
            if (localSocket != null) {
                try { localSocket.close(); } catch (Exception ignored) {}
            }
        }
    }

    private void pruneAndNotify() {
        long now = System.currentTimeMillis();
        nodes.entrySet().removeIf(e -> now - e.getValue().lastSeenMs > STALE_MS);
        if (listener != null) {
            listener.onNodesChanged(nodes.values());
        }
    }

    public static DiscoveredNode decodeBeacon(byte[] data, int length, String host, long nowMs) {
        if (data == null || length < 9) return null;
        if (!Arrays.equals(Arrays.copyOfRange(data, 0, 5), MAGIC)) return null;
        int kind = data[5] & 0xFF;
        if (kind != 1 && kind != 2) return null;
        int port = ((data[6] & 0xFF) << 8) | (data[7] & 0xFF);
        int nameLen = data[8] & 0xFF;
        if (nameLen > MAX_NAME_LEN || length < 9 + nameLen) return null;
        String name = new String(data, 9, nameLen, StandardCharsets.UTF_8);
        return new DiscoveredNode(host, port, kind, name, nowMs);
    }

    @Override public synchronized void close() {
        running.set(false);
        if (socket != null) {
            try { socket.close(); } catch (Exception ignored) {}
            socket = null;
        }
        if (thread != null) {
            thread.interrupt();
            thread = null;
        }
        nodes.clear();
    }
}
