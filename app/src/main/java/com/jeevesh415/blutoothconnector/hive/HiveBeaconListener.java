package com.jeevesh415.blutoothconnector.hive;

import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetSocketAddress;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CharsetDecoder;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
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
    private static final int MAX_NODES = 64;
    private static final int MAX_NODES_PER_HOST = 4;
    private static final long STALE_NS = 10_000_000_000L;

    public static final class DiscoveredNode {
        public final String host;
        public final int tcpPort;
        public final int nodeKind; // 1 = Android, 2 = Desktop
        public final String name;
        public final long lastSeenNs;

        DiscoveredNode(String host, int tcpPort, int nodeKind, String name, long lastSeenNs) {
            this.host = host;
            this.tcpPort = tcpPort;
            this.nodeKind = nodeKind;
            this.name = name;
            this.lastSeenNs = lastSeenNs;
        }

        public String key() {
            String formattedHost = host.indexOf(':') >= 0 && !host.startsWith("[")
                    ? "[" + host + "]"
                    : host;
            return formattedHost + ":" + tcpPort;
        }

        public String kindLabel() {
            return nodeKind == 2 ? "Desktop" : "Android";
        }
    }

    public interface Listener {
        void onNodesChanged(Collection<DiscoveredNode> nodes);
    }

    private final Listener listener;
    private final Map<String, DiscoveredNode> nodes = new ConcurrentHashMap<>();
    private AtomicBoolean activeFlag;
    private DatagramSocket socket;
    private Thread thread;

    public HiveBeaconListener(Listener listener) {
        this.listener = listener;
    }

    public synchronized void start() {
        if (activeFlag != null && activeFlag.get()) return;
        final AtomicBoolean runFlag = new AtomicBoolean(true);
        activeFlag = runFlag;
        thread = new Thread(() -> runLoop(runFlag), "hive-beacon-listener");
        thread.setDaemon(true);
        thread.start();
    }

    private void runLoop(AtomicBoolean runFlag) {
        DatagramSocket localSocket = null;
        try {
            localSocket = new DatagramSocket(null);
            localSocket.setReuseAddress(true);
            localSocket.bind(new InetSocketAddress(DISCOVERY_PORT));
            localSocket.setSoTimeout(2000);
            synchronized (this) {
                if (!runFlag.get()) {
                    return;
                }
                socket = localSocket;
            }
            byte[] buf = new byte[128];
            while (runFlag.get()) {
                try {
                    DatagramPacket packet = new DatagramPacket(buf, buf.length);
                    localSocket.receive(packet);
                    String host = packet.getAddress() == null ? null : packet.getAddress().getHostAddress();
                    if (host == null || host.isEmpty()) continue;
                    DiscoveredNode node = decodeBeacon(
                            packet.getData(),
                            packet.getLength(),
                            host,
                            System.nanoTime());
                    if (node != null) {
                        String key = node.key();
                        DiscoveredNode prev = nodes.get(key);
                        if (prev == null) {
                            long nowNs = System.nanoTime();
                            if (countForHost(host) >= MAX_NODES_PER_HOST) {
                                pruneExpired(nowNs);
                                if (countForHost(host) >= MAX_NODES_PER_HOST) continue;
                            }
                            if (nodes.size() >= MAX_NODES) {
                                pruneExpired(nowNs);
                                if (nodes.size() >= MAX_NODES) continue;
                            }
                        }
                        nodes.put(key, node);
                        boolean metadataChanged = prev == null
                                || prev.nodeKind != node.nodeKind
                                || !prev.name.equals(node.name);
                        boolean pruned = pruneExpired(System.nanoTime());
                        if (metadataChanged || pruned) {
                            notifySnapshot();
                        }
                    }
                } catch (java.net.SocketTimeoutException timeout) {
                    if (pruneExpired(System.nanoTime())) {
                        notifySnapshot();
                    }
                }
            }
        } catch (Exception ignored) {
            // Port may be unavailable or closed during shutdown.
        } finally {
            runFlag.set(false);
            if (localSocket != null) {
                try { localSocket.close(); } catch (Exception ignored) {}
            }
            synchronized (this) {
                if (socket == localSocket) {
                    socket = null;
                }
                if (activeFlag == runFlag) {
                    activeFlag = null;
                    thread = null;
                }
            }
        }
    }

    private int countForHost(String host) {
        int count = 0;
        for (DiscoveredNode n : nodes.values()) {
            if (host.equals(n.host)) count++;
        }
        return count;
    }

    private boolean pruneExpired(long nowNs) {
        return nodes.entrySet().removeIf(e -> nowNs - e.getValue().lastSeenNs > STALE_NS);
    }

    private void notifySnapshot() {
        if (listener != null) {
            try {
                listener.onNodesChanged(new ArrayList<>(nodes.values()));
            } catch (RuntimeException ignored) {
                // Keep beacon discovery loop alive if UI callback throws.
            }
        }
    }

    public static DiscoveredNode decodeBeacon(byte[] data, int length, String host, long nowNs) {
        if (data == null || host == null || host.isEmpty()) return null;
        if (length < 9 || length > data.length) return null;
        if (!Arrays.equals(Arrays.copyOfRange(data, 0, 5), MAGIC)) return null;
        int kind = data[5] & 0xFF;
        if (kind != 1 && kind != 2) return null;
        int port = ((data[6] & 0xFF) << 8) | (data[7] & 0xFF);
        if (port <= 0) return null;
        int nameLen = data[8] & 0xFF;
        if (nameLen == 0 || nameLen > MAX_NAME_LEN || length != 9 + nameLen) return null;
        CharsetDecoder decoder = StandardCharsets.UTF_8.newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT);
        String name;
        try {
            name = decoder.decode(ByteBuffer.wrap(data, 9, nameLen)).toString();
        } catch (CharacterCodingException e) {
            return null;
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (Character.isISOControl(c)) return null;
        }
        return new DiscoveredNode(host, port, kind, name, nowNs);
    }

    @Override public void close() {
        Thread toJoin;
        synchronized (this) {
            if (activeFlag != null) {
                activeFlag.set(false);
                activeFlag = null;
            }
            if (socket != null) {
                try { socket.close(); } catch (Exception ignored) {}
                socket = null;
            }
            toJoin = thread;
            thread = null;
            nodes.clear();
        }
        if (toJoin != null) {
            toJoin.interrupt();
            if (toJoin != Thread.currentThread()) {
                try { toJoin.join(300); } catch (InterruptedException ignored) {
                    Thread.currentThread().interrupt();
                }
            }
        }
    }
}
