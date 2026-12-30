package com.jeevesh415.blutoothconnector.transport;

import android.annotation.SuppressLint;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothSocket;
import android.content.Context;

import com.jeevesh415.blutoothconnector.coordinator.CoordinatorPolicy;
import com.jeevesh415.blutoothconnector.coordinator.CoordinatorTypes;
import com.jeevesh415.blutoothconnector.coordinator.HeuristicCoordinatorPolicy;
import com.jeevesh415.blutoothconnector.coordinator.HiveTelemetryHub;
import com.jeevesh415.blutoothconnector.coordinator.TelemetryRecorder;
import com.jeevesh415.blutoothconnector.protocol.Frame;
import com.jeevesh415.blutoothconnector.protocol.Protocol;
import com.jeevesh415.blutoothconnector.security.SessionAuthenticator;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

public final class MultiDeviceManager implements AutoCloseable {
    public static final int MAX_CLASSIC_PEERS = 7;
    private static final int MAX_BULK_ENDPOINTS_PER_PEER = 32;
    private static final int MAX_CONCURRENT_BULK_TRANSFERS = 4;
    private static final int MAX_QUEUED_BULK_TRANSFERS = 7;
    private static final long HEARTBEAT_MS = 5000;
    private static final long HANDSHAKE_TIMEOUT_MS = 10_000;
    private static final long DEAD_AFTER_MS = 25000;
    private static final long MAX_PREAUTH_SEQ_JUMP = 1_000L;
    private static final int MAX_RETRY_ATTEMPTS = 5;

    public interface Listener {
        void onConnected(DeviceSession session);
        void onFrame(DeviceSession session, Frame frame);
        void onDisconnected(DeviceSession session, Exception error);
        void onConnectError(BluetoothDevice device, Exception error);
    }

    public interface TransferListener {
        void onComplete(DeviceSession session, long bytes);
        void onError(DeviceSession session, Exception error);
    }

    private final BluetoothTransport transport;
    private final TcpControlTransport tcpTransport;
    private final BluetoothCapabilityProfile bluetoothCapabilities;
    private final Context bulkContext;
    private final SpectralPathScheduler persistentScheduler = new SpectralPathScheduler();
    private final HiveTelemetryHub telemetryHub;
    private final TelemetryRecorder telemetryRecorder;
    private volatile CoordinatorPolicy coordinatorPolicy;
    private final Object admissionLock = new Object();
    private final Map<String, DeviceSession> sessions = new ConcurrentHashMap<>();
    private final Map<String, BluetoothDevice> knownDevices = new ConcurrentHashMap<>();
    private final Map<String, Integer> retryAttempts = new ConcurrentHashMap<>();
    private final Map<String, Boolean> connecting = new ConcurrentHashMap<>();
    private final Map<String, TcpRetryTarget> tcpRetryTargets = new ConcurrentHashMap<>();
    private final ScheduledExecutorService scheduler = Executors.newScheduledThreadPool(2, runnable -> {
        Thread t = new Thread(runnable, "hive-peer-scheduler");
        t.setDaemon(true);
        return t;
    });
    // Keeps accept threads and heartbeat timer non-blocking during HELLO, KeyStore IPC, and PING writes.
    private final ThreadPoolExecutor controlIoExecutor = new ThreadPoolExecutor(
            2, 4, 30L, TimeUnit.SECONDS,
            new ArrayBlockingQueue<>(32),
            task -> {
                Thread t = new Thread(task, "hive-ctrl-io");
                t.setDaemon(true);
                return t;
            },
            new ThreadPoolExecutor.AbortPolicy());
    private final ThreadPoolExecutor bulkExecutor = new ThreadPoolExecutor(
            MAX_CONCURRENT_BULK_TRANSFERS,
            MAX_CONCURRENT_BULK_TRANSFERS,
            0L,
            TimeUnit.MILLISECONDS,
            new ArrayBlockingQueue<>(MAX_QUEUED_BULK_TRANSFERS),
            task -> {
                Thread thread = new Thread(task, "bulk-transfer");
                thread.setDaemon(true);
                return thread;
            },
            new ThreadPoolExecutor.AbortPolicy());
    private final CopyOnWriteArrayList<Listener> listeners = new CopyOnWriteArrayList<>();
    private volatile boolean closed;

    public MultiDeviceManager(Context context, BluetoothAdapter adapter, Listener listener) {
        if (adapter == null) throw new IllegalArgumentException("Bluetooth adapter");
        this.bluetoothCapabilities = BluetoothCapabilityProfile.fromAdapter(context, adapter);
        if (listener != null) listeners.add(listener);
        this.bulkContext = context == null ? null : context.getApplicationContext();
        this.telemetryHub = new HiveTelemetryHub(this.bulkContext);
        this.telemetryRecorder = new TelemetryRecorder(this.bulkContext);
        this.coordinatorPolicy = new HeuristicCoordinatorPolicy(this.persistentScheduler);

        this.transport = new BluetoothTransport(adapter, new BluetoothTransport.Listener() {
            @Override public void onConnected(BluetoothDevice device, BluetoothSocket socket,
                                              boolean incoming) {
                attach(device, socket, incoming);
            }

            @Override public void onError(BluetoothDevice device, Exception error) {
                if (device != null) {
                    connecting.remove(device.getAddress());
                    telemetryHub.observeFailure(device.getAddress(), CoordinatorTypes.LinkSlot.BT_RFCOMM);
                    retryLater(device);
                }
                notifyConnectError(device, error);
            }
        });

        this.tcpTransport = new TcpControlTransport(new TcpControlTransport.Listener() {
            @Override public void onConnected(String peerKey, String displayName,
                                              java.net.Socket socket, boolean incoming) {
                attachTcp(peerKey, displayName, socket, incoming);
            }

            @Override public void onError(String peerKey, Exception error) {
                if (peerKey != null) {
                    connecting.remove(peerKey);
                }
                notifyConnectError(null, error);
            }
        });

        scheduler.scheduleAtFixedRate(
                this::healthTick, HEARTBEAT_MS, HEARTBEAT_MS, TimeUnit.MILLISECONDS);
    }

    public SpectralPathScheduler pathScheduler() { return persistentScheduler; }
    public HiveTelemetryHub telemetryHub() { return telemetryHub; }
    public TelemetryRecorder telemetryRecorder() { return telemetryRecorder; }
    public CoordinatorPolicy coordinatorPolicy() { return coordinatorPolicy; }
    public void setCoordinatorPolicy(CoordinatorPolicy policy) {
        if (policy != null) this.coordinatorPolicy = policy;
    }

    public void addListener(Listener listener) {
        if (listener != null) listeners.addIfAbsent(listener);
    }

    public void removeListener(Listener listener) {
        listeners.remove(listener);
    }

    public void setListener(Listener listener) {
        listeners.clear();
        if (listener != null) listeners.add(listener);
    }

    public void startReceiver() throws Exception {
        transport.listen();
    }

    public boolean isReceiverListening() {
        return transport.isListening();
    }

    public void startTcpReceiver(int port) throws Exception {
        tcpTransport.startServer(port);
    }

    public boolean isTcpListening() {
        return tcpTransport.isListening();
    }

    public int tcpPort() {
        return tcpTransport.listeningPort();
    }

    public void attachIrohSession(
            String peerKey,
            String displayName,
            java.io.InputStream input,
            java.io.OutputStream output,
            boolean incoming) {
        if (peerKey == null || peerKey.isEmpty() || input == null || output == null) return;
        attachTcp(peerKey, displayName, null, incoming, input, output);
        DeviceSession session = sessions.get(peerKey);
        if (session != null) session.irohTransport = true;
    }

    public void connectIroh(String endpointId, String displayName) {
        if (closed || endpointId == null || endpointId.isEmpty()) return;
        String key = "iroh:" + endpointId;
        synchronized (admissionLock) {
            if (closed) return;
            if (sessions.containsKey(key) || connecting.containsKey(key)) return;
            if (sessions.size() >= MAX_CLASSIC_PEERS) {
                throw new IllegalStateException("Application peer limit reached: " + MAX_CLASSIC_PEERS);
            }
            connecting.put(key, Boolean.TRUE);
        }
        try {
            controlIoExecutor.execute(() -> {
                try {
                    long sessionId = com.jeevesh415.blutoothconnector.internet.HiveNetBridge.connectControl(endpointId);
                    if (sessionId <= 0L) throw new IOException("iroh control connect failed");
                    com.jeevesh415.blutoothconnector.internet.IrohSessionStream stream =
                            new com.jeevesh415.blutoothconnector.internet.IrohSessionStream(sessionId);
                    attachIrohSession(key, displayName, stream.input(), stream.output(), false);
                } catch (Exception error) {
                    connecting.remove(key);
                    notifyConnectError(null, error);
                }
            });
        } catch (RejectedExecutionException busy) {
            connecting.remove(key);
            notifyConnectError(null, new IOException("Control IO executor busy", busy));
        }
    }

    public void connectTcp(String host, int port) {
        if (closed) return;
        String safeHost = host == null ? "" : host.trim();
        int safePort = port <= 0 ? TcpControlTransport.DEFAULT_PORT : port;
        if (!TcpControlTransport.isValidHost(safeHost) || safePort < 1 || safePort > 65535) {
            throw new IllegalArgumentException("Invalid IP/host or port");
        }
        String key = TcpControlTransport.formatPeerKey(safeHost, safePort);
        synchronized (admissionLock) {
            if (closed) return;
            if (sessions.size() >= MAX_CLASSIC_PEERS && !sessions.containsKey(key)) {
                throw new IllegalStateException("Application peer limit reached: " + MAX_CLASSIC_PEERS);
            }
            if (connecting.putIfAbsent(key, Boolean.TRUE) == null) {
                tcpTransport.connect(safeHost, safePort);
            }
        }
    }

    public void connect(BluetoothDevice device) {
        if (closed || device == null) return;
        String address = device.getAddress();
        synchronized (admissionLock) {
            if (closed) return;
            if (sessions.size() >= MAX_CLASSIC_PEERS && !sessions.containsKey(address)) {
                throw new IllegalStateException("Application peer limit reached: " + MAX_CLASSIC_PEERS);
            }
            knownDevices.put(address, device);
            retryAttempts.remove(address);
            if (connecting.putIfAbsent(address, Boolean.TRUE) == null) {
                transport.connect(device);
            }
        }
    }

    public void connectAll(Collection<BluetoothDevice> devices) {
        if (closed || devices == null) return;
        int budget = Math.max(0, MAX_CLASSIC_PEERS - sessions.size());
        int started = 0;
        for (BluetoothDevice device : devices) {
            if (started >= budget) break;
            if (device != null) {
                String addr = device.getAddress();
                if (!sessions.containsKey(addr) && !connecting.containsKey(addr)) {
                    connect(device);
                    started++;
                }
            }
        }
    }

    public List<DeviceSession> sessions() {
        return Collections.unmodifiableList(new ArrayList<>(sessions.values()));
    }

    public DeviceSession session(String address) {
        return address == null ? null : sessions.get(address);
    }

    public void updateAuthenticatedCapabilities(DeviceSession session, Frame frame) {
        if (session == null || frame == null || !session.authenticated) return;
        List<BulkEndpointInfo> parsed = new ArrayList<>();
        JSONArray endpoints = frame.payload.optJSONArray("bulkEndpoints");
        if (endpoints != null) {
            for (int i = 0; i < endpoints.length() && parsed.size() < MAX_BULK_ENDPOINTS_PER_PEER; i++) {
                JSONObject item = endpoints.optJSONObject(i);
                if (item == null) continue;
                try {
                    BulkEndpointInfo endpoint = BulkEndpointInfo.fromJson(item);
                    if (endpoint.tokenBase64 == null || endpoint.tokenBase64.isEmpty()) {
                        continue;
                    }
                    if (BluetoothL2capBulkTransport.TRANSPORT.equals(endpoint.transport)) {
                        if (endpoint.psm < 1 || endpoint.psm > 65535) continue;
                    } else {
                        if (endpoint.host == null || endpoint.host.isEmpty()
                                || endpoint.port < 1 || endpoint.port > 65535) {
                            continue;
                        }
                    }
                    parsed.add(endpoint);
                } catch (Exception ignored) {
                    // Skip malformed endpoint entries.
                }
            }
        }
        session.bulkEndpoints = Collections.unmodifiableList(parsed);
    }

    public void updateAuthenticatedPong(DeviceSession session, Frame frame) {
        if (session == null || frame == null || !session.authenticated) return;
        long sent = frame.payload.optLong("t0", 0);
        if (sent != 0 && sent == session.lastPingSentNs) {
            session.lastPingSentNs = 0L;
            long rttNanos = System.nanoTime() - sent;
            long rttMs = rttNanos / 1_000_000L;
            if (rttMs >= 0 && rttMs < 300_000L) {
                session.metrics.observe(rttMs);
                if (!session.isIpSession()) {
                    BluetoothL2capBulkTransport.observeRtt(session.address(), rttNanos);
                    telemetryHub.observeRtt(
                            session.address(),
                            CoordinatorTypes.LinkSlot.BT_RFCOMM,
                            rttMs,
                            session.metrics.standardDeviationMs());
                }
            }
        }
    }

    private String internetEndpointFor(DeviceSession session) {
        if (bulkContext == null || session == null) return null;
        String hiveId = session.remoteHiveId;
        for (com.jeevesh415.blutoothconnector.internet.PairingStore.Peer peer
                : com.jeevesh415.blutoothconnector.internet.PairingStore.list(bulkContext)) {
            if (hiveId != null && hiveId.equals(peer.hiveId) && peer.endpointId != null
                    && !peer.endpointId.isEmpty()) {
                return peer.endpointId;
            }
        }
        return null;
    }

    public void transferFile(String address, File file, TransferListener listener) {
        if (closed) {
            if (listener != null) {
                listener.onError(sessions.get(address), new IOException("Manager closed"));
            }
            return;
        }
        if (file == null || !file.isFile() || file.length() <= 0L) {
            if (listener != null) {
                listener.onError(sessions.get(address),
                        new IllegalArgumentException("File is missing or empty"));
            }
            return;
        }

        DeviceSession session = sessions.get(address);
        if (session == null) {
            if (listener != null) {
                listener.onError(null, new IllegalStateException("Device not connected: " + address));
            }
            return;
        }

        try {
            bulkExecutor.execute(() -> {
                try {
                    List<BulkEndpointInfo> endpoints = session.bulkEndpoints;
                    String endpointId = internetEndpointFor(session);
                    if (endpointId == null && session.address() != null && session.address().startsWith("iroh:")) {
                        endpointId = session.address().substring(5);
                    }
                    if (endpoints.isEmpty()) {
                        if (endpointId != null && !endpointId.isEmpty()
                                && com.jeevesh415.blutoothconnector.internet.HiveNetBridge.isLoaded()) {
                            String result = com.jeevesh415.blutoothconnector.internet.HiveNetBridge.sendFilePath(
                                    endpointId, file, file.getName());
                            if (result != null && result.startsWith("ERR:")) {
                                throw new IOException(result);
                            }
                            if (listener != null) listener.onComplete(session, file.length());
                            return;
                        }
                        throw new IllegalStateException("No bulk endpoint advertised");
                    }

                    BulkEndpointInfo bluetooth = null;
                    List<BulkEndpointInfo> tcpEndpoints = new ArrayList<>();
                    for (BulkEndpointInfo endpoint : endpoints) {
                        if (BluetoothL2capBulkTransport.TRANSPORT.equals(endpoint.transport)) {
                            if (bluetooth == null
                                    && endpoint.psm > 0
                                    && endpoint.psm <= 65535
                                    && endpoint.tokenBase64 != null
                                    && !endpoint.tokenBase64.isEmpty()) {
                                bluetooth = endpoint;
                            }
                        } else {
                            tcpEndpoints.add(endpoint);
                        }
                    }

                    Exception l2capFailure = null;
                    if (bluetooth != null && session.device != null) {
                        byte[] token = null;
                        try {
                            token = BulkTransferProtocol.decodeToken(bluetooth.tokenBase64);
                            long startNs = System.nanoTime();
                            long bytes = BluetoothL2capBulkTransport.send(
                                    session.device, bluetooth.psm, token, file);
                            double secs = Math.max(1e-6, (System.nanoTime() - startNs) / 1e9);
                            telemetryHub.observeThroughput(
                                    session.address(),
                                    CoordinatorTypes.LinkSlot.BT_L2CAP,
                                    bytes / secs);
                            if (listener != null) listener.onComplete(session, bytes);
                            return;
                        } catch (Exception bluetoothError) {
                            telemetryHub.observeFailure(
                                    session.address(), CoordinatorTypes.LinkSlot.BT_L2CAP);
                            l2capFailure = bluetoothError;
                        } finally {
                            if (token != null) Arrays.fill(token, (byte) 0);
                        }
                    }

                    if (tcpEndpoints.isEmpty()) {
                        if (endpointId != null && !endpointId.isEmpty()
                                && com.jeevesh415.blutoothconnector.internet.HiveNetBridge.isLoaded()) {
                            String result = com.jeevesh415.blutoothconnector.internet.HiveNetBridge.sendFilePath(
                                    endpointId, file, file.getName());
                            if (result != null && result.startsWith("ERR:")) throw new IOException(result);
                            if (listener != null) listener.onComplete(session, file.length());
                            return;
                        }
                        if (l2capFailure != null) throw l2capFailure;
                        throw new IllegalStateException("No usable bulk transport endpoint");
                    }
                    if (endpointId != null && !endpointId.isEmpty()
                            && com.jeevesh415.blutoothconnector.internet.HiveNetBridge.isLoaded()) {
                        final String internetPeer = endpointId;
                        final BulkEndpointInfo lan = tcpEndpoints.get(0);
                        java.util.ArrayList<SplitFileTransfer.PathSender> paths = new java.util.ArrayList<>();
                        paths.add(new SplitFileTransfer.PathSender() {
                            @Override public String name() { return "internet"; }
                            @Override public void send(
                                    File source, String remoteName, long offset, long length, String sha256)
                                    throws Exception {
                                String result = com.jeevesh415.blutoothconnector.internet.HiveNetBridge.sendFileRange(
                                        internetPeer, source, remoteName, offset, length);
                                if (result != null && result.startsWith("ERR:")) {
                                    throw new IOException(result);
                                }
                            }
                        });
                        paths.add(new SplitFileTransfer.PathSender() {
                            @Override public String name() { return "lan"; }
                            @Override public void send(
                                    File source, String remoteName, long offset, long length, String sha256)
                                    throws Exception {
                                byte[] token = BulkTransferProtocol.decodeToken(lan.tokenBase64);
                                try {
                                    TcpBulkEndpoint.sendRange(
                                            lan.host, lan.port, token, source, remoteName,
                                            offset, length, sha256);
                                } finally {
                                    Arrays.fill(token, (byte) 0);
                                }
                            }
                        });
                        long bytes = SplitFileTransfer.send(file, file.getName(), paths);
                        if (listener != null) listener.onComplete(session, bytes);
                        return;
                    }
                    try {
                        long bytes = MultipathFileTransfer.send(
                                bulkContext,
                                file,
                                tcpEndpoints,
                                4,
                                persistentScheduler,
                                coordinatorPolicy,
                                telemetryHub,
                                telemetryRecorder,
                                session.address());
                        if (listener != null) listener.onComplete(session, bytes);
                    } catch (Exception tcpError) {
                        if (l2capFailure != null) {
                            tcpError.addSuppressed(l2capFailure);
                        }
                        throw tcpError;
                    }
                } catch (Exception error) {
                    if (listener != null) listener.onError(session, error);
                }
            });
        } catch (RejectedExecutionException saturated) {
            if (listener != null) {
                listener.onError(session, new IllegalStateException(
                        "Bulk-transfer queue is full; retry after an active transfer finishes",
                        saturated));
            }
        }
    }

    public void reconnect(String address) {
        if (closed || address == null || address.isEmpty()) return;
        retryAttempts.remove(address);
        DeviceSession current = sessions.get(address);
        if (current != null) {
            closeSession(current, new IOException("Peer identity pin was reset; reconnecting"));
            return;
        }
        BluetoothDevice device = knownDevices.get(address);
        if (device != null && connecting.putIfAbsent(address, Boolean.TRUE) == null) {
            transport.connect(device);
        }
    }

    public void send(String address, Frame frame) throws Exception {
        DeviceSession session = sessions.get(address);
        if (session == null) {
            throw new IllegalStateException("Device not connected: " + address);
        }
        session.sendFrame(frame);
    }

    public void broadcast(Frame frame) {
        for (DeviceSession session : sessions.values()) {
            if (!session.authenticated) continue;
            try {
                session.sendSequenced(frame.version, frame.type, frame.timestampMs, frame.payload);
            } catch (Exception e) {
                closeSession(session, e);
            }
        }
    }

    private boolean acceptFrameSequence(DeviceSession current, Frame frame) {
        if (frame.sequence <= 0) return false;
        if (!current.authenticated) {
            if (!Protocol.HELLO.equals(frame.type)
                    && !Protocol.AUTH.equals(frame.type)
                    && !Protocol.AUTH_OK.equals(frame.type)) {
                return false;
            }
            if (current.lastRxSequence != Long.MIN_VALUE
                    && (frame.sequence <= current.lastRxSequence
                    || frame.sequence - current.lastRxSequence > MAX_PREAUTH_SEQ_JUMP)) {
                return false;
            }
            current.lastRxSequence = frame.sequence;
            return true;
        }
        if (frame.sequence <= current.lastRxSequence) {
            return false;
        }
        current.lastRxSequence = frame.sequence;
        current.lastRxMs = System.currentTimeMillis();
        return true;
    }

    @SuppressLint("MissingPermission")
    private void attach(BluetoothDevice device, BluetoothSocket socket, boolean incoming) {
        final String address = device.getAddress();
        if (!incoming) {
            connecting.remove(address);
        }

        if (incoming && device.getBondState() != BluetoothDevice.BOND_BONDED) {
            closeAndForget(address, socket);
            notifyConnectError(device, new SecurityException("Unpaired incoming Bluetooth device rejected"));
            return;
        }

        final DeviceSession[] sessionHolder = new DeviceSession[1];
        final FramedConnection[] connHolder = new FramedConnection[1];
        DeviceSession replaced = null;
        synchronized (admissionLock) {
            if (closed) {
                closeAndForget(address, socket);
                return;
            }
            if (sessions.size() >= MAX_CLASSIC_PEERS && !sessions.containsKey(address)) {
                closeAndForget(address, socket);
                retryLater(device);
                return;
            }
            DeviceSession old = sessions.get(address);
            if (old != null) {
                if (old.socket == socket) {
                    return;
                }
                long ageMs = System.currentTimeMillis() - old.lastRxMs;
                if (old.socket != null && old.socket.isConnected() && ageMs < DEAD_AFTER_MS) {
                    closeQuietly(socket);
                    return;
                }
                sessions.remove(address, old);
                replaced = old;
                try { old.connection.close(); } catch (Exception ignored) {}
                transport.forgetSocket(address, old.socket);
            }

            try {
                connHolder[0] = new FramedConnection(
                        socket.getInputStream(),
                        socket.getOutputStream(),
                        new FramedConnection.Listener() {
                            @Override public void onFrame(Frame frame) {
                                DeviceSession current = sessions.get(address);
                                if (current == null || current != sessionHolder[0]) return;
                                if (!acceptFrameSequence(current, frame)) return;
                                notifyFrame(current, frame);
                            }

                            @Override public void onClosed(Exception error) {
                                DeviceSession current = sessionHolder[0];
                                if (current != null && sessions.remove(address, current)) {
                                    current.clearEphemeralKeys();
                                    BluetoothL2capBulkTransport.forgetPeer(address);
                                    telemetryHub.removePeer(address);
                                    transport.forgetSocket(address, socket);
                                    current.state = DeviceSession.State.RECONNECTING;
                                    notifyDisconnected(current, error);
                                    retryLater(device);
                                }
                            }
                        });

                DeviceSession session = new DeviceSession(device, socket, connHolder[0]);
                sessionHolder[0] = session;
                knownDevices.put(address, device);
                sessions.put(address, session);
                retryAttempts.remove(address);
            } catch (Exception e) {
                closeAndForget(address, socket);
                retryLater(device);
                notifyConnectError(device, e);
                return;
            }
        }
        if (replaced != null) {
            replaced.clearEphemeralKeys();
            notifyDisconnected(replaced, new IOException("Stale session replaced"));
        }

        final DeviceSession session = sessionHolder[0];
        final FramedConnection conn = connHolder[0];
        try {
            controlIoExecutor.execute(() -> {
                try {
                    notifyConnected(session);
                    conn.startReader();
                    JSONObject hello = new JSONObject()
                            .put("role", "peer")
                            .put("bluetooth", bluetoothCapabilities.toJson())
                            .put("maxPeers", MAX_CLASSIC_PEERS)
                            .put("device", safeName(device))
                            .put("hiveId", bulkContext == null
                                    ? ""
                                    : com.jeevesh415.blutoothconnector.hive.DeviceIdentity.getHiveId(bulkContext));

                    if (bulkContext != null && session.localEphemeralKeyPair != null) {
                        hello.put("identityKey", SessionAuthenticator.publicKeyBase64(bulkContext));
                        hello.put("authNonce", Base64.getEncoder().encodeToString(session.localAuthNonce));
                        hello.put("ephKey", Base64.getEncoder().encodeToString(
                                session.localEphemeralKeyPair.getPublic().getEncoded()));
                    }
                    session.sendSequenced(Protocol.VERSION, Protocol.HELLO, System.currentTimeMillis(), hello);
                } catch (Exception e) {
                    if (sessions.remove(address, session)) {
                        session.clearEphemeralKeys();
                        try { conn.close(); } catch (Exception ignored) {}
                        closeAndForget(address, socket);
                        retryLater(device);
                    } else {
                        closeAndForget(address, socket);
                    }
                    notifyConnectError(device, e);
                }
            });
        } catch (RejectedExecutionException busy) {
            if (sessions.remove(address, session)) {
                session.clearEphemeralKeys();
            }
            closeAndForget(address, socket);
            notifyConnectError(device, new IOException("Control IO executor busy", busy));
        }
    }

    private void attachTcp(String peerKey, String displayName,
                           java.net.Socket socket, boolean incoming) {
        try {
            attachTcp(peerKey, displayName, socket, incoming,
                    socket.getInputStream(), socket.getOutputStream());
        } catch (Exception error) {
            closeQuietly(socket);
            notifyConnectError(null, error);
        }
    }

    private void attachTcp(String peerKey, String displayName,
                           java.net.Socket socket, boolean incoming,
                           java.io.InputStream input, java.io.OutputStream output) {
        if (!incoming) {
            connecting.remove(peerKey);
        }

        final DeviceSession[] sessionHolder = new DeviceSession[1];
        final FramedConnection[] connHolder = new FramedConnection[1];
        DeviceSession replaced = null;
        synchronized (admissionLock) {
            if (closed) {
                closeQuietly(socket);
                return;
            }
            if (sessions.size() >= MAX_CLASSIC_PEERS && !sessions.containsKey(peerKey)) {
                closeQuietly(socket);
                notifyConnectError(null, new IllegalStateException(
                        "Application peer limit reached: " + MAX_CLASSIC_PEERS));
                return;
            }
            DeviceSession old = sessions.get(peerKey);
            if (old != null) {
                if (old.tcpSocket == socket) {
                    return;
                }
                long ageMs = System.currentTimeMillis() - old.lastRxMs;
                if (old.tcpSocket != null && !old.tcpSocket.isClosed() && ageMs < DEAD_AFTER_MS) {
                    closeQuietly(socket);
                    return;
                }
                sessions.remove(peerKey, old);
                replaced = old;
                try { old.connection.close(); } catch (Exception ignored) {}
                closeQuietly(old.tcpSocket);
            }

            try {
                connHolder[0] = new FramedConnection(
                        input,
                        output,
                        new FramedConnection.Listener() {
                            @Override public void onFrame(Frame frame) {
                                DeviceSession current = sessionHolder[0];
                                if (current == null || sessions.get(current.address()) != current) return;
                                if (!acceptFrameSequence(current, frame)) return;
                                notifyFrame(current, frame);
                            }

                            @Override public void onClosed(Exception error) {
                                DeviceSession current = sessionHolder[0];
                                if (current != null && sessions.remove(current.address(), current)) {
                                    current.clearEphemeralKeys();
                                    telemetryHub.removePeer(current.address());
                                    closeQuietly(socket);
                                    boolean retry = current.outgoingIp
                                            && current.tcpHost != null
                                            && current.tcpPort > 0;
                                    current.state = retry
                                            ? DeviceSession.State.RECONNECTING
                                            : DeviceSession.State.CLOSED;
                                    notifyDisconnected(current, error);
                                    if (retry) {
                                        retryTcpLater(current.tcpHost, current.tcpPort);
                                    }
                                }
                            }
                        });

                String host = null;
                int port = 0;
                if (!incoming && socket.getRemoteSocketAddress() instanceof java.net.InetSocketAddress) {
                    java.net.InetSocketAddress remote =
                            (java.net.InetSocketAddress) socket.getRemoteSocketAddress();
                    host = remote.getAddress() == null
                            ? remote.getHostString()
                            : remote.getAddress().getHostAddress();
                    port = remote.getPort();
                } else if (!incoming) {
                    int colon = peerKey.lastIndexOf(':');
                    if (peerKey.startsWith("ip:") && colon > 3) {
                        host = peerKey.substring(3, colon);
                        try { port = Integer.parseInt(peerKey.substring(colon + 1)); }
                        catch (NumberFormatException ignored) { port = 0; }
                    }
                }
                DeviceSession session = new DeviceSession(
                        peerKey, displayName, socket, connHolder[0], host, port, !incoming);
                sessionHolder[0] = session;
                sessions.put(peerKey, session);
                retryAttempts.remove(peerKey);
                if (!incoming && host != null && port > 0) {
                    tcpRetryTargets.put(peerKey, new TcpRetryTarget(host, port));
                }
            } catch (Exception e) {
                closeQuietly(socket);
                notifyConnectError(null, e);
                return;
            }
        }
        if (replaced != null) {
            replaced.clearEphemeralKeys();
            notifyDisconnected(replaced, new IOException("Stale TCP session replaced"));
        }

        final DeviceSession session = sessionHolder[0];
        final FramedConnection conn = connHolder[0];
        try {
            controlIoExecutor.execute(() -> {
                try {
                    notifyConnected(session);
                    conn.startReader();
                    String localName = android.os.Build.MODEL;
                    if (localName == null || localName.isEmpty()) localName = "Android";
                    JSONObject hello = new JSONObject()
                            .put("role", "peer")
                            .put("transport", "tcp-ip")
                            .put("maxPeers", MAX_CLASSIC_PEERS)
                            .put("device", localName)
                            .put("hiveId", bulkContext == null
                                    ? ""
                                    : com.jeevesh415.blutoothconnector.hive.DeviceIdentity.getHiveId(bulkContext));

                    if (bulkContext != null && session.localEphemeralKeyPair != null) {
                        hello.put("identityKey", SessionAuthenticator.publicKeyBase64(bulkContext));
                        hello.put("authNonce", Base64.getEncoder().encodeToString(session.localAuthNonce));
                        hello.put("ephKey", Base64.getEncoder().encodeToString(
                                session.localEphemeralKeyPair.getPublic().getEncoded()));
                    }
                    session.sendSequenced(Protocol.VERSION, Protocol.HELLO, System.currentTimeMillis(), hello);
                } catch (Exception e) {
                    if (sessions.remove(peerKey, session)) {
                        session.clearEphemeralKeys();
                        try { conn.close(); } catch (Exception ignored) {}
                    }
                    closeQuietly(socket);
                    notifyConnectError(null, e);
                }
            });
        } catch (RejectedExecutionException busy) {
            if (sessions.remove(peerKey, session)) {
                session.clearEphemeralKeys();
            }
            closeQuietly(socket);
            notifyConnectError(null, new IOException("Control IO executor busy", busy));
        }
    }

    private void closeAndForget(String address, BluetoothSocket socket) {
        closeQuietly(socket);
        transport.forgetSocket(address, socket);
    }

    private static void closeQuietly(BluetoothSocket socket) {
        if (socket != null) {
            try { socket.close(); } catch (IOException ignored) {}
        }
    }

    private static void closeQuietly(java.net.Socket socket) {
        if (socket != null) {
            try { socket.close(); } catch (IOException ignored) {}
        }
    }

    private void healthTick() {
        if (closed) return;
        long now = System.currentTimeMillis();
        for (DeviceSession session : sessions.values()) {
            if (!session.authenticated) {
                if (now - session.connectedAtMs > HANDSHAKE_TIMEOUT_MS) {
                    closeSession(session, new IOException("Peer handshake timeout"));
                }
                continue;
            }
            if (now - session.lastRxMs > DEAD_AFTER_MS) {
                closeSession(session, new IOException("Peer heartbeat timeout"));
                continue;
            }
            try {
                controlIoExecutor.execute(() -> {
                    if (closed || !session.authenticated || sessions.get(session.address()) != session) {
                        return;
                    }
                    try {
                        long t0 = System.nanoTime();
                        session.lastPingSentNs = t0;
                        session.sendSequenced(
                                Protocol.VERSION,
                                Protocol.PING,
                                System.currentTimeMillis(),
                                new JSONObject().put("t0", t0));
                    } catch (Exception e) {
                        closeSession(session, e);
                    }
                });
            } catch (RejectedExecutionException ignored) {
                // Skip one heartbeat tick under heavy load.
            }
        }
    }

    private void closeSession(DeviceSession session, Exception error) {
        String address = session.address();
        if (sessions.remove(address, session)) {
            session.clearEphemeralKeys();
            telemetryHub.removePeer(address);
            if (!session.isIpSession()) {
                BluetoothL2capBulkTransport.forgetPeer(address);
                session.state = DeviceSession.State.RECONNECTING;
            } else if (session.outgoingIp && session.tcpHost != null && session.tcpPort > 0) {
                session.state = DeviceSession.State.RECONNECTING;
            } else {
                session.state = DeviceSession.State.CLOSED;
            }
            try { session.connection.close(); } catch (Exception ignored) {}
            if (session.socket != null) {
                transport.forgetSocket(address, session.socket);
            }
            closeQuietly(session.tcpSocket);
            notifyDisconnected(session, error);
            if (session.device != null) {
                retryLater(session.device);
            } else if (session.outgoingIp && session.tcpHost != null && session.tcpPort > 0) {
                retryTcpLater(session.tcpHost, session.tcpPort);
            }
        }
    }

    public void closeUnauthenticated(DeviceSession session, Exception error) {
        if (session == null || session.authenticated) return;
        closeSession(session, error == null
                ? new IOException("Peer setup failed")
                : error);
    }

    public void rekeySession(DeviceSession session, String nextKey) {
        if (session == null || nextKey == null || nextKey.isEmpty()) return;
        String previous = session.address();
        if (nextKey.equals(previous)) return;
        synchronized (admissionLock) {
            DeviceSession mapped = sessions.get(previous);
            if (mapped != session) return;
            DeviceSession existing = sessions.get(nextKey);
            if (existing != null && existing != session) {
                sessions.remove(nextKey, existing);
                try { existing.connection.close(); } catch (Exception ignored) {}
                closeQuietly(existing.tcpSocket);
            }
            sessions.remove(previous, session);
            session.rekey(nextKey);
            sessions.put(nextKey, session);
            TcpRetryTarget retry = tcpRetryTargets.remove(previous);
            if (retry != null) tcpRetryTargets.put(nextKey, retry);
            Integer attempts = retryAttempts.remove(previous);
            if (attempts != null) retryAttempts.put(nextKey, attempts);
        }
    }

    private void retryTcpLater(String host, int port) {
        if (closed || host == null || host.isEmpty() || port < 1) return;
        String key = TcpControlTransport.formatPeerKey(host, port);
        int attempt = retryAttempts.merge(key, 1, Integer::sum);
        if (attempt > MAX_RETRY_ATTEMPTS) return;
        long delay = Math.min(30L, 3L << Math.min(attempt - 1, 4));
        try {
            scheduler.schedule(() -> {
                if (closed) return;
                boolean already = false;
                for (DeviceSession session : sessions.values()) {
                    if (session.outgoingIp
                            && host.equals(session.tcpHost)
                            && port == session.tcpPort) {
                        already = true;
                        break;
                    }
                }
                if (!already && connecting.putIfAbsent(key, Boolean.TRUE) == null) {
                    tcpTransport.connect(host, port);
                }
            }, delay, TimeUnit.SECONDS);
        } catch (RejectedExecutionException ignored) {
            // Manager closed concurrently.
        }
    }

    private void retryLater(BluetoothDevice device) {
        if (closed || device == null) return;
        String address = device.getAddress();
        int attempt = retryAttempts.merge(address, 1, Integer::sum);
        if (attempt > MAX_RETRY_ATTEMPTS) return;
        long delay = Math.min(30L, 3L << Math.min(attempt - 1, 4));
        try {
            scheduler.schedule(() -> {
                if (!closed
                        && !sessions.containsKey(address)
                        && connecting.putIfAbsent(address, Boolean.TRUE) == null) {
                    transport.connect(device);
                }
            }, delay, TimeUnit.SECONDS);
        } catch (RejectedExecutionException ignored) {
            // Manager closed concurrently.
        }
    }

    private void notifyConnected(DeviceSession session) {
        for (Listener l : listeners) {
            try { l.onConnected(session); } catch (Exception ignored) {}
        }
    }

    private void notifyFrame(DeviceSession session, Frame frame) {
        for (Listener l : listeners) {
            try { l.onFrame(session, frame); } catch (Exception ignored) {}
        }
    }

    private void notifyDisconnected(DeviceSession session, Exception error) {
        for (Listener l : listeners) {
            try { l.onDisconnected(session, error); } catch (Exception ignored) {}
        }
    }

    private void notifyConnectError(BluetoothDevice device, Exception error) {
        for (Listener l : listeners) {
            try { l.onConnectError(device, error); } catch (Exception ignored) {}
        }
    }

    @SuppressLint("MissingPermission")
    private String safeName(BluetoothDevice device) {
        try {
            String name = device.getName();
            return name == null ? "unknown" : name;
        } catch (Exception e) {
            return "unknown";
        }
    }

    private static final class TcpRetryTarget {
        final String host;
        final int port;
        TcpRetryTarget(String host, int port) {
            this.host = host;
            this.port = port;
        }
    }

    @Override
    public void close() {
        synchronized (admissionLock) {
            closed = true;
        }
        scheduler.shutdownNow();
        controlIoExecutor.shutdownNow();
        bulkExecutor.shutdownNow();
        telemetryRecorder.close();
        for (DeviceSession session : sessions.values()) {
            session.clearEphemeralKeys();
            telemetryHub.removePeer(session.address());
            if (!session.isIpSession()) {
                BluetoothL2capBulkTransport.forgetPeer(session.address());
            }
            session.state = DeviceSession.State.CLOSED;
            try { session.connection.close(); } catch (Exception ignored) {}
            closeQuietly(session.tcpSocket);
        }
        sessions.clear();
        transport.close();
        tcpTransport.close();
        knownDevices.clear();
        retryAttempts.clear();
        connecting.clear();
        listeners.clear();
    }
}
