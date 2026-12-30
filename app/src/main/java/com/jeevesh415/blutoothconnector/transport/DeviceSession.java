package com.jeevesh415.blutoothconnector.transport;

import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothSocket;

import com.jeevesh415.blutoothconnector.protocol.ControlReplayGuard;
import com.jeevesh415.blutoothconnector.protocol.Frame;
import com.jeevesh415.blutoothconnector.security.SessionAuthenticator;

import java.security.SecureRandom;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicLong;

public final class DeviceSession {
    public enum State {
        CONNECTING, CONNECTED, RECONNECTING, CLOSED
    }

    public final BluetoothDevice device;
    public final BluetoothSocket socket;
    public final java.net.Socket tcpSocket;
    private volatile String peerKey;
    private final String displayName;
    public final String tcpHost;
    public final int tcpPort;
    public final boolean outgoingIp;
    public final FramedConnection connection;
    public final ConnectionMetrics metrics = new ConnectionMetrics();
    public volatile List<BulkEndpointInfo> bulkEndpoints = java.util.Collections.emptyList();

    private final AtomicLong txSequence = new AtomicLong(0);
    public final Object txLock = new Object();
    public final Object commandLock = new Object();

    public final byte[] localAuthNonce =
            SessionAuthenticator.newNonce(new SecureRandom());
    public volatile java.security.KeyPair localEphemeralKeyPair =
            SessionAuthenticator.generateEphemeralKeyPair();
    public volatile byte[] remoteAuthNonce;
    public volatile byte[] remoteIdentityKey;
    public volatile byte[] remoteEphemeralKey;
    public volatile boolean localAuthSent;
    public volatile boolean remoteAuthVerified;
    public volatile boolean authOkReceived;
    public volatile boolean authenticated;
    public volatile boolean hiveProved;
    public volatile boolean irohTransport;
    public volatile String hiveNonceHex;
    public volatile String remoteHiveId;

    public void clearEphemeralKeys() {
        localEphemeralKeyPair = null;
        byte[] re = remoteEphemeralKey;
        remoteEphemeralKey = null;
        if (re != null) java.util.Arrays.fill(re, (byte) 0);
    }

    public volatile State state = State.CONNECTED;
    public volatile long connectedAtMs;
    public volatile long lastRxMs;
    public volatile long lastTxMs;
    public volatile long lastPingSentNs;
    public volatile long lastRxSequence = Long.MIN_VALUE;
    public volatile int reconnectAttempt;
    /** Rejects replayed or out-of-order authenticated control frames. */
    public final ControlReplayGuard replayGuard = new ControlReplayGuard();

    public DeviceSession(BluetoothDevice device, BluetoothSocket socket,
                         FramedConnection connection) {
        this.device = device;
        this.socket = socket;
        this.tcpSocket = null;
        this.peerKey = device.getAddress();
        this.displayName = null;
        this.tcpHost = null;
        this.tcpPort = 0;
        this.outgoingIp = false;
        this.connection = connection;
        this.connectedAtMs = System.currentTimeMillis();
        this.lastRxMs = this.connectedAtMs;
        this.lastTxMs = this.connectedAtMs;
    }

    public DeviceSession(String peerKey, String displayName, java.net.Socket tcpSocket,
                         FramedConnection connection) {
        this(peerKey, displayName, tcpSocket, connection, null, 0, false);
    }

    public DeviceSession(String peerKey, String displayName, java.net.Socket tcpSocket,
                         FramedConnection connection, String tcpHost, int tcpPort,
                         boolean outgoingIp) {
        if (peerKey == null || peerKey.isEmpty()) throw new IllegalArgumentException("peerKey");
        this.device = null;
        this.socket = null;
        this.tcpSocket = tcpSocket;
        this.peerKey = peerKey;
        this.displayName = displayName == null || displayName.isEmpty() ? peerKey : displayName;
        this.tcpHost = tcpHost;
        this.tcpPort = tcpPort;
        this.outgoingIp = outgoingIp;
        this.connection = connection;
        this.connectedAtMs = System.currentTimeMillis();
        this.lastRxMs = this.connectedAtMs;
        this.lastTxMs = this.connectedAtMs;
    }

    public boolean isIpSession() {
        return tcpSocket != null || device == null;
    }

    public String displayName() {
        return displayName;
    }

    public long nextSequence() {
        return txSequence.incrementAndGet();
    }

    /** Sends a frame while keeping sequence allocation and socket write ordered together. */
    public void sendFrame(Frame frame) throws Exception {
        synchronized (txLock) {
            connection.send(frame);
            lastTxMs = System.currentTimeMillis();
        }
    }

    /** Allocates a fresh sequence number and sends the frame atomically on the TX lane. */
    public long sendSequenced(
            int version,
            String type,
            long timestampMs,
            org.json.JSONObject payload) throws Exception {
        synchronized (txLock) {
            long seq = nextSequence();
            connection.send(new Frame(version, type, seq, timestampMs, payload));
            lastTxMs = System.currentTimeMillis();
            return seq;
        }
    }

    public String address() { return peerKey; }

    public void rekey(String nextKey) {
        if (nextKey == null || nextKey.isEmpty()) {
            throw new IllegalArgumentException("peerKey");
        }
        this.peerKey = nextKey;
    }
}
