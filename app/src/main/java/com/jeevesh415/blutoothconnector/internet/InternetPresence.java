package com.jeevesh415.blutoothconnector.internet;

import android.content.Context;
import android.net.ConnectivityManager;
import android.net.Network;
import android.net.NetworkCapabilities;

import com.jeevesh415.blutoothconnector.transport.DeviceSession;
import com.jeevesh415.blutoothconnector.transport.MultiDeviceManager;

import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Internet-first presence: paired peers reconnect over iroh whenever the
 * device is online. Bluetooth and local Wi-Fi stay available as fallback.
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
            try { Thread.sleep(15000); } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                return;
            }
        }
    }

    private void tick() {
        com.jeevesh415.blutoothconnector.hive.HiveMembership.publishSelf(context);
        if (com.jeevesh415.blutoothconnector.hive.ControllerAccessGate.isControllerUnlocked(context)) {
            com.jeevesh415.blutoothconnector.hive.HiveMembership.discover(context);
        }
        List<PairingStore.Peer> paired = PairingStore.list(context);
        if (paired.isEmpty()) {
            notifyStatus("Internet ready. Enter the hive code to find enrolled devices.");
            return;
        }
        int connected = 0;
        for (PairingStore.Peer peer : paired) {
            if (peer.endpointId == null || peer.endpointId.isEmpty()) continue;
            if (com.jeevesh415.blutoothconnector.hive.ControllerAccessGate.isControllerUnlocked(context)) {
                HiveNetBridge.hiveProve(peer.endpointId);
            } else {
                HiveNetBridge.allow(peer.endpointId);
            }
            if (alreadyConnected(peer)) {
                connected++;
                continue;
            }
            if (peer.desktop()) {
                connected++;
                continue;
            }
            if (peers != null) {
                try {
                    peers.connectIroh(peer.endpointId, peer.name);
                } catch (Exception ignored) {}
            }
        }
        notifyStatus("Internet primary • paired " + paired.size() + " • connected " + connected);
    }

    private boolean alreadyConnected(PairingStore.Peer peer) {
        if (peers == null) return false;
        String key = "iroh:" + peer.endpointId;
        if (peers.session(key) != null) return true;
        for (DeviceSession session : peers.sessions()) {
            if (session.remoteHiveId != null && session.remoteHiveId.equals(peer.hiveId)) return true;
            if (session.address() != null && session.address().contains(peer.endpointId)) return true;
        }
        return false;
    }

    private boolean internetAvailable() {
        ConnectivityManager cm = context.getSystemService(ConnectivityManager.class);
        if (cm == null) return false;
        Network network = cm.getActiveNetwork();
        if (network == null) return false;
        NetworkCapabilities caps = cm.getNetworkCapabilities(network);
        return caps != null && caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET);
    }

    private void notifyStatus(String status) {
        if (listener != null) listener.onInternetStatus(status);
    }

    @Override public synchronized void close() {
        running.set(false);
        if (worker != null) worker.interrupt();
    }
}
