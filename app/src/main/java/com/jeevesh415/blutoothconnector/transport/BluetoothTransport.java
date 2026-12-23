package com.jeevesh415.blutoothconnector.transport;

import android.annotation.SuppressLint;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothServerSocket;
import android.bluetooth.BluetoothSocket;
import com.jeevesh415.blutoothconnector.protocol.Protocol;

import java.io.IOException;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

public final class BluetoothTransport implements AutoCloseable {
    public interface Listener {
        void onConnected(BluetoothDevice device, BluetoothSocket socket, boolean incoming);
        void onError(BluetoothDevice device, Exception error);
    }

    private final BluetoothAdapter adapter;
    private final Listener listener;
    private final Map<String, BluetoothSocket> sockets = new ConcurrentHashMap<>();
    private final ExecutorService connectExecutor = Executors.newCachedThreadPool();
    private volatile BluetoothServerSocket serverSocket;
    private volatile boolean running;

    public BluetoothTransport(BluetoothAdapter adapter, Listener listener) {
        if (adapter == null) throw new IllegalArgumentException("Bluetooth adapter is null");
        this.adapter = adapter;
        this.listener = listener;
    }

    public boolean isListening() {
        return running && serverSocket != null;
    }

    @SuppressLint("MissingPermission")
    public synchronized void listen() throws IOException {
        if (running && serverSocket != null) return;
        closeServer();
        if (!adapter.isEnabled()) {
            throw new IOException("Bluetooth is turned off");
        }
        serverSocket = adapter.listenUsingRfcommWithServiceRecord(
                "Blutooth Connector", Protocol.RFCOMM_UUID);
        running = true;

        connectExecutor.execute(() -> {
            while (running) {
                BluetoothServerSocket server = serverSocket;
                if (server == null) break;
                try {
                    BluetoothSocket accepted = server.accept();
                    BluetoothDevice device = accepted.getRemoteDevice();
                    String addr = device.getAddress();
                    BluetoothSocket existing = sockets.get(addr);
                    if (existing != null && existing.isConnected()) {
                        try { accepted.close(); } catch (IOException ignored) {}
                        continue;
                    }
                    sockets.put(addr, accepted);
                    listener.onConnected(device, accepted, true);
                } catch (Exception e) {
                    if (running) {
                        listener.onError(null, e);
                        // Avoid tight spin if the server socket was invalidated (e.g. BT toggled off).
                        if (serverSocket == null || !adapter.isEnabled()) {
                            closeServer();
                            break;
                        }
                    }
                }
            }
        });
    }

    @SuppressLint("MissingPermission")
    public void connect(BluetoothDevice device) {
        if (device == null) return;
        connectExecutor.execute(() -> {
            if (!adapter.isEnabled()) {
                listener.onError(device, new IOException("Bluetooth is turned off"));
                return;
            }
            String addr = device.getAddress();
            BluetoothSocket previous = sockets.get(addr);
            if (previous != null && previous.isConnected()) {
                listener.onConnected(device, previous, false);
                return;
            }

            Exception lastError = null;
            for (int attempt = 0; attempt < 2; attempt++) {
                BluetoothSocket socket = null;
                try {
                    if (adapter.isDiscovering()) {
                        adapter.cancelDiscovery();
                    }
                    if (attempt > 0) {
                        // Give the remote SDP/RFCOMM stack a brief moment to settle.
                        Thread.sleep(400);
                    }
                    socket = device.createRfcommSocketToServiceRecord(Protocol.RFCOMM_UUID);
                    socket.connect();
                    BluetoothSocket raceExisting = sockets.putIfAbsent(addr, socket);
                    if (raceExisting != null && raceExisting.isConnected()) {
                        try { socket.close(); } catch (IOException ignored) {}
                        listener.onConnected(device, raceExisting, false);
                        return;
                    }
                    sockets.put(addr, socket);
                    listener.onConnected(device, socket, false);
                    return;
                } catch (Exception e) {
                    lastError = e;
                    if (socket != null) {
                        try { socket.close(); } catch (IOException ignored) {}
                    }
                }
            }
            listener.onError(device, lastError == null
                    ? new IOException("Bluetooth connect failed")
                    : lastError);
        });
    }

    @SuppressLint("MissingPermission")
    public Set<BluetoothDevice> pairedDevices() {
        return adapter.getBondedDevices();
    }

    public int connectedCount() {
        return sockets.size();
    }

    public void disconnect(String address) {
        BluetoothSocket socket = sockets.remove(address);
        if (socket != null) {
            try { socket.close(); } catch (IOException ignored) {}
        }
    }

    public void forgetSocket(String address, BluetoothSocket socket) {
        sockets.remove(address, socket);
    }

    private synchronized void closeServer() {
        running = false;
        if (serverSocket != null) {
            try { serverSocket.close(); } catch (IOException ignored) {}
            serverSocket = null;
        }
    }

    @Override
    public void close() {
        closeServer();
        for (BluetoothSocket socket : sockets.values()) {
            try { socket.close(); } catch (IOException ignored) {}
        }
        sockets.clear();
        connectExecutor.shutdownNow();
    }
}
