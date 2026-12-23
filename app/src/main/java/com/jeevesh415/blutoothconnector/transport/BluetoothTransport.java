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
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

public final class BluetoothTransport implements AutoCloseable {
    public interface Listener {
        void onConnected(BluetoothDevice device, BluetoothSocket socket, boolean incoming);
        void onError(BluetoothDevice device, Exception error);
    }

    private static final int MAX_WORKERS = 16;

    private final BluetoothAdapter adapter;
    private final Listener listener;
    private final Map<String, BluetoothSocket> sockets = new ConcurrentHashMap<>();
    private final Map<String, BluetoothSocket> inFlightConnects = new ConcurrentHashMap<>();
    private final ExecutorService connectExecutor = new ThreadPoolExecutor(
            2, MAX_WORKERS, 30L, TimeUnit.SECONDS,
            new LinkedBlockingQueue<>(32),
            runnable -> {
                Thread t = new Thread(runnable, "bt-transport");
                t.setDaemon(true);
                return t;
            },
            new ThreadPoolExecutor.AbortPolicy());
    private volatile BluetoothServerSocket serverSocket;
    private volatile boolean running;
    private volatile boolean closed;

    public BluetoothTransport(BluetoothAdapter adapter, Listener listener) {
        if (adapter == null) throw new IllegalArgumentException("Bluetooth adapter is null");
        this.adapter = adapter;
        this.listener = listener;
    }

    public boolean isListening() {
        return running && !closed && serverSocket != null;
    }

    @SuppressLint("MissingPermission")
    public synchronized void listen() throws IOException {
        if (closed) throw new IOException("Transport closed");
        if (running && serverSocket != null) return;
        closeServer();
        if (!adapter.isEnabled()) {
            throw new IOException("Bluetooth is turned off");
        }
        final BluetoothServerSocket expected = adapter.listenUsingRfcommWithServiceRecord(
                "Bluetooth Connector Hive", Protocol.RFCOMM_UUID);
        serverSocket = expected;
        running = true;

        try {
            connectExecutor.execute(() -> acceptLoop(expected));
        } catch (RejectedExecutionException error) {
            closeServer();
            throw new IOException("Bluetooth accept worker unavailable", error);
        }
    }

    @SuppressLint("MissingPermission")
    private void acceptLoop(BluetoothServerSocket expected) {
        int consecutiveErrors = 0;
        while (running && !closed && serverSocket == expected) {
            try {
                BluetoothSocket accepted = expected.accept();
                consecutiveErrors = 0;
                BluetoothDevice device = accepted.getRemoteDevice();
                String addr = device.getAddress();
                final boolean[] installed = {false};
                sockets.compute(addr, (k, existing) -> {
                    if (existing != null && existing.isConnected()) {
                        return existing;
                    }
                    installed[0] = true;
                    return accepted;
                });
                if (!installed[0] || closed) {
                    closeQuietly(accepted);
                    continue;
                }
                notifyConnected(device, accepted, true);
            } catch (Exception e) {
                if (!running || closed || serverSocket != expected) {
                    break;
                }
                consecutiveErrors++;
                notifyError(null, e);
                if (!adapter.isEnabled() || consecutiveErrors >= 5) {
                    synchronized (this) {
                        if (serverSocket == expected) {
                            closeServer();
                        }
                    }
                    break;
                }
                try {
                    Thread.sleep(Math.min(2000L, 250L * consecutiveErrors));
                } catch (InterruptedException ie) {
                    Thread.currentThread().interrupt();
                    break;
                }
            }
        }
    }

    @SuppressLint("MissingPermission")
    public void connect(BluetoothDevice device) {
        if (closed || device == null) return;
        try {
            connectExecutor.execute(() -> connectWorker(device));
        } catch (RejectedExecutionException error) {
            notifyError(device, new IOException("Bluetooth connector queue full", error));
        }
    }

    @SuppressLint("MissingPermission")
    private void connectWorker(BluetoothDevice device) {
        if (closed) return;
        if (!adapter.isEnabled()) {
            notifyError(device, new IOException("Bluetooth is turned off"));
            return;
        }
        String addr = device.getAddress();
        BluetoothSocket previous = sockets.get(addr);
        if (previous != null && previous.isConnected()) {
            notifyConnected(device, previous, false);
            return;
        }

        Exception lastError = null;
        for (int attempt = 0; attempt < 2 && !closed; attempt++) {
            BluetoothSocket socket = null;
            try {
                if (adapter.isDiscovering()) {
                    adapter.cancelDiscovery();
                }
                if (attempt > 0) {
                    Thread.sleep(400);
                }
                if (closed) return;
                socket = device.createRfcommSocketToServiceRecord(Protocol.RFCOMM_UUID);
                inFlightConnects.put(addr, socket);
                socket.connect();
                inFlightConnects.remove(addr, socket);
                if (closed) {
                    closeQuietly(socket);
                    return;
                }
                final BluetoothSocket candidate = socket;
                final boolean[] installed = {false};
                BluetoothSocket winner = sockets.compute(addr, (k, existing) -> {
                    if (existing != null && existing.isConnected()) {
                        return existing;
                    }
                    installed[0] = true;
                    return candidate;
                });
                if (!installed[0]) {
                    closeQuietly(candidate);
                    notifyConnected(device, winner, false);
                    return;
                }
                notifyConnected(device, candidate, false);
                return;
            } catch (InterruptedException ie) {
                Thread.currentThread().interrupt();
                lastError = ie;
                closeQuietly(socket);
                if (socket != null) inFlightConnects.remove(addr, socket);
                break;
            } catch (Exception e) {
                lastError = e;
                if (socket != null) inFlightConnects.remove(addr, socket);
                closeQuietly(socket);
            }
        }
        if (!closed) {
            notifyError(device, lastError == null
                    ? new IOException("Bluetooth connect failed")
                    : lastError);
        }
    }

    private void notifyConnected(BluetoothDevice device, BluetoothSocket socket, boolean incoming) {
        if (listener != null) listener.onConnected(device, socket, incoming);
    }

    private void notifyError(BluetoothDevice device, Exception error) {
        if (listener != null) listener.onError(device, error);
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
        closeQuietly(socket);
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

    private static void closeQuietly(BluetoothSocket socket) {
        if (socket != null) {
            try { socket.close(); } catch (IOException ignored) {}
        }
    }

    @Override
    public void close() {
        closed = true;
        closeServer();
        for (BluetoothSocket socket : inFlightConnects.values()) {
            closeQuietly(socket);
        }
        inFlightConnects.clear();
        for (BluetoothSocket socket : sockets.values()) {
            closeQuietly(socket);
        }
        sockets.clear();
        connectExecutor.shutdownNow();
    }
}
