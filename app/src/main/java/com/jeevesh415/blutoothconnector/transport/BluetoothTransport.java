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
import java.util.concurrent.Executors;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

public final class BluetoothTransport implements AutoCloseable {
    public interface Listener {
        void onConnected(BluetoothDevice device, BluetoothSocket socket, boolean incoming);
        void onError(BluetoothDevice device, Exception error);
    }

    private static final int MAX_WORKERS = 16;
    private static final long CONNECT_TIMEOUT_MS = 12_000L;

    private final BluetoothAdapter adapter;
    private final Listener listener;
    private final Map<String, BluetoothSocket> sockets = new ConcurrentHashMap<>();
    private final Map<String, Set<BluetoothSocket>> inFlightConnects = new ConcurrentHashMap<>();
    private final ExecutorService connectExecutor = new ThreadPoolExecutor(
            2, MAX_WORKERS, 30L, TimeUnit.SECONDS,
            new LinkedBlockingQueue<>(32),
            runnable -> {
                Thread t = new Thread(runnable, "bt-transport");
                t.setDaemon(true);
                return t;
            },
            new ThreadPoolExecutor.AbortPolicy());
    private final ScheduledExecutorService watchdog = Executors.newSingleThreadScheduledExecutor(r -> {
        Thread t = new Thread(r, "bt-connect-watchdog");
        t.setDaemon(true);
        return t;
    });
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
        if (!safeAdapterEnabled()) {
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

    private boolean safeAdapterEnabled() {
        try {
            return adapter.isEnabled();
        } catch (RuntimeException error) {
            return false;
        }
    }

    @SuppressLint("MissingPermission")
    private void acceptLoop(BluetoothServerSocket expected) {
        int consecutiveErrors = 0;
        try {
            while (running && !closed && serverSocket == expected) {
                BluetoothSocket accepted = null;
                try {
                    accepted = expected.accept();
                    consecutiveErrors = 0;
                    BluetoothDevice device = accepted.getRemoteDevice();
                    String addr = device.getAddress();
                    final BluetoothSocket candidate = accepted;
                    final BluetoothSocket[] displaced = new BluetoothSocket[1];
                    final boolean[] installed = {false};
                    sockets.compute(addr, (k, existing) -> {
                        if (existing != null && existing.isConnected()) {
                            return existing;
                        }
                        displaced[0] = existing;
                        installed[0] = true;
                        return candidate;
                    });
                    if (displaced[0] != null) {
                        closeQuietly(displaced[0]);
                    }
                    if (!installed[0] || closed) {
                        closeQuietly(accepted);
                        accepted = null;
                        continue;
                    }
                    accepted = null;
                    notifyConnected(device, candidate, true);
                } catch (Exception e) {
                    closeQuietly(accepted);
                    if (!running || closed || serverSocket != expected) {
                        break;
                    }
                    consecutiveErrors++;
                    notifyError(null, e);
                    if (e instanceof SecurityException || !safeAdapterEnabled() || consecutiveErrors >= 5) {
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
        } finally {
            synchronized (this) {
                if (serverSocket == expected) {
                    closeServer();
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

    private void addInFlight(String addr, BluetoothSocket socket) {
        inFlightConnects.compute(addr, (k, set) -> {
            Set<BluetoothSocket> target = set != null ? set : ConcurrentHashMap.newKeySet();
            target.add(socket);
            return target;
        });
    }

    private void removeInFlight(String addr, BluetoothSocket socket) {
        inFlightConnects.computeIfPresent(addr, (k, set) -> {
            set.remove(socket);
            return set.isEmpty() ? null : set;
        });
    }

    @SuppressLint("MissingPermission")
    private void connectWorker(BluetoothDevice device) {
        if (closed) return;
        if (!safeAdapterEnabled()) {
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
            ScheduledFuture<?> timer = null;
            try {
                try {
                    if (adapter.isDiscovering()) {
                        adapter.cancelDiscovery();
                    }
                } catch (SecurityException ignored) {
                    // BLUETOOTH_SCAN may not be granted while BLUETOOTH_CONNECT is granted.
                }
                if (attempt > 0) {
                    Thread.sleep(400);
                }
                if (closed) return;
                socket = device.createRfcommSocketToServiceRecord(Protocol.RFCOMM_UUID);
                final BluetoothSocket activeSocket = socket;
                addInFlight(addr, activeSocket);
                if (closed) {
                    removeInFlight(addr, activeSocket);
                    closeQuietly(activeSocket);
                    return;
                }
                timer = watchdog.schedule(() -> closeQuietly(activeSocket),
                        CONNECT_TIMEOUT_MS, TimeUnit.MILLISECONDS);
                activeSocket.connect();
                timer.cancel(false);
                removeInFlight(addr, activeSocket);
                if (closed) {
                    closeQuietly(activeSocket);
                    return;
                }
                final BluetoothSocket[] displaced = new BluetoothSocket[1];
                final boolean[] installed = {false};
                BluetoothSocket winner = sockets.compute(addr, (k, existing) -> {
                    if (existing != null && existing.isConnected()) {
                        return existing;
                    }
                    displaced[0] = existing;
                    installed[0] = true;
                    return activeSocket;
                });
                if (displaced[0] != null) {
                    closeQuietly(displaced[0]);
                }
                if (!installed[0]) {
                    closeQuietly(activeSocket);
                    notifyConnected(device, winner, false);
                    return;
                }
                notifyConnected(device, activeSocket, false);
                return;
            } catch (SecurityException secError) {
                if (timer != null) timer.cancel(false);
                if (socket != null) removeInFlight(addr, socket);
                closeQuietly(socket);
                lastError = secError;
                break; // Do not retry missing permission.
            } catch (InterruptedException ie) {
                if (timer != null) timer.cancel(false);
                Thread.currentThread().interrupt();
                lastError = ie;
                if (socket != null) removeInFlight(addr, socket);
                closeQuietly(socket);
                break;
            } catch (Exception e) {
                if (timer != null) timer.cancel(false);
                lastError = e;
                if (socket != null) removeInFlight(addr, socket);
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
        if (address == null) return;
        Set<BluetoothSocket> pending = inFlightConnects.remove(address);
        if (pending != null) {
            for (BluetoothSocket s : pending) closeQuietly(s);
        }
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
        for (Set<BluetoothSocket> set : inFlightConnects.values()) {
            for (BluetoothSocket socket : set) {
                closeQuietly(socket);
            }
        }
        inFlightConnects.clear();
        for (BluetoothSocket socket : sockets.values()) {
            closeQuietly(socket);
        }
        sockets.clear();
        watchdog.shutdownNow();
        connectExecutor.shutdownNow();
    }
}
