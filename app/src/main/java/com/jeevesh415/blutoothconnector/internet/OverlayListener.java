package com.jeevesh415.blutoothconnector.internet;

import android.content.Context;

import com.jeevesh415.blutoothconnector.hive.DeviceIdentity;
import com.jeevesh415.blutoothconnector.transport.MultiDeviceManager;

import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.concurrent.atomic.AtomicBoolean;

/** Accepts inbound internet overlay sessions from previously paired peers. */
public final class OverlayListener implements AutoCloseable {
    public static final int PORT = 47826;

    private final Context context;
    private final MultiDeviceManager peers;
    private final AtomicBoolean closed = new AtomicBoolean();
    private volatile ServerSocket server;

    public OverlayListener(Context context, MultiDeviceManager peers) {
        this.context = context.getApplicationContext();
        this.peers = peers;
    }

    public synchronized void start() throws Exception {
        if (server != null && !server.isClosed()) return;
        ServerSocket ss = new ServerSocket();
        ss.setReuseAddress(true);
        ss.bind(new InetSocketAddress(PORT));
        server = ss;
        Thread t = new Thread(() -> acceptLoop(ss), "hive-overlay-accept");
        t.setDaemon(true);
        t.start();
    }

    private void acceptLoop(ServerSocket ss) {
        while (!closed.get() && !ss.isClosed()) {
            Socket socket = null;
            try {
                socket = ss.accept();
                socket.setSoTimeout(12_000);
                Socket accepted = socket;
                new Thread(() -> handle(accepted), "hive-overlay-handshake").start();
                socket = null;
            } catch (Exception ignored) {
                if (socket != null) try { socket.close(); } catch (Exception ignoredClose) {}
            }
        }
    }

    private void handle(Socket socket) {
        try {
            String localId = DeviceIdentity.getHiveId(context);
            InternetOverlay overlay = InternetOverlay.handshake(socket, localId, remoteId -> {
                for (PairingStore.Peer peer : PairingStore.list(context)) {
                    if (remoteId.equals(peer.hiveId)) return peer.secret;
                }
                return null;
            });
            socket.setSoTimeout(35_000);
            peers.attachInternetSocket(socket, overlay.input, overlay.output, overlay.remoteId);
        } catch (Exception ignored) {
            try { socket.close(); } catch (Exception ignoredClose) {}
        }
    }

    @Override public synchronized void close() {
        closed.set(true);
        ServerSocket ss = server;
        server = null;
        if (ss != null) try { ss.close(); } catch (Exception ignored) {}
    }
}
