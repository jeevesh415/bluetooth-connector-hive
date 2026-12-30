package com.jeevesh415.blutoothconnector.transport;

import java.io.BufferedInputStream;
import java.io.BufferedOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.net.Inet4Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.net.ServerSocket;
import java.net.Socket;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Enumeration;
import java.util.List;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;

public final class TcpBulkEndpoint implements AutoCloseable {
    public interface Listener {
        void onTransferComplete(File file);
        void onError(Exception error);
    }

    public static final class Endpoint {
        public final String host;
        public final int port;
        public final String tokenBase64;
        public final String transport;

        public Endpoint(String host, int port, String tokenBase64) {
            this(host, port, tokenBase64, "tcp-local");
        }

        public Endpoint(
                String host,
                int port,
                String tokenBase64,
                String transport) {
            this.host = host;
            this.port = port;
            this.tokenBase64 = tokenBase64;
            this.transport = transport == null
                    ? "tcp-local"
                    : transport;
        }
    }

    private static final int MAX_PARALLEL_CONNECTIONS = 8;
    private static final int MAX_QUEUED_CONNECTIONS = 8;
    private static final int SOCKET_READ_TIMEOUT_MS = 15_000;

    private final ThreadPoolExecutor acceptExecutor =
            new ThreadPoolExecutor(
                    1, 1, 0L, TimeUnit.MILLISECONDS,
                    new ArrayBlockingQueue<>(1),
                    namedThreadFactory("tcp-bulk-accept"),
                    new ThreadPoolExecutor.AbortPolicy());
    private final ThreadPoolExecutor transferExecutor =
            new ThreadPoolExecutor(
                    MAX_PARALLEL_CONNECTIONS,
                    MAX_PARALLEL_CONNECTIONS,
                    0L,
                    TimeUnit.MILLISECONDS,
                    new ArrayBlockingQueue<>(MAX_QUEUED_CONNECTIONS),
                    namedThreadFactory("tcp-bulk-receiver"),
                    new ThreadPoolExecutor.AbortPolicy());
    private final SecureRandom random = new SecureRandom();

    private volatile ServerSocket server;
    private volatile File directory;
    private volatile byte[] token;
    private volatile Listener listener;

    public synchronized void start(
            File directory,
            Listener listener) throws Exception {
        if (server != null) return;
        if (!directory.exists() && !directory.mkdirs() && !directory.isDirectory()) {
            throw new java.io.IOException(
                    "Cannot create bulk directory");
        }

        this.directory = directory;
        this.listener = listener;
        this.token =
                new byte[BulkTransferProtocol.TOKEN_BYTES];
        random.nextBytes(token);

        try {
            server = new ServerSocket();
            server.setReuseAddress(true);
            server.bind(new java.net.InetSocketAddress(0));
        } catch (Exception startupError) {
            // A partially initialized server must not leak a bound socket,
            // retain a token, or make the next start() look successful.
            close();
            throw startupError;
        }

        final ServerSocket expected = server;
        try {
            acceptExecutor.execute(() -> {
                int consecutiveErrors = 0;
                try {
                    while (server == expected && !expected.isClosed()) {
                        Socket socket = null;
                        try {
                            socket = expected.accept();
                            consecutiveErrors = 0;
                            socket.setTcpNoDelay(true);
                            Socket accepted = socket;
                            transferExecutor.execute(() -> handle(accepted));
                            socket = null;
                        } catch (RejectedExecutionException saturated) {
                            closeQuietly(socket);
                        } catch (Exception error) {
                            closeQuietly(socket);
                            if (server == expected && !expected.isClosed()) {
                                consecutiveErrors++;
                                if (listener != null) listener.onError(error);
                                if (consecutiveErrors >= 5) break;
                                try {
                                    Thread.sleep(Math.min(2000L, 250L * consecutiveErrors));
                                } catch (InterruptedException ie) {
                                    Thread.currentThread().interrupt();
                                    break;
                                }
                            }
                        }
                    }
                } finally {
                    synchronized (TcpBulkEndpoint.this) {
                        if (server == expected) {
                            server = null;
                        }
                    }
                    try { expected.close(); } catch (Exception ignored) {}
                }
            });
        } catch (RejectedExecutionException stopped) {
            close();
            throw new IllegalStateException(
                    "Bulk endpoint executor is no longer available", stopped);
        }
    }

    private static java.util.concurrent.ThreadFactory namedThreadFactory(
            String baseName) {
        java.util.concurrent.atomic.AtomicInteger sequence =
                new java.util.concurrent.atomic.AtomicInteger();
        return task -> {
            Thread thread = new Thread(
                    task, baseName + "-" + sequence.incrementAndGet());
            thread.setDaemon(true);
            return thread;
        };
    }

    private static void closeQuietly(Socket socket) {
        if (socket == null) return;
        try { socket.close(); } catch (Exception ignored) {}
    }

    private void handle(Socket socket) {
        byte[] sessionToken = authorizationToken();
        if (sessionToken == null) {
            closeQuietly(socket);
            return;
        }
        try (Socket s = socket) {
            // Keep pre-auth buffer/timeout tight so idle clients cannot exhaust memory or slots.
            s.setSoTimeout(5_000);
            s.setReceiveBufferSize(256 * 1024);

            BufferedInputStream bufferedIn =
                    new BufferedInputStream(s.getInputStream(), 64 * 1024);
            DataInputStream in = new DataInputStream(bufferedIn);
            DataOutputStream out = new DataOutputStream(
                    new BufferedOutputStream(s.getOutputStream(), 4096));

            bufferedIn.mark(4);
            int magic = in.readInt();
            bufferedIn.reset();

            if (magic == 0x48525631) {
                receiveRange(in, out, directory, sessionToken);
                return;
            }
            if (magic != 0x42434C32) {
                throw new java.io.IOException(
                        "Unsupported bulk protocol; BCL2/v3 multipath is required");
            }

            s.setSoTimeout(SOCKET_READ_TIMEOUT_MS);
            File result = MultipathReceiver.receive(in, out, directory, sessionToken);
            if (result != null && listener != null) {
                listener.onTransferComplete(result);
            }
        } catch (Exception error) {
            if (listener != null) {
                listener.onError(error);
            }
        } finally {
            java.util.Arrays.fill(sessionToken, (byte) 0);
        }
    }

    private void receiveRange(
            DataInputStream in,
            DataOutputStream out,
            File directory,
            byte[] sessionToken) throws Exception {
        int tokenLen = in.readInt();
        if (tokenLen != sessionToken.length) throw new java.io.IOException("bad range token");
        byte[] presented = new byte[tokenLen];
        in.readFully(presented);
        if (!java.security.MessageDigest.isEqual(presented, sessionToken)) {
            throw new SecurityException("range token mismatch");
        }
        String name = in.readUTF();
        if (name.contains("..") || name.contains("/") || name.contains("\\")) {
            throw new SecurityException("invalid range name");
        }
        long size = in.readLong();
        long offset = in.readLong();
        long length = in.readLong();
        if (size < 0 || offset < 0 || length < 0 || offset + length > size) {
            throw new java.io.IOException("invalid range");
        }
        File part = new File(directory, name + ".part");
        try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(part, "rw")) {
            raf.setLength(size);
            raf.seek(offset);
            byte[] buf = new byte[64 * 1024];
            long remaining = length;
            while (remaining > 0) {
                int n = in.read(buf, 0, (int) Math.min(buf.length, remaining));
                if (n < 0) throw new java.io.IOException("range truncated");
                raf.write(buf, 0, n);
                remaining -= n;
            }
        }
        File dest = new File(directory, name);
        if (part.length() >= size) {
            //noinspection ResultOfMethodCallIgnored
            part.renameTo(dest);
        }
        out.writeUTF("ok");
        out.flush();
        if (listener != null && dest.isFile()) listener.onTransferComplete(dest);
    }

    public static void sendRange(
            String host,
            int port,
            byte[] token,
            File file,
            String name,
            long offset,
            long length) throws Exception {
        try (java.net.Socket socket = new java.net.Socket()) {
            socket.connect(new java.net.InetSocketAddress(host, port), 5000);
            socket.setTcpNoDelay(true);
            DataOutputStream out = new DataOutputStream(socket.getOutputStream());
            DataInputStream in = new DataInputStream(socket.getInputStream());
            out.writeInt(0x48525631);
            out.writeInt(token.length);
            out.write(token);
            out.writeUTF(name);
            out.writeLong(file.length());
            out.writeLong(offset);
            out.writeLong(length);
            try (java.io.RandomAccessFile raf = new java.io.RandomAccessFile(file, "r")) {
                raf.seek(offset);
                byte[] buf = new byte[64 * 1024];
                long remaining = length;
                while (remaining > 0) {
                    int n = raf.read(buf, 0, (int) Math.min(buf.length, remaining));
                    if (n < 0) throw new java.io.IOException("source truncated");
                    out.write(buf, 0, n);
                    remaining -= n;
                }
            }
            out.flush();
            String ack = in.readUTF();
            if (!"ok".equals(ack)) throw new java.io.IOException("range rejected");
        }
    }

    /**
     * Returns a copy of the application bulk-transfer secret used to
     * authenticate/encrypt BCL2/v3 payloads. Callers must zero the returned array.
     */
    public synchronized byte[] authorizationToken() {
        return token == null ? null : token.clone();
    }

    public synchronized void rotateAuthorizationToken() {
        if (server == null) return;
        byte[] replacement = new byte[BulkTransferProtocol.TOKEN_BYTES];
        random.nextBytes(replacement);
        byte[] old = token;
        token = replacement;
        if (old != null) java.util.Arrays.fill(old, (byte) 0);
    }

    public synchronized int port() {
        return server == null ? -1 : server.getLocalPort();
    }

    public synchronized List<Endpoint> endpoints() {
        if (server == null || token == null) {
            return Collections.emptyList();
        }

        String encoded = BulkTransferProtocol.encodeToken(token);
        List<Endpoint> result = new ArrayList<>();

        try {
            Enumeration<NetworkInterface> all = NetworkInterface.getNetworkInterfaces();
            if (all == null) return result;

            while (all.hasMoreElements()) {
                NetworkInterface nif = all.nextElement();
                if (!nif.isUp() || nif.isLoopback() || nif.isVirtual()) {
                    continue;
                }

                String transport = classify(nif.getName());
                Enumeration<InetAddress> addresses = nif.getInetAddresses();

                while (addresses.hasMoreElements()) {
                    InetAddress addr = addresses.nextElement();
                    if (!(addr instanceof Inet4Address)
                            || addr.isLoopbackAddress()
                            || addr.isLinkLocalAddress()) {
                        continue;
                    }

                    String host = addr.getHostAddress();
                    if (!isPrivateIpv4(host)) {
                        continue;
                    }

                    result.add(new Endpoint(host, port(), encoded, transport));
                }
            }
        } catch (Exception ignored) {}

        return result;
    }

    private static String classify(String interfaceName) {
        String n = interfaceName == null
                ? ""
                : interfaceName.toLowerCase(java.util.Locale.US);

        if (n.startsWith("p2p")) return "wifi-direct";
        if (n.startsWith("aware") || n.startsWith("nan")) return "wifi-aware";
        if (n.startsWith("tun") || n.startsWith("utun")
                || n.startsWith("tailscale") || n.startsWith("wg")) return "vpn-overlay";
        if (n.startsWith("wlan")) return "wifi-lan";
        if (n.startsWith("eth")) return "ethernet";
        return "tcp-local";
    }

    private static boolean isPrivateIpv4(String host) {
        if (host == null) return false;
        String[] parts = host.split("\\.");
        if (parts.length != 4) return false;

        int[] octets = new int[4];
        try {
            for (int i = 0; i < 4; i++) {
                int v = Integer.parseInt(parts[i]);
                if (v < 0 || v > 255) return false;
                octets[i] = v;
            }
        } catch (NumberFormatException error) {
            return false;
        }

        int a = octets[0];
        int b = octets[1];
        return a == 10
                || (a == 172 && b >= 16 && b <= 31)
                || (a == 192 && b == 168)
                || (a == 100 && b >= 64 && b <= 127);
    }

    @Override public synchronized void close() {
        if (server != null) {
            try { server.close(); } catch (Exception ignored) {}
            server = null;
        }

        acceptExecutor.shutdownNow();
        transferExecutor.shutdownNow();
        byte[] oldToken = token;
        token = null;
        if (oldToken != null) {
            java.util.Arrays.fill(oldToken, (byte) 0);
        }
    }
}
