package com.jeevesh415.blutoothconnector.transport;

import android.annotation.SuppressLint;
import android.content.Context;
import android.content.pm.PackageManager;
import android.net.ConnectivityManager;
import android.net.LinkAddress;
import android.net.LinkProperties;
import android.net.Network;
import android.net.NetworkCapabilities;
import android.net.NetworkRequest;
import android.net.wifi.aware.AttachCallback;
import android.net.wifi.aware.DiscoverySessionCallback;
import android.net.wifi.aware.PeerHandle;
import android.net.wifi.aware.PublishConfig;
import android.net.wifi.aware.PublishDiscoverySession;
import android.net.wifi.aware.SubscribeConfig;
import android.net.wifi.aware.SubscribeDiscoverySession;
import android.net.wifi.aware.WifiAwareManager;
import android.net.wifi.aware.WifiAwareNetworkSpecifier;
import android.net.wifi.aware.WifiAwareSession;
import android.os.Build;
import android.os.Handler;
import android.os.Looper;

import java.net.Inet6Address;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Optional Wi-Fi Aware transport path.
 *
 * Uses separate publisher and subscriber NetworkCallbacks so neither role tears
 * down the other. Guards all callbacks against SecurityException/RuntimeException
 * and post-close delivery.
 */
public final class WifiAwarePathManager implements AutoCloseable {
    public static final String SERVICE_NAME = "bcl-connector";
    private static final byte[] SERVICE_INFO_PREFIX =
            "BCL-AWARE-1:".getBytes(StandardCharsets.UTF_8);

    public interface Listener {
        void onPathAvailable(Network network, String localIpv6, int peerPort);
        void onPathLost();
        void onError(Exception error);
    }

    private final Context context;
    private final Listener listener;
    private final Handler handler = new Handler(Looper.getMainLooper());
    private final AtomicInteger messageIds = new AtomicInteger();

    private final WifiAwareManager awareManager;
    private final ConnectivityManager connectivityManager;

    private WifiAwareSession awareSession;
    private PublishDiscoverySession publishSession;
    private SubscribeDiscoverySession subscribeSession;

    private PeerHandle peerHandle;
    private volatile int peerPort = -1;
    private volatile Network publisherNetwork;
    private volatile Network subscriberNetwork;
    private ConnectivityManager.NetworkCallback publisherCallback;
    private ConnectivityManager.NetworkCallback subscriberCallback;

    private final int bulkPort;
    private final byte[] localBulkToken;
    private volatile byte[] peerPmk;

    private volatile boolean started;
    private volatile boolean closed;

    @SuppressLint("MissingPermission")
    public WifiAwarePathManager(
            Context context,
            int bulkPort,
            byte[] localBulkToken,
            Listener listener) {
        if (context == null) throw new IllegalArgumentException("context");
        if (bulkPort <= 0 || bulkPort > 65535) {
            throw new IllegalArgumentException("bulkPort");
        }
        if (localBulkToken == null || localBulkToken.length != 32) {
            throw new IllegalArgumentException("Bulk token must be 32 bytes");
        }

        this.context = context.getApplicationContext();
        this.listener = listener;
        this.bulkPort = bulkPort;
        this.localBulkToken = localBulkToken.clone();

        awareManager = (WifiAwareManager)
                this.context.getSystemService(Context.WIFI_AWARE_SERVICE);
        connectivityManager = (ConnectivityManager)
                this.context.getSystemService(Context.CONNECTIVITY_SERVICE);

        if (awareManager == null || connectivityManager == null) {
            throw new IllegalStateException("Wi-Fi Aware networking unavailable");
        }
    }

    public static boolean isSupported(Context context) {
        if (context == null || Build.VERSION.SDK_INT < 31) return false;
        return context.getPackageManager()
                        .hasSystemFeature(PackageManager.FEATURE_WIFI_AWARE)
                && context.getSystemService(Context.WIFI_AWARE_SERVICE)
                        instanceof WifiAwareManager;
    }

    @SuppressLint("MissingPermission")
    public synchronized void start() {
        if (started || closed) return;
        if (!isSupported(context)) {
            notifyError(new UnsupportedOperationException(
                    "Secure Wi-Fi Aware transport requires Android 12+ and device support"));
            return;
        }
        try {
            if (!awareManager.isAvailable()) {
                notifyError(new IllegalStateException(
                        "Wi-Fi Aware is not currently available"));
                return;
            }
            awareManager.attach(new AttachCallback() {
                @Override public void onAttached(WifiAwareSession session) {
                    synchronized (WifiAwarePathManager.this) {
                        if (closed) {
                            try { session.close(); } catch (Exception ignored) {}
                            return;
                        }
                        awareSession = session;
                    }
                    startDiscovery(session);
                }

                @Override public void onAttachFailed() {
                    synchronized (WifiAwarePathManager.this) {
                        started = false;
                    }
                    notifyError(new IllegalStateException(
                            "Wi-Fi Aware attach failed"));
                }

                @Override public void onAwareSessionTerminated() {
                    synchronized (WifiAwarePathManager.this) {
                        started = false;
                        awareSession = null;
                        publishSession = null;
                        subscribeSession = null;
                    }
                    clearAllPaths();
                    if (!closed) {
                        notifyError(new IllegalStateException(
                                "Wi-Fi Aware session terminated"));
                    }
                }
            }, handler);
            started = true;
        } catch (SecurityException denied) {
            started = false;
            notifyError(new SecurityException("Wi-Fi Aware permission not granted", denied));
        } catch (RuntimeException error) {
            started = false;
            notifyError(error);
        }
    }

    @SuppressLint("MissingPermission")
    private void startDiscovery(WifiAwareSession session) {
        if (closed) return;
        byte[] info = serviceInfo();
        try {
            session.publish(
                    new PublishConfig.Builder()
                            .setServiceName(SERVICE_NAME)
                            .setPublishType(PublishConfig.PUBLISH_TYPE_UNSOLICITED)
                            .setServiceSpecificInfo(info)
                            .build(),
                    new DiscoverySessionCallback() {
                        @Override public void onPublishStarted(PublishDiscoverySession pub) {
                            synchronized (WifiAwarePathManager.this) {
                                if (closed) {
                                    try { pub.close(); } catch (Exception ignored) {}
                                    return;
                                }
                                publishSession = pub;
                            }
                            requestPublisherNetworkIfReady(pub);
                        }

                        @Override public void onSessionConfigFailed() {
                            notifyError(new IllegalStateException("Wi-Fi Aware publish failed"));
                        }

                        @Override public void onSessionTerminated() {
                            synchronized (WifiAwarePathManager.this) {
                                publishSession = null;
                            }
                            clearRolePath(true);
                        }

                        @Override public void onServiceLost(PeerHandle peerHandle, int reason) {
                            clearRolePath(true);
                        }
                    },
                    handler);
        } catch (SecurityException | RuntimeException error) {
            notifyError(error);
        }

        try {
            session.subscribe(
                    new SubscribeConfig.Builder()
                            .setServiceName(SERVICE_NAME)
                            .setSubscribeType(SubscribeConfig.SUBSCRIBE_TYPE_PASSIVE)
                            .build(),
                    new DiscoverySessionCallback() {
                        @Override public void onSubscribeStarted(SubscribeDiscoverySession sub) {
                            synchronized (WifiAwarePathManager.this) {
                                if (closed) {
                                    try { sub.close(); } catch (Exception ignored) {}
                                    return;
                                }
                                subscribeSession = sub;
                            }
                        }

                        @Override public void onServiceDiscovered(
                                PeerHandle handle,
                                byte[] serviceSpecificInfo,
                                java.util.List<byte[]> matchFilter) {
                            if (closed) return;
                            int remotePort = parsePort(serviceSpecificInfo);
                            if (remotePort <= 0) return;

                            SubscribeDiscoverySession discoverySession;
                            synchronized (WifiAwarePathManager.this) {
                                if (closed) return;
                                peerHandle = handle;
                                peerPort = remotePort;
                                discoverySession = subscribeSession;
                            }
                            if (discoverySession != null) {
                                requestSubscriberNetworkIfReady(discoverySession, handle);
                            }
                        }

                        @Override public void onServiceLost(PeerHandle handle, int reason) {
                            synchronized (WifiAwarePathManager.this) {
                                if (peerHandle == handle
                                        || (peerHandle != null && peerHandle.equals(handle))) {
                                    peerHandle = null;
                                    peerPort = -1;
                                }
                            }
                            clearRolePath(false);
                        }

                        @Override public void onSessionConfigFailed() {
                            notifyError(new IllegalStateException("Wi-Fi Aware subscribe failed"));
                        }

                        @Override public void onSessionTerminated() {
                            synchronized (WifiAwarePathManager.this) {
                                subscribeSession = null;
                            }
                            clearRolePath(false);
                        }
                    },
                    handler);
        } catch (SecurityException | RuntimeException error) {
            notifyError(error);
        }
    }

    @SuppressLint("MissingPermission")
    private void requestPublisherNetworkIfReady(PublishDiscoverySession session) {
        if (closed || Build.VERSION.SDK_INT < 31) return;
        byte[] key = peerPmkSnapshot();
        if (key == null) return;

        try {
            WifiAwareNetworkSpecifier specifier =
                    new WifiAwareNetworkSpecifier.Builder(session)
                            .setPmk(key)
                            .setPort(bulkPort)
                            .setTransportProtocol(6)
                            .build();

            requestNetwork(
                    new NetworkRequest.Builder()
                            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI_AWARE)
                            .setNetworkSpecifier(specifier)
                            .build(),
                    true);
        } catch (Exception error) {
            notifyError(error);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    @SuppressLint("MissingPermission")
    private void requestSubscriberNetworkIfReady(
            SubscribeDiscoverySession session,
            PeerHandle peer) {
        if (closed || Build.VERSION.SDK_INT < 31) return;
        byte[] key = peerPmkSnapshot();
        if (key == null) return;

        try {
            WifiAwareNetworkSpecifier specifier =
                    new WifiAwareNetworkSpecifier.Builder(session, peer)
                            .setPmk(key)
                            .build();

            requestNetwork(
                    new NetworkRequest.Builder()
                            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI_AWARE)
                            .setNetworkSpecifier(specifier)
                            .build(),
                    false);
        } catch (Exception error) {
            notifyError(error);
        } finally {
            Arrays.fill(key, (byte) 0);
        }
    }

    public synchronized void setPeerBulkToken(byte[] remoteToken) {
        if (closed) return;
        if (remoteToken == null || remoteToken.length != 32) {
            throw new IllegalArgumentException("Invalid peer bulk token");
        }
        if (MessageDigest.isEqual(localBulkToken, remoteToken)) {
            throw new SecurityException("Peer bulk token matches local token");
        }
        byte[] derived = derivePmk(localBulkToken, remoteToken);
        if (peerPmk != null) Arrays.fill(peerPmk, (byte) 0);
        peerPmk = derived;

        if (publishSession != null && publisherNetwork == null) {
            requestPublisherNetworkIfReady(publishSession);
        }
        if (subscribeSession != null && peerHandle != null && subscriberNetwork == null) {
            requestSubscriberNetworkIfReady(subscribeSession, peerHandle);
        }
    }

    static byte[] derivePmk(byte[] tokenA, byte[] tokenB) {
        if (tokenA == null || tokenA.length != 32
                || tokenB == null || tokenB.length != 32) {
            throw new IllegalArgumentException("Tokens must be 32 bytes");
        }
        if (MessageDigest.isEqual(tokenA, tokenB)) {
            throw new IllegalArgumentException("Peer tokens must be distinct");
        }
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            digest.update("BCL-AWARE-PMK-1".getBytes(StandardCharsets.US_ASCII));
            if (compare(tokenA, tokenB) < 0) {
                digest.update(tokenA);
                digest.update(tokenB);
            } else {
                digest.update(tokenB);
                digest.update(tokenA);
            }
            return digest.digest();
        } catch (Exception error) {
            throw new IllegalStateException("SHA-256 unavailable", error);
        }
    }

    private static int compare(byte[] a, byte[] b) {
        for (int i = 0; i < a.length; i++) {
            int left = a[i] & 0xff;
            int right = b[i] & 0xff;
            if (left != right) return Integer.compare(left, right);
        }
        return 0;
    }

    private synchronized byte[] peerPmkSnapshot() {
        return peerPmk == null ? null : peerPmk.clone();
    }

    @SuppressLint("MissingPermission")
    private synchronized void requestNetwork(NetworkRequest request, final boolean isPublisher) {
        if (closed) return;
        ConnectivityManager.NetworkCallback prev = isPublisher ? publisherCallback : subscriberCallback;
        if (prev != null) {
            try { connectivityManager.unregisterNetworkCallback(prev); } catch (Exception ignored) {}
            if (isPublisher) publisherCallback = null;
            else subscriberCallback = null;
        }

        final ConnectivityManager.NetworkCallback cb = new ConnectivityManager.NetworkCallback() {
            @Override public void onAvailable(Network candidate) {
                synchronized (WifiAwarePathManager.this) {
                    if (closed || (isPublisher ? publisherCallback : subscriberCallback) != this) {
                        return;
                    }
                    if (isPublisher) publisherNetwork = candidate;
                    else subscriberNetwork = candidate;
                }
                publishLocalAddress(candidate);
            }

            @Override public void onLinkPropertiesChanged(Network candidate, LinkProperties properties) {
                synchronized (WifiAwarePathManager.this) {
                    if (closed) return;
                    Network current = isPublisher ? publisherNetwork : subscriberNetwork;
                    if (!candidate.equals(current)) return;
                }
                publishLocalAddress(candidate, properties);
            }

            @Override public void onLost(Network candidate) {
                boolean notifyLost = false;
                synchronized (WifiAwarePathManager.this) {
                    if (isPublisher) {
                        if (candidate.equals(publisherNetwork)) {
                            publisherNetwork = null;
                            notifyLost = (subscriberNetwork == null);
                        }
                    } else {
                        if (candidate.equals(subscriberNetwork)) {
                            subscriberNetwork = null;
                            notifyLost = (publisherNetwork == null);
                        }
                    }
                }
                if (notifyLost && listener != null && !closed) {
                    listener.onPathLost();
                }
            }
        };

        if (isPublisher) publisherCallback = cb;
        else subscriberCallback = cb;

        try {
            connectivityManager.requestNetwork(request, cb);
        } catch (Exception error) {
            if (isPublisher && publisherCallback == cb) publisherCallback = null;
            if (!isPublisher && subscriberCallback == cb) subscriberCallback = null;
            notifyError(error);
        }
    }

    private void publishLocalAddress(Network candidate) {
        if (closed) return;
        try {
            LinkProperties properties = connectivityManager.getLinkProperties(candidate);
            publishLocalAddress(candidate, properties);
        } catch (Exception error) {
            notifyError(error);
        }
    }

    private void publishLocalAddress(Network candidate, LinkProperties properties) {
        if (closed || properties == null) return;
        String local = extractIpv6(properties);
        if (local != null && listener != null && !closed) {
            listener.onPathAvailable(candidate, local, peerPort);
        }
    }

    private static String extractIpv6(LinkProperties lp) {
        if (lp == null) return null;
        for (LinkAddress linkAddress : lp.getLinkAddresses()) {
            if (linkAddress.getAddress() instanceof Inet6Address) {
                Inet6Address address = (Inet6Address) linkAddress.getAddress();
                if (!address.isLoopbackAddress() && !address.isMulticastAddress()) {
                    return address.getHostAddress();
                }
            }
        }
        return null;
    }

    private byte[] serviceInfo() {
        byte[] portBytes = Integer.toString(bulkPort).getBytes(StandardCharsets.US_ASCII);
        byte[] output = new byte[SERVICE_INFO_PREFIX.length + portBytes.length];
        System.arraycopy(SERVICE_INFO_PREFIX, 0, output, 0, SERVICE_INFO_PREFIX.length);
        System.arraycopy(portBytes, 0, output, SERVICE_INFO_PREFIX.length, portBytes.length);
        return output;
    }

    static int parsePortForTest(byte[] info) {
        return parsePort(info);
    }

    static int parsePort(byte[] info) {
        if (info == null || info.length <= SERVICE_INFO_PREFIX.length) return -1;
        for (int i = 0; i < SERVICE_INFO_PREFIX.length; i++) {
            if (info[i] != SERVICE_INFO_PREFIX[i]) return -1;
        }
        String value = new String(
                info, SERVICE_INFO_PREFIX.length, info.length - SERVICE_INFO_PREFIX.length,
                StandardCharsets.US_ASCII);
        try {
            int port = Integer.parseInt(value);
            return port > 0 && port <= 65535 ? port : -1;
        } catch (NumberFormatException error) {
            return -1;
        }
    }

    private void clearRolePath(boolean isPublisher) {
        boolean notifyLost;
        synchronized (this) {
            if (isPublisher) {
                if (publisherNetwork == null) return;
                publisherNetwork = null;
                notifyLost = (subscriberNetwork == null);
            } else {
                if (subscriberNetwork == null) return;
                subscriberNetwork = null;
                notifyLost = (publisherNetwork == null);
            }
        }
        if (notifyLost && listener != null && !closed) {
            listener.onPathLost();
        }
    }

    private void clearAllPaths() {
        boolean hadAny;
        synchronized (this) {
            hadAny = publisherNetwork != null || subscriberNetwork != null;
            publisherNetwork = null;
            subscriberNetwork = null;
        }
        if (hadAny && listener != null && !closed) {
            listener.onPathLost();
        }
    }

    public Network network() {
        Network pub = publisherNetwork;
        return pub != null ? pub : subscriberNetwork;
    }

    public String localIpv6() {
        Network active = network();
        if (active == null) return null;
        try {
            return extractIpv6(connectivityManager.getLinkProperties(active));
        } catch (Exception ignored) {
            return null;
        }
    }

    public int peerPort() {
        return peerPort;
    }

    public String localPort() {
        return Integer.toString(bulkPort);
    }

    private void notifyError(Exception error) {
        if (!closed && listener != null) listener.onError(error);
    }

    @SuppressLint("MissingPermission")
    @Override public synchronized void close() {
        if (closed) return;
        closed = true;
        started = false;

        if (publisherCallback != null) {
            try { connectivityManager.unregisterNetworkCallback(publisherCallback); } catch (Exception ignored) {}
            publisherCallback = null;
        }
        if (subscriberCallback != null) {
            try { connectivityManager.unregisterNetworkCallback(subscriberCallback); } catch (Exception ignored) {}
            subscriberCallback = null;
        }
        publisherNetwork = null;
        subscriberNetwork = null;

        if (publishSession != null) {
            try { publishSession.close(); } catch (Exception ignored) {}
            publishSession = null;
        }
        if (subscribeSession != null) {
            try { subscribeSession.close(); } catch (Exception ignored) {}
            subscribeSession = null;
        }
        if (awareSession != null) {
            try { awareSession.close(); } catch (Exception ignored) {}
            awareSession = null;
        }

        peerHandle = null;
        peerPort = -1;
        Arrays.fill(localBulkToken, (byte) 0);
        if (peerPmk != null) Arrays.fill(peerPmk, (byte) 0);
        peerPmk = null;
    }
}
