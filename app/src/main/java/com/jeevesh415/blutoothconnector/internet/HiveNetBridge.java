package com.jeevesh415.blutoothconnector.internet;

import android.content.Context;

import java.io.File;

/** Java facade over the iroh internet transport in libhive_net.so. */
public final class HiveNetBridge {
    private static final boolean LOADED;
    private static volatile String endpointId = "";

    static {
        boolean loaded = false;
        try {
            System.loadLibrary("hive_net");
            loaded = true;
        } catch (UnsatisfiedLinkError | SecurityException ignored) {
            loaded = false;
        }
        LOADED = loaded;
    }

    private HiveNetBridge() {}

    public static boolean isLoaded() { return LOADED; }

    public static void installContext(Context context) {
        if (LOADED && context != null) nativeInstallContext(context.getApplicationContext());
    }

    public static String start(File secretFile, File inboxDir) {
        if (!LOADED) return "ERR:native hive_net library missing";
        String started = nativeStart(secretFile.getAbsolutePath(), inboxDir.getAbsolutePath());
        if (started != null && !started.startsWith("ERR:")) endpointId = started;
        return started;
    }

    public static String endpointId() { return endpointId == null ? "" : endpointId; }

    public static void allow(String peerId) { if (LOADED) nativeAllow(peerId); }
    public static void openPairing() { if (LOADED) nativeOpenPairing(); }
    public static String pollPairRequest() { return LOADED ? nativePollPairRequest() : ""; }
    public static void confirmPair(String peerId, boolean accept) {
        if (LOADED) nativeConfirmPair(peerId, accept);
    }
    public static String resolvePairing(String code) {
        return LOADED ? nativeResolvePairing(code) : "ERR:native hive_net library missing";
    }
    public static String publishPairing(String code, String name) {
        return LOADED ? nativePublishPairing(code, name) : "ERR:native hive_net library missing";
    }
    public static String requestPair(String peerId, String name) {
        return LOADED ? nativeRequestPair(peerId, name) : "ERR:native hive_net library missing";
    }

    public static long connectControl(String peerId) {
        return LOADED ? nativeConnectControl(peerId) : -1L;
    }
    public static String pollIncomingSession() {
        return LOADED ? nativePollIncomingSession() : "";
    }
    public static byte[] sessionRead(long sessionId, int max) {
        return LOADED ? nativeSessionRead(sessionId, max) : new byte[0];
    }
    public static boolean sessionWrite(long sessionId, byte[] payload) {
        return LOADED && nativeSessionWrite(sessionId, payload);
    }
    public static void sessionClose(long sessionId) {
        if (LOADED) nativeSessionClose(sessionId);
    }

    public static String sendFilePath(String peerId, File file, String name) {
        return sendFileRange(peerId, file, name, 0L, -1L);
    }
    public static String sendFileRange(String peerId, File file, String name, long offset, long length) {
        return LOADED
                ? nativeSendFilePath(peerId, file.getAbsolutePath(), name, offset, length)
                : "ERR:native hive_net library missing";
    }
    public static String requestFile(String peerId, String name, File dest) {
        return LOADED
                ? nativeRequestFile(peerId, name, dest.getAbsolutePath())
                : "ERR:native hive_net library missing";
    }
    public static String fileProgress() {
        return LOADED ? nativeFileProgress() : "";
    }

    public static String startScreen(String peerId) {
        return LOADED ? nativeStartScreen(peerId) : "ERR:native hive_net library missing";
    }
    public static void stopScreen() { if (LOADED) nativeStopScreen(); }
    public static byte[] latestScreen() {
        return LOADED ? nativeLatestScreen() : new byte[0];
    }
    public static String pollScreenRequest() {
        return LOADED ? nativePollScreenRequest() : "";
    }
    public static boolean pushScreenFrame(byte[] jpeg) {
        return LOADED && jpeg != null && nativePushScreenFrame(jpeg);
    }
    public static String openTerminal(String peerId) {
        return LOADED ? nativeOpenTerminal(peerId) : "ERR:native hive_net library missing";
    }
    public static boolean terminalWrite(byte[] data) {
        return LOADED && data != null && nativeTerminalWrite(data);
    }
    public static byte[] terminalRead() {
        return LOADED ? nativeTerminalRead() : new byte[0];
    }

    private static native void nativeInstallContext(Context context);
    private static native String nativeStart(String secretPath, String inboxPath);
    private static native void nativeAllow(String peerId);
    private static native void nativeOpenPairing();
    private static native String nativePollPairRequest();
    private static native void nativeConfirmPair(String peerId, boolean accept);
    private static native String nativeResolvePairing(String code);
    private static native String nativePublishPairing(String code, String name);
    private static native String nativeRequestPair(String peerId, String name);
    private static native long nativeConnectControl(String peerId);
    private static native String nativePollIncomingSession();
    private static native byte[] nativeSessionRead(long sessionId, int max);
    private static native boolean nativeSessionWrite(long sessionId, byte[] payload);
    private static native void nativeSessionClose(long sessionId);
    private static native String nativeSendFilePath(
            String peerId, String path, String name, long offset, long length);
    private static native String nativeRequestFile(String peerId, String name, String dest);
    private static native String nativeFileProgress();
    private static native String nativeStartScreen(String peerId);
    private static native void nativeStopScreen();
    private static native byte[] nativeLatestScreen();
    private static native String nativePollScreenRequest();
    private static native boolean nativePushScreenFrame(byte[] jpeg);
    private static native String nativeOpenTerminal(String peerId);
    private static native boolean nativeTerminalWrite(byte[] data);
    private static native byte[] nativeTerminalRead();
    private static native String nativeHivePublicKey(String code, String saltHex);
    private static native String nativeHiveSign(
            String code, String saltHex, String nonceHex, String nodeId, String controllerId);
    private static native int nativeHiveVerify(
            String publicHex, String signatureHex, String nonceHex, String nodeId, String controllerId);
    private static native String nativeHiveBootstrapTopic(String code);
    private static native String nativeHiveDiscoveryTopic(String code, String saltHex);
    private static native String nativeHivePublishPresence(
            String topic, String endpointId, String name, String kind, String saltHex, String publicHex, String caps);
    private static native String nativeHivePollPresence(String topic);
    private static native String nativeHiveDiscoverySeed(String code, String saltHex);
    private static native String nativeHiveBootstrapSeed(String code);

    public static String hivePublicKey(String code, String saltHex) {
        return LOADED ? nativeHivePublicKey(code, saltHex) : "ERR:native hive_net library missing";
    }
    public static String hiveSign(String code, String saltHex, String nonceHex, String nodeId, String controllerId) {
        return LOADED ? nativeHiveSign(code, saltHex, nonceHex, nodeId, controllerId)
                : "ERR:native hive_net library missing";
    }
    public static boolean hiveVerify(String publicHex, String signatureHex, String nonceHex,
                                     String nodeId, String controllerId) {
        return LOADED && nativeHiveVerify(publicHex, signatureHex, nonceHex, nodeId, controllerId) == 1;
    }
    public static String hiveBootstrapTopic(String code) {
        return LOADED ? nativeHiveBootstrapTopic(code) : "ERR:native hive_net library missing";
    }
    public static String hiveDiscoveryTopic(String code, String saltHex) {
        return LOADED ? nativeHiveDiscoveryTopic(code, saltHex) : "ERR:native hive_net library missing";
    }
    public static String hivePublishPresence(String seedHex, String endpointId, String name, String kind,
                                             String saltHex, String publicHex, String caps) {
        return LOADED ? nativeHivePublishPresence(seedHex, endpointId, name, kind, saltHex, publicHex, caps)
                : "ERR:native hive_net library missing";
    }
    public static String hivePollPresence(String seedHex) {
        return LOADED ? nativeHivePollPresence(seedHex) : "ERR:native hive_net library missing";
    }
    public static String hiveDiscoverySeed(String code, String saltHex) {
        return LOADED ? nativeHiveDiscoverySeed(code, saltHex) : "ERR:native hive_net library missing";
    }
    public static String hiveBootstrapSeed(String code) {
        return LOADED ? nativeHiveBootstrapSeed(code) : "ERR:native hive_net library missing";
    }
    public static String hiveCacheController(String code, String saltHex) {
        return LOADED ? nativeHiveCacheController(code, saltHex) : "ERR:native hive_net library missing";
    }
    public static String hiveSetPublic(String publicHex) {
        return LOADED ? nativeHiveSetPublic(publicHex) : "ERR:native hive_net library missing";
    }
    public static String hiveProve(String peerId) {
        return LOADED ? nativeHiveProve(peerId) : "ERR:native hive_net library missing";
    }
    public static void hiveClearController() {
        if (LOADED) nativeHiveClearController();
    }
    private static native String nativeHiveCacheController(String code, String saltHex);
    private static native String nativeHiveSetPublic(String publicHex);
    private static native String nativeHiveProve(String peerId);
    private static native void nativeHiveClearController();
}
