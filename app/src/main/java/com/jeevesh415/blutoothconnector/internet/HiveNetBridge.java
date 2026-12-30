package com.jeevesh415.blutoothconnector.internet;

import java.io.File;

/** Java facade over the iroh internet transport in libhive_net.so. */
public final class HiveNetBridge {
    private static final boolean LOADED;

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

    public static String start(File secretFile) {
        if (!LOADED) return "ERR:native hive_net library missing";
        return nativeStart(secretFile.getAbsolutePath());
    }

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
    public static byte[] sendControl(String peerId, byte[] payload) {
        return LOADED ? nativeSendControl(peerId, payload) : "ERR:native missing".getBytes();
    }
    public static String sendFile(String peerId, String name, byte[] payload) {
        return LOADED ? nativeSendFile(peerId, name, payload) : "ERR:native hive_net library missing";
    }
    public static byte[] latestScreen() {
        return LOADED ? nativeLatestScreen() : new byte[0];
    }

    private static native String nativeStart(String secretPath);
    private static native void nativeAllow(String peerId);
    private static native void nativeOpenPairing();
    private static native String nativePollPairRequest();
    private static native void nativeConfirmPair(String peerId, boolean accept);
    private static native String nativeResolvePairing(String code);
    private static native String nativePublishPairing(String code, String name);
    private static native String nativeRequestPair(String peerId, String name);
    private static native byte[] nativeSendControl(String peerId, byte[] payload);
    private static native String nativeSendFile(String peerId, String name, byte[] payload);
    private static native byte[] nativeLatestScreen();
}
