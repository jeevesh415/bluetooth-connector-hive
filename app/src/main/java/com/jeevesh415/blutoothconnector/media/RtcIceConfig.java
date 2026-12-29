package com.jeevesh415.blutoothconnector.media;

import android.content.Context;
import android.content.SharedPreferences;

import org.webrtc.PeerConnection;

import java.util.ArrayList;
import java.util.List;

/**
 * Optional user-configured STUN/TURN relay settings so WebRTC camera/screen/mic
 * can traverse strict carrier NATs (CGNAT) across the internet.
 *
 * Defaults to Google's public STUN server only; no TURN credentials are hardcoded.
 */
public final class RtcIceConfig {
    private static final String PREFS = "rtc_ice_config";
    private static final String KEY_TURN_URL = "turn_url";
    private static final String KEY_TURN_USER = "turn_user";
    private static final String KEY_TURN_PASS = "turn_pass";
    private static final String DEFAULT_STUN = "stun:stun.l.google.com:19302";
    private static final int MAX_FIELD_LEN = 512;

    private RtcIceConfig() {}

    public static boolean isValidRelayUrl(String url) {
        if (url == null) return false;
        for (int i = 0; i < url.length(); i++) {
            char c = url.charAt(i);
            if (c < 0x20 || c == 0x7F) return false;
        }
        String t = url.trim();
        if (t.isEmpty() || t.length() > MAX_FIELD_LEN) return false;
        for (int i = 0; i < t.length(); i++) {
            if (t.charAt(i) <= 0x20) return false;
        }
        int colon = t.indexOf(':');
        if (colon <= 0) return false;
        String scheme = t.substring(0, colon).toLowerCase(java.util.Locale.US);
        if (!"turn".equals(scheme)
                && !"turns".equals(scheme)
                && !"stun".equals(scheme)
                && !"stuns".equals(scheme)) {
            return false;
        }
        String rest = t.substring(colon + 1);
        int q = rest.indexOf('?');
        if (q >= 0 && q + 1 >= rest.length()) {
            return false;
        }
        String hostPort = q >= 0 ? rest.substring(0, q) : rest;
        if (hostPort.isEmpty() || hostPort.startsWith("/") || hostPort.contains("@")) {
            return false;
        }
        String host;
        boolean ipv6 = hostPort.startsWith("[");
        if (ipv6) {
            int close = hostPort.indexOf(']');
            if (close <= 1) return false;
            host = hostPort.substring(1, close);
            if (close + 1 < hostPort.length()) {
                if (hostPort.charAt(close + 1) != ':' || !isValidPort(hostPort.substring(close + 2))) {
                    return false;
                }
            }
        } else {
            int pColon = hostPort.lastIndexOf(':');
            if (pColon >= 0) {
                host = hostPort.substring(0, pColon);
                if (!isValidPort(hostPort.substring(pColon + 1))) return false;
            } else {
                host = hostPort;
            }
        }
        return !host.isEmpty() && (ipv6 || !host.contains(":")) && !host.contains("/");
    }

    static boolean isTurnScheme(String url) {
        if (url == null) return false;
        String lower = url.trim().toLowerCase(java.util.Locale.US);
        return lower.startsWith("turn:") || lower.startsWith("turns:");
    }

    static boolean hasValidRelayCredentials(String url, String username, String password) {
        if (!isTurnScheme(url)) return true;
        boolean hasUser = username != null && !username.trim().isEmpty();
        boolean hasPass = password != null && !password.isEmpty();
        // Either both username and password are supplied (standard TURN auth) or neither (private no-auth coturn).
        return hasUser == hasPass;
    }

    private static boolean isValidPort(String raw) {
        if (raw.isEmpty() || raw.length() > 5) return false;
        try {
            int p = Integer.parseInt(raw);
            return p >= 1 && p <= 65535;
        } catch (NumberFormatException ignored) {
            return false;
        }
    }

    public static void save(Context context, String turnUrl, String username, String password) {
        if (context == null) throw new IllegalArgumentException("context");
        SharedPreferences prefs = context.getApplicationContext()
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE);
        String url = turnUrl == null ? "" : turnUrl.trim();
        if (!url.isEmpty() && !isValidRelayUrl(url)) {
            throw new IllegalArgumentException("Relay URL must start with turn:, turns:, stun:, or stuns:");
        }
        String user = username == null ? "" : username.trim();
        String pass = password == null ? "" : password;
        if (user.length() > MAX_FIELD_LEN || pass.length() > MAX_FIELD_LEN) {
            throw new IllegalArgumentException("TURN credentials too long");
        }
        if (!url.isEmpty() && !hasValidRelayCredentials(url, user, pass)) {
            throw new IllegalArgumentException("TURN requires both username and password (or leave both blank for no-auth)");
        }
        prefs.edit()
                .putString(KEY_TURN_URL, url)
                .putString(KEY_TURN_USER, user)
                .putString(KEY_TURN_PASS, pass)
                .commit();
    }

    public static void clear(Context context) {
        if (context == null) return;
        context.getApplicationContext()
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .edit()
                .clear()
                .commit();
    }

    public static String configuredUrl(Context context) {
        if (context == null) return "";
        return context.getApplicationContext()
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getString(KEY_TURN_URL, "");
    }

    public static String configuredUsername(Context context) {
        if (context == null) return "";
        return context.getApplicationContext()
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getString(KEY_TURN_USER, "");
    }

    public static List<PeerConnection.IceServer> iceServers(Context context) {
        List<PeerConnection.IceServer> servers = new ArrayList<>();
        servers.add(PeerConnection.IceServer.builder(DEFAULT_STUN).createIceServer());
        if (context != null) {
            SharedPreferences prefs = context.getApplicationContext()
                    .getSharedPreferences(PREFS, Context.MODE_PRIVATE);
            String url = prefs.getString(KEY_TURN_URL, "");
            if (isValidRelayUrl(url)) {
                String user = prefs.getString(KEY_TURN_USER, "");
                String pass = prefs.getString(KEY_TURN_PASS, "");
                if (!hasValidRelayCredentials(url, user, pass)) {
                    return servers;
                }
                PeerConnection.IceServer.Builder b = PeerConnection.IceServer.builder(url.trim());
                if (!user.isEmpty() && !pass.isEmpty()) {
                    b.setUsername(user).setPassword(pass);
                }
                servers.add(b.createIceServer());
            }
        }
        return servers;
    }
}
