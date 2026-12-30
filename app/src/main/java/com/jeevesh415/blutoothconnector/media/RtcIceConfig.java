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
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c < '0' || c > '9') return false;
        }
        int p = Integer.parseInt(raw);
        return p >= 1 && p <= 65535;
    }

    private static final String KEY_ALIAS = "hive_rtc_turn_aes_v1";
    private static final String ENC_PREFIX = "enc1:";

    private static String wrapPassword(String plaintext) {
        if (plaintext == null || plaintext.isEmpty()) return "";
        try {
            javax.crypto.SecretKey key = getOrCreateKey();
            javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(javax.crypto.Cipher.ENCRYPT_MODE, key);
            byte[] iv = cipher.getIV();
            byte[] ct = cipher.doFinal(plaintext.getBytes(java.nio.charset.StandardCharsets.UTF_8));
            byte[] combined = new byte[iv.length + ct.length];
            System.arraycopy(iv, 0, combined, 0, iv.length);
            System.arraycopy(ct, 0, combined, iv.length, ct.length);
            return ENC_PREFIX + java.util.Base64.getEncoder().encodeToString(combined);
        } catch (Exception error) {
            throw new IllegalStateException("Could not encrypt TURN password in AndroidKeyStore", error);
        }
    }

    private static String unwrapPassword(String stored) {
        if (stored == null || stored.isEmpty()) return "";
        if (!stored.startsWith(ENC_PREFIX)) {
            return stored; // legacy plaintext migration path
        }
        try {
            byte[] combined = java.util.Base64.getDecoder().decode(stored.substring(ENC_PREFIX.length()));
            if (combined.length < 12 + 16) return "";
            byte[] iv = java.util.Arrays.copyOfRange(combined, 0, 12);
            byte[] ct = java.util.Arrays.copyOfRange(combined, 12, combined.length);
            javax.crypto.SecretKey key = getExistingKey();
            if (key == null) return "";
            javax.crypto.Cipher cipher = javax.crypto.Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(javax.crypto.Cipher.DECRYPT_MODE, key, new javax.crypto.spec.GCMParameterSpec(128, iv));
            return new String(cipher.doFinal(ct), java.nio.charset.StandardCharsets.UTF_8);
        } catch (Exception ignored) {
            return "";
        }
    }

    private static javax.crypto.SecretKey getExistingKey() throws Exception {
        java.security.KeyStore ks = java.security.KeyStore.getInstance("AndroidKeyStore");
        ks.load(null);
        java.security.Key k = ks.getKey(KEY_ALIAS, null);
        return (k instanceof javax.crypto.SecretKey) ? (javax.crypto.SecretKey) k : null;
    }

    private static javax.crypto.SecretKey getOrCreateKey() throws Exception {
        javax.crypto.SecretKey existing = getExistingKey();
        if (existing != null) return existing;
        javax.crypto.KeyGenerator kg = javax.crypto.KeyGenerator.getInstance(
                android.security.keystore.KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore");
        kg.init(new android.security.keystore.KeyGenParameterSpec.Builder(
                KEY_ALIAS,
                android.security.keystore.KeyProperties.PURPOSE_ENCRYPT
                        | android.security.keystore.KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(android.security.keystore.KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(android.security.keystore.KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .build());
        return kg.generateKey();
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
        String storedPass = pass.isEmpty() ? "" : wrapPassword(pass);
        if (!prefs.edit()
                .putString(KEY_TURN_URL, url)
                .putString(KEY_TURN_USER, user)
                .putString(KEY_TURN_PASS, storedPass)
                .commit()) {
            throw new IllegalStateException("Could not persist TURN configuration");
        }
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

    public static boolean hasConfiguredPassword(Context context) {
        if (context == null) return false;
        String stored = context.getApplicationContext()
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getString(KEY_TURN_PASS, "");
        return stored != null && !stored.isEmpty();
    }

    public static String configuredPassword(Context context) {
        if (context == null) return "";
        String stored = context.getApplicationContext()
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE)
                .getString(KEY_TURN_PASS, "");
        return unwrapPassword(stored);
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
                String pass = unwrapPassword(prefs.getString(KEY_TURN_PASS, ""));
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
