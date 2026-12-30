package com.jeevesh415.blutoothconnector.internet;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Locale;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/** Pairing-secret HMAC helpers and AES-256-GCM overlay records. */
public final class InternetCrypto {
    public static final int SECRET_BYTES = 32;
    public static final int NONCE_BYTES = 16;
    public static final int GCM_IV_BYTES = 12;
    public static final int GCM_TAG_BITS = 128;
    public static final byte[] OVERLAY_MAGIC = "HINET1\n".getBytes(StandardCharsets.US_ASCII);

    private InternetCrypto() {}

    public static byte[] randomBytes(int n) {
        byte[] out = new byte[n];
        new SecureRandom().nextBytes(out);
        return out;
    }

    public static byte[] hmac(byte[] secret, byte[] message) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(secret, "HmacSHA256"));
            return mac.doFinal(message);
        } catch (Exception error) {
            throw new IllegalStateException("HMAC-SHA256 unavailable", error);
        }
    }

    public static String pairingTopic(byte[] secret) {
        return hex(hmac(secret, "hive-ntfy-topic-v1".getBytes(StandardCharsets.US_ASCII)));
    }

    public static byte[] overlayHelloMac(byte[] secret, String deviceId, byte[] nonce) {
        byte[] prefix = "HINET-HELLO-V1\0".getBytes(StandardCharsets.US_ASCII);
        byte[] id = deviceId.getBytes(StandardCharsets.UTF_8);
        byte[] msg = new byte[prefix.length + id.length + 1 + nonce.length];
        System.arraycopy(prefix, 0, msg, 0, prefix.length);
        System.arraycopy(id, 0, msg, prefix.length, id.length);
        msg[prefix.length + id.length] = 0;
        System.arraycopy(nonce, 0, msg, prefix.length + id.length + 1, nonce.length);
        return hmac(secret, msg);
    }

    public static byte[] overlaySessionKey(byte[] secret, byte[] nonceA, byte[] nonceB) {
        byte[] first = nonceA;
        byte[] second = nonceB;
        if (compare(nonceA, nonceB) > 0) {
            first = nonceB;
            second = nonceA;
        }
        byte[] prefix = "HIVE-INET-KDF-1\0".getBytes(StandardCharsets.US_ASCII);
        byte[] msg = new byte[prefix.length + first.length + second.length];
        System.arraycopy(prefix, 0, msg, 0, prefix.length);
        System.arraycopy(first, 0, msg, prefix.length, first.length);
        System.arraycopy(second, 0, msg, prefix.length + first.length, second.length);
        return hmac(secret, msg);
    }

    public static byte[] encrypt(byte[] key, byte[] plaintext) throws Exception {
        byte[] iv = randomBytes(GCM_IV_BYTES);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(GCM_TAG_BITS, iv));
        byte[] ct = cipher.doFinal(plaintext);
        byte[] out = new byte[iv.length + ct.length];
        System.arraycopy(iv, 0, out, 0, iv.length);
        System.arraycopy(ct, 0, out, iv.length, ct.length);
        return out;
    }

    public static byte[] decrypt(byte[] key, byte[] record) throws Exception {
        if (record == null || record.length < GCM_IV_BYTES + 16) {
            throw new IllegalArgumentException("truncated overlay record");
        }
        byte[] iv = Arrays.copyOfRange(record, 0, GCM_IV_BYTES);
        byte[] ct = Arrays.copyOfRange(record, GCM_IV_BYTES, record.length);
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"), new GCMParameterSpec(GCM_TAG_BITS, iv));
        return cipher.doFinal(ct);
    }

    public static boolean macEquals(byte[] a, byte[] b) {
        return a != null && b != null && MessageDigest.isEqual(a, b);
    }

    public static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) out.append(String.format(Locale.US, "%02x", b & 0xff));
        return out.toString();
    }

    public static byte[] unhex(String hex) {
        if (hex == null || (hex.length() & 1) != 0) throw new IllegalArgumentException("hex");
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }

    private static int compare(byte[] a, byte[] b) {
        int n = Math.min(a.length, b.length);
        for (int i = 0; i < n; i++) {
            int d = (a[i] & 0xff) - (b[i] & 0xff);
            if (d != 0) return d;
        }
        return Integer.compare(a.length, b.length);
    }
}
