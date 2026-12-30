package com.jeevesh415.blutoothconnector.security;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.util.Base64;

import com.jeevesh415.blutoothconnector.control.BulkTransferAuthorization;
import com.jeevesh415.blutoothconnector.control.RemoteControlAuthorization;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.security.UnrecoverableKeyException;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECFieldFp;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.EllipticCurve;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.X509EncodedKeySpec;
import java.util.Arrays;
import java.util.Locale;

import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Application-level identity for Bluetooth and IP sessions.
 *
 * Adds a persistent ECDSA-P256 identity, trust-on-first-use public-key pinning,
 * signed per-connection transcript, and ephemeral ECDH-P256 key derivation for
 * directional AES-256-GCM transport encryption.
 */
public final class SessionAuthenticator {
    private static final String KEYSTORE = "AndroidKeyStore";
    private static final String ALIAS = "blutooth-connector.identity.ec";
    private static final String PREFS = "session_identity_pins";
    private static final String KEY_PREFIX = "peer_";
    private static final Object KEYSTORE_LOCK = new Object();
    public static final int NONCE_BYTES = 32;
    public static final int MAX_PUBLIC_KEY_BYTES = 512;

    // Exact NIST P-256 / secp256r1 domain constants.
    private static final BigInteger P256_P = new BigInteger(
            "ffffffff00000001000000000000000000000000ffffffffffffffffffffffff", 16);
    private static final BigInteger P256_A = new BigInteger(
            "ffffffff00000001000000000000000000000000fffffffffffffffffffffffc", 16);
    private static final BigInteger P256_B = new BigInteger(
            "5ac635d8aa3a93e7b3ebbd55769886bc651d06b0cc53b0f63bce3c3e27d2604b", 16);
    private static final BigInteger P256_N = new BigInteger(
            "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551", 16);
    private static final BigInteger P256_GX = new BigInteger(
            "6b17d1f2e12c4247f8bce6e563a440f277037d812deb33a0f4a13945d898c296", 16);
    private static final BigInteger P256_GY = new BigInteger(
            "4fe342e2fe1a7f9b8ee7eb4a7c0f9e162bce33576b315ececbb6406837bf51f5", 16);

    private SessionAuthenticator() {}

    public static byte[] newNonce(java.security.SecureRandom random) {
        if (random == null) throw new IllegalArgumentException("random");
        byte[] nonce = new byte[NONCE_BYTES];
        random.nextBytes(nonce);
        return nonce;
    }

    public static KeyPair generateEphemeralKeyPair() {
        try {
            KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
            kpg.initialize(new ECGenParameterSpec("secp256r1"));
            return kpg.generateKeyPair();
        } catch (Exception error) {
            throw new IllegalStateException("Unable to generate ephemeral ECDH-P256 keypair", error);
        }
    }

    /**
     * Derives directional 32-byte AES-256-GCM keys {@code [txKey, rxKey]} from ephemeral ECDH
     * bound to the signed handshake transcript.
     */
    public static byte[][] deriveSessionKeys(
            PrivateKey localEphPrivate,
            byte[] remoteEphPublicEncoded,
            byte[] localIdentityKey,
            byte[] remoteIdentityKey,
            byte[] transcriptBytes) throws Exception {
        ECPublicKey remoteEph = parseAndValidateP256PublicKey(remoteEphPublicEncoded);
        if (remoteEph == null) {
            throw new SecurityException("Invalid peer ephemeral ECDH-P256 public key");
        }
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(localEphPrivate);
        ka.doPhase(remoteEph, true);
        byte[] shared = ka.generateSecret();
        byte[] prk = null;
        try {
            byte[] salt = MessageDigest.getInstance("SHA-256").digest(transcriptBytes);
            prk = hmacSha256(salt, shared);
            byte[] keyAB = hmacSha256(prk, "BCL-TX-A-TO-B-V1".getBytes(StandardCharsets.US_ASCII));
            byte[] keyBA = hmacSha256(prk, "BCL-TX-B-TO-A-V1".getBytes(StandardCharsets.US_ASCII));
            boolean localIsA = compare(localIdentityKey, remoteIdentityKey) < 0;
            return localIsA ? new byte[][] {keyAB, keyBA} : new byte[][] {keyBA, keyAB};
        } finally {
            Arrays.fill(shared, (byte) 0);
            if (prk != null) Arrays.fill(prk, (byte) 0);
        }
    }

    private static byte[] hmacSha256(byte[] key, byte[] data) throws Exception {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(key, "HmacSHA256"));
        return mac.doFinal(data);
    }

    public static ECPublicKey parseAndValidateP256PublicKey(byte[] encodedPublicKey) {
        if (encodedPublicKey == null
                || encodedPublicKey.length == 0
                || encodedPublicKey.length > MAX_PUBLIC_KEY_BYTES) {
            return null;
        }
        try {
            PublicKey key = KeyFactory.getInstance("EC")
                    .generatePublic(new X509EncodedKeySpec(encodedPublicKey));
            if (!(key instanceof ECPublicKey)) {
                return null;
            }
            ECPublicKey ecKey = (ECPublicKey) key;
            ECParameterSpec params = ecKey.getParams();
            if (params == null) return null;
            EllipticCurve curve = params.getCurve();
            if (!(curve.getField() instanceof ECFieldFp)) return null;
            if (!P256_P.equals(((ECFieldFp) curve.getField()).getP())) return null;
            if (!P256_A.equals(curve.getA()) || !P256_B.equals(curve.getB())) return null;
            if (!P256_N.equals(params.getOrder()) || params.getCofactor() != 1) return null;
            ECPoint g = params.getGenerator();
            if (g == null || !P256_GX.equals(g.getAffineX()) || !P256_GY.equals(g.getAffineY())) {
                return null;
            }
            ECPoint w = ecKey.getW();
            if (w == null || ECPoint.POINT_INFINITY.equals(w)) return null;
            BigInteger x = w.getAffineX();
            BigInteger y = w.getAffineY();
            if (x == null || y == null
                    || x.signum() < 0 || x.compareTo(P256_P) >= 0
                    || y.signum() < 0 || y.compareTo(P256_P) >= 0) {
                return null;
            }
            BigInteger lhs = y.multiply(y).mod(P256_P);
            BigInteger rhs = x.multiply(x).mod(P256_P)
                    .multiply(x).mod(P256_P)
                    .add(P256_A.multiply(x))
                    .add(P256_B)
                    .mod(P256_P);
            if (!lhs.equals(rhs)) return null;
            return ecKey;
        } catch (InvalidKeySpecException | IllegalArgumentException badKey) {
            return null;
        } catch (Exception error) {
            return null;
        }
    }

    public static byte[] publicKey(Context context) throws Exception {
        return getKeyPair(context).getPublic().getEncoded();
    }

    public static String publicKeyBase64(Context context) throws Exception {
        return Base64.encodeToString(publicKey(context), Base64.NO_WRAP);
    }

    public static byte[] sign(Context context, byte[] transcript) throws Exception {
        if (transcript == null) throw new IllegalArgumentException("transcript");
        Signature signature = Signature.getInstance("SHA256withECDSA");
        signature.initSign(getKeyPair(context).getPrivate());
        signature.update(transcript);
        return signature.sign();
    }

    public static boolean verify(
            byte[] encodedPublicKey,
            byte[] transcript,
            byte[] signatureBytes) throws Exception {
        if (transcript == null || signatureBytes == null || signatureBytes.length == 0) {
            return false;
        }
        ECPublicKey ecKey = parseAndValidateP256PublicKey(encodedPublicKey);
        if (ecKey == null) {
            return false;
        }
        try {
            Signature signature = Signature.getInstance("SHA256withECDSA");
            signature.initVerify(ecKey);
            signature.update(transcript);
            return signature.verify(signatureBytes);
        } catch (java.security.SignatureException invalidSig) {
            return false;
        }
    }

    /**
     * Canonical symmetric transcript (v1, backward-compatible 4-arg helper).
     */
    public static byte[] transcript(
            byte[] publicKeyA,
            byte[] nonceA,
            byte[] publicKeyB,
            byte[] nonceB) {
        validateBlob(publicKeyA, "publicKeyA");
        validateBlob(publicKeyB, "publicKeyB");
        validateNonce(nonceA);
        validateNonce(nonceB);
        if (MessageDigest.isEqual(publicKeyA, publicKeyB)) {
            throw new SecurityException("Peer public key matches local identity key");
        }
        if (MessageDigest.isEqual(nonceA, nonceB)) {
            throw new SecurityException("Peer nonce matches local session nonce");
        }

        boolean first = compare(publicKeyA, publicKeyB) < 0;

        try {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream(256);
            DataOutputStream out = new DataOutputStream(bytes);
            out.writeUTF("BCL-AUTH-1");
            if (first) {
                writeTuple(out, publicKeyA, nonceA);
                writeTuple(out, publicKeyB, nonceB);
            } else {
                writeTuple(out, publicKeyB, nonceB);
                writeTuple(out, publicKeyA, nonceA);
            }
            out.flush();
            return bytes.toByteArray();
        } catch (java.io.IOException error) {
            throw new IllegalStateException("Unable to encode transcript", error);
        }
    }

    /**
     * Canonical symmetric transcript binding ephemeral ECDH-P256 public keys for encrypted transport.
     */
    public static byte[] transcript(
            byte[] publicKeyA,
            byte[] nonceA,
            byte[] ephKeyA,
            byte[] publicKeyB,
            byte[] nonceB,
            byte[] ephKeyB) {
        validateBlob(publicKeyA, "publicKeyA");
        validateBlob(publicKeyB, "publicKeyB");
        validateBlob(ephKeyA, "ephKeyA");
        validateBlob(ephKeyB, "ephKeyB");
        validateNonce(nonceA);
        validateNonce(nonceB);
        if (MessageDigest.isEqual(publicKeyA, publicKeyB)) {
            throw new SecurityException("Peer public key matches local identity key");
        }
        if (MessageDigest.isEqual(nonceA, nonceB)) {
            throw new SecurityException("Peer nonce matches local session nonce");
        }
        if (MessageDigest.isEqual(ephKeyA, ephKeyB)) {
            throw new SecurityException("Peer ephemeral key matches local ephemeral key");
        }

        boolean first = compare(publicKeyA, publicKeyB) < 0;

        try {
            ByteArrayOutputStream bytes = new ByteArrayOutputStream(512);
            DataOutputStream out = new DataOutputStream(bytes);
            out.writeUTF("BCL-AUTH-2");
            if (first) {
                writeTuple3(out, publicKeyA, nonceA, ephKeyA);
                writeTuple3(out, publicKeyB, nonceB, ephKeyB);
            } else {
                writeTuple3(out, publicKeyB, nonceB, ephKeyB);
                writeTuple3(out, publicKeyA, nonceA, ephKeyA);
            }
            out.flush();
            return bytes.toByteArray();
        } catch (java.io.IOException error) {
            throw new IllegalStateException("Unable to encode transcript", error);
        }
    }

    private static int compare(byte[] a, byte[] b) {
        int length = Math.min(a.length, b.length);
        for (int i = 0; i < length; i++) {
            int left = a[i] & 0xff;
            int right = b[i] & 0xff;
            if (left != right) return Integer.compare(left, right);
        }
        return Integer.compare(a.length, b.length);
    }

    private static void writeTuple(
            DataOutputStream out,
            byte[] publicKey,
            byte[] nonce) throws java.io.IOException {
        out.writeInt(publicKey.length);
        out.write(publicKey);
        out.writeInt(nonce.length);
        out.write(nonce);
    }

    private static void writeTuple3(
            DataOutputStream out,
            byte[] publicKey,
            byte[] nonce,
            byte[] ephKey) throws java.io.IOException {
        writeTuple(out, publicKey, nonce);
        out.writeInt(ephKey.length);
        out.write(ephKey);
    }

    public static byte[] pinnedPeer(Context context, String peerAddress) {
        if (context == null || !validAddress(peerAddress)) return null;
        String value = prefs(context)
                .getString(KEY_PREFIX + fingerprint(peerAddress), null);
        if (value == null) return null;
        try {
            byte[] key = Base64.decode(value, Base64.DEFAULT);
            if (key.length == 0 || key.length > MAX_PUBLIC_KEY_BYTES) {
                throw new SecurityException("Corrupted peer identity pin");
            }
            return key;
        } catch (IllegalArgumentException error) {
            throw new SecurityException("Corrupted peer identity pin", error);
        }
    }

    public static synchronized void pinPeer(
            Context context,
            String peerAddress,
            byte[] publicKey) {
        if (context == null || !validAddress(peerAddress)) {
            throw new IllegalArgumentException("Invalid peer address");
        }
        if (parseAndValidateP256PublicKey(publicKey) == null) {
            throw new SecurityException("Peer public key is not a valid NIST P-256 key");
        }

        byte[] existing = pinnedPeer(context, peerAddress);
        requireConsistentPin(existing, publicKey);
        if (existing != null) return;

        boolean saved = prefs(context).edit()
                .putString(
                        KEY_PREFIX + fingerprint(peerAddress),
                        Base64.encodeToString(publicKey, Base64.NO_WRAP))
                .commit();
        if (!saved) {
            throw new IllegalStateException("Unable to persist peer identity pin");
        }
    }

    public static synchronized void forgetPeer(Context context, String peerAddress) {
        if (context == null || !validAddress(peerAddress)) {
            throw new IllegalArgumentException("Invalid peer address");
        }
        boolean saved = prefs(context).edit()
                .remove(KEY_PREFIX + fingerprint(peerAddress))
                .commit();
        if (!saved) {
            throw new IllegalStateException("Unable to remove peer identity pin");
        }
        RemoteControlAuthorization.revoke(context, peerAddress);
        BulkTransferAuthorization.revoke(context, peerAddress);
    }

    static void requireConsistentPin(
            byte[] pinnedPublicKey,
            byte[] candidatePublicKey) {
        validateBlob(candidatePublicKey, "candidatePublicKey");
        if (pinnedPublicKey != null
                && !MessageDigest.isEqual(pinnedPublicKey, candidatePublicKey)) {
            throw new SecurityException("Peer application identity changed");
        }
    }

    public static String identityPeerKey(byte[] publicKey) {
        return "id:" + publicKeyFingerprint(publicKey);
    }

    public static String publicKeyFingerprint(byte[] publicKey) {
        validateBlob(publicKey, "publicKey");
        try {
            return hex(MessageDigest.getInstance("SHA-256").digest(publicKey));
        } catch (Exception error) {
            throw new IllegalStateException("SHA-256 unavailable", error);
        }
    }

    private static KeyPair getKeyPair(Context context) throws Exception {
        if (context == null) {
            throw new IllegalArgumentException("context");
        }
        synchronized (KEYSTORE_LOCK) {
            KeyStore store = KeyStore.getInstance(KEYSTORE);
            store.load(null);
            if (store.containsAlias(ALIAS)) {
                try {
                    java.security.cert.Certificate cert = store.getCertificate(ALIAS);
                    java.security.Key key = store.getKey(ALIAS, null);
                    if (cert != null && cert.getPublicKey() != null && key instanceof PrivateKey) {
                        return new KeyPair(cert.getPublicKey(), (PrivateKey) key);
                    }
                } catch (UnrecoverableKeyException corrupt) {
                    // Key invalidated by OS/lockscreen change; recreate cleanly below.
                }
                store.deleteEntry(ALIAS);
            }

            KeyPairGenerator generator = KeyPairGenerator.getInstance("EC", KEYSTORE);
            generator.initialize(
                    new KeyGenParameterSpec.Builder(
                            ALIAS,
                            KeyProperties.PURPOSE_SIGN | KeyProperties.PURPOSE_VERIFY)
                            .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
                            .setDigests(KeyProperties.DIGEST_SHA256)
                            .build());
            return generator.generateKeyPair();
        }
    }

    private static SharedPreferences prefs(Context context) {
        return context.getApplicationContext()
                .getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    /**
     * Canonicalizes peer addresses so inbound {@code ip:<host>} and outbound {@code ip:<host>:<port>}
     * sessions from the same host share a single TOFU pin & authorization bucket.
     */
    public static String canonicalAddressKey(String address) {
        String trimmed = address == null ? "" : address.trim().toUpperCase(Locale.US);
        if (!trimmed.startsWith("IP:")) return trimmed;
        String rest = trimmed.substring(3);
        if (rest.startsWith("[")) {
            int close = rest.indexOf(']');
            if (close > 1) {
                return "IP:" + rest.substring(0, close + 1);
            }
            return trimmed;
        }
        int firstColon = rest.indexOf(':');
        int lastColon = rest.lastIndexOf(':');
        if (firstColon > 0 && firstColon == lastColon) {
            return "IP:" + rest.substring(0, lastColon);
        }
        return trimmed;
    }

    private static String fingerprint(String address) {
        try {
            return hex(MessageDigest.getInstance("SHA-256")
                    .digest(canonicalAddressKey(address).getBytes(StandardCharsets.UTF_8)));
        } catch (Exception error) {
            throw new IllegalStateException("SHA-256 unavailable", error);
        }
    }

    public static boolean isValidPeerAddress(String address) {
        if (address == null) return false;
        String trimmed = address.trim();
        if (trimmed.matches("(?i)[0-9A-F]{2}(:[0-9A-F]{2}){5}")) return true;
        if (trimmed.startsWith("ip:internet-")) {
            String rest = trimmed.substring(3);
            return rest.length() <= 260;
        }
        if (trimmed.startsWith("iroh:")) {
            String endpoint = trimmed.substring(5);
            return endpoint.length() >= 16 && endpoint.length() <= 128;
        }
        if (trimmed.startsWith("id:")) {
            String fingerprint = trimmed.substring(3);
            return fingerprint.matches("(?i)[0-9a-f]{64}");
        }
        if (!trimmed.startsWith("ip:")) return false;
        String rest = trimmed.substring(3);
        if (rest.isEmpty() || rest.length() > 260) return false;
        for (int i = 0; i < rest.length(); i++) {
            char c = rest.charAt(i);
            if (c <= 0x20 || c == 0x7F || c == '/' || c == '\\') return false;
        }
        return true;
    }

    private static boolean validAddress(String address) {
        return isValidPeerAddress(address);
    }

    private static void validateNonce(byte[] nonce) {
        if (nonce == null || nonce.length != NONCE_BYTES) {
            throw new IllegalArgumentException("Invalid nonce");
        }
    }

    private static void validateBlob(byte[] value, String name) {
        if (value == null || value.length == 0 || value.length > MAX_PUBLIC_KEY_BYTES) {
            throw new IllegalArgumentException(name);
        }
    }

    private static String hex(byte[] bytes) {
        char[] chars = new char[bytes.length * 2];
        final char[] alphabet = "0123456789abcdef".toCharArray();
        for (int i = 0; i < bytes.length; i++) {
            int value = bytes[i] & 0xff;
            chars[i * 2] = alphabet[value >>> 4];
            chars[i * 2 + 1] = alphabet[value & 0x0f];
        }
        return new String(chars);
    }
}
