package com.jeevesh415.blutoothconnector.hive;

import android.content.Context;
import android.content.SharedPreferences;
import android.os.SystemClock;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;

/**
 * Local Controller ("Phone A") role gate backed by PBKDF2-HMAC-SHA256 (v3) and
 * monotonic boot-scoped retry lockout.
 *
 * Devices start in Node mode. Entering the owner's configured Access Code unlocks full
 * Controller mode on that device. No plaintext code is ever persisted or committed.
 */
public final class ControllerAccessGate {
    public static final int MAX_FAILED_ATTEMPTS = 5;
    public static final long LOCKOUT_MS = 30_000L;
    public static final int MIN_CODE_LENGTH = 8;

    private static final int HASH_VERSION_V2 = 2;
    private static final int HASH_VERSION_V3 = 3;
    private static final int PBKDF2_ITERATIONS = 120_000;
    private static final int PBKDF2_KEY_BITS = 256;
    private static final int KDF_ROUNDS = 10_000;
    private static final String PREFS = "hive_controller_access";
    private static final String KEY_SALT = "salt_b64";
    private static final String KEY_HASH = "hash_b64";
    private static final String KEY_HASH_VERSION = "hash_ver";
    private static final String KEY_FAILS = "failed_attempts";
    private static final String KEY_LOCKED_UNTIL_ELAPSED = "locked_until_elapsed_ms";
    private static final String KEY_UNLOCKED = "unlocked";
    private static final Object LOCK = new Object();

    private ControllerAccessGate() {}

    public static final class Result {
        public final boolean success;
        public final String message;

        Result(boolean success, String message) {
            this.success = success;
            this.message = message;
        }
    }

    private static SharedPreferences prefs(Context context) {
        return context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    private static long nowElapsedMs() {
        return SystemClock.elapsedRealtime();
    }

    public static boolean isConfigured(Context context) {
        synchronized (LOCK) {
            SharedPreferences p = prefs(context);
            return p.contains(KEY_SALT) && p.contains(KEY_HASH);
        }
    }

    public static boolean isControllerUnlocked(Context context) {
        synchronized (LOCK) {
            SharedPreferences p = prefs(context);
            if (!p.getBoolean(KEY_UNLOCKED, false)) return false;
            if (!HiveMembership.hasControllerCode()) {
                p.edit().putBoolean(KEY_UNLOCKED, false).commit();
                return false;
            }
            return true;
        }
    }

    public static void lock(Context context) {
        synchronized (LOCK) {
            if (!prefs(context).edit().putBoolean(KEY_UNLOCKED, false).commit()) {
                throw new IllegalStateException("Could not persist controller lock state");
            }
            HiveMembership.forgetCode();
            HiveNetBridgeClear();
        }
    }

    /**
     * Configures the initial access code, or rotates it only when Controller mode is already unlocked.
     */
    public static Result setCode(Context context, String rawCode) {
        String code = trimUnicode(rawCode);
        int charCount = code.codePointCount(0, code.length());
        if (charCount < MIN_CODE_LENGTH) {
            return new Result(false, "Access code must be at least " + MIN_CODE_LENGTH + " characters.");
        }
        synchronized (LOCK) {
            SharedPreferences p = prefs(context);
            boolean configured = p.contains(KEY_SALT) && p.contains(KEY_HASH);
            if (configured && !p.getBoolean(KEY_UNLOCKED, false)) {
                return new Result(false, "Unlock Controller mode with the current code before resetting.");
            }
            String prevSalt = p.getString(KEY_SALT, null);
            String prevHash = p.getString(KEY_HASH, null);
            int prevVer = p.getInt(KEY_HASH_VERSION, HASH_VERSION_V3);
            boolean prevUnlocked = p.getBoolean(KEY_UNLOCKED, false);
            String hive = HiveMembership.isEnrolled(context)
                    ? HiveMembership.joinWithCode(context, code)
                    : HiveMembership.createHive(context, code);
            if (hive == null || !hive.startsWith("ok")) {
                return new Result(false, hive != null && hive.startsWith("ERR:")
                        ? hive.substring(4)
                        : "Hive crypto unavailable. Cannot unlock Controller mode.");
            }
            Result stored = storeNewCodeLocked(p, code);
            if (!stored.success) {
                SharedPreferences.Editor rollback = p.edit().putBoolean(KEY_UNLOCKED, prevUnlocked);
                if (prevSalt != null && prevHash != null) {
                    rollback.putString(KEY_SALT, prevSalt)
                            .putString(KEY_HASH, prevHash)
                            .putInt(KEY_HASH_VERSION, prevVer);
                } else {
                    rollback.remove(KEY_SALT).remove(KEY_HASH).remove(KEY_HASH_VERSION);
                }
                rollback.commit();
                return stored;
            }
            HiveMembership.rememberCode(code);
            return stored;
        }
    }

    private static Result storeNewCodeLocked(SharedPreferences p, String code) {
        try {
            byte[] salt = new byte[16];
            new SecureRandom().nextBytes(salt);
            byte[] hash = hashCodeV3(salt, code);
            boolean saved = p.edit()
                    .putString(KEY_SALT, Base64.getEncoder().encodeToString(salt))
                    .putString(KEY_HASH, Base64.getEncoder().encodeToString(hash))
                    .putInt(KEY_HASH_VERSION, HASH_VERSION_V3)
                    .putInt(KEY_FAILS, 0)
                    .putLong(KEY_LOCKED_UNTIL_ELAPSED, 0L)
                    .putBoolean(KEY_UNLOCKED, true)
                    .commit();
            if (!saved) {
                return new Result(false, "Could not persist access code.");
            }
            return new Result(true, "Hive access code saved. Controller mode unlocked.");
        } catch (Exception error) {
            return new Result(false, "Could not save access code: " + error.getMessage());
        }
    }

    public static Result unlock(Context context, String rawCode) {
        synchronized (LOCK) {
            SharedPreferences p = prefs(context);
            long now = nowElapsedMs();
            long lockedUntil = p.getLong(KEY_LOCKED_UNTIL_ELAPSED, 0L);
            // If the device rebooted, elapsedRealtime restarted below lockedUntil; reset stale lock.
            if (lockedUntil > 0L && now < lockedUntil && lockedUntil - now <= LOCKOUT_MS) {
                long waitSec = Math.max(1L, (lockedUntil - now + 999L) / 1000L);
                return new Result(false, "Too many attempts. Try again in " + waitSec + "s.");
            }
            if (lockedUntil > 0L && (now >= lockedUntil || lockedUntil - now > LOCKOUT_MS)) {
                p.edit().putLong(KEY_LOCKED_UNTIL_ELAPSED, 0L).commit();
            }
            String saltB64 = p.getString(KEY_SALT, null);
            String hashB64 = p.getString(KEY_HASH, null);
            if (saltB64 == null || hashB64 == null) {
                String code = trimUnicode(rawCode);
                String joined = HiveMembership.joinWithCode(context, code);
                if (joined != null && joined.startsWith("ok")) {
                    Result stored = storeNewCodeLocked(p, code);
                    if (stored.success) {
                        return new Result(true, "Controller mode unlocked. Hive devices will appear automatically.");
                    }
                    return stored;
                }
                int fails = p.getInt(KEY_FAILS, 0) + 1;
                if (fails >= MAX_FAILED_ATTEMPTS) {
                    p.edit()
                            .putInt(KEY_FAILS, 0)
                            .putLong(KEY_LOCKED_UNTIL_ELAPSED, now + LOCKOUT_MS)
                            .putBoolean(KEY_UNLOCKED, false)
                            .commit();
                    return new Result(false, "Too many attempts. Locked for 30 seconds.");
                }
                p.edit().putInt(KEY_FAILS, fails).putBoolean(KEY_UNLOCKED, false).commit();
                return new Result(false, joined != null && joined.startsWith("ERR:")
                        ? joined.substring(4)
                        : "No hive access code configured yet.");
            }
            String code = trimUnicode(rawCode);
            int version = p.getInt(KEY_HASH_VERSION, 1);
            try {
                byte[] salt = Base64.getDecoder().decode(saltB64);
                byte[] expected = Base64.getDecoder().decode(hashB64);
                byte[] candidate;
                if (version >= HASH_VERSION_V3) {
                    candidate = hashCodeV3(salt, code);
                } else if (version == HASH_VERSION_V2) {
                    candidate = hashCodeV2(salt, code);
                } else {
                    candidate = hashCodeLegacyV1(salt, code);
                }
                if (MessageDigest.isEqual(candidate, expected)) {
                    SharedPreferences.Editor editor = p.edit()
                            .putInt(KEY_FAILS, 0)
                            .putLong(KEY_LOCKED_UNTIL_ELAPSED, 0L)
                            .putBoolean(KEY_UNLOCKED, true);
                    if (version < HASH_VERSION_V3) {
                        byte[] upgraded = hashCodeV3(salt, code);
                        editor.putString(KEY_HASH, Base64.getEncoder().encodeToString(upgraded))
                                .putInt(KEY_HASH_VERSION, HASH_VERSION_V3);
                    }
                    if (!editor.commit()) {
                        return new Result(false, "Could not persist unlocked state.");
                    }
                    String joined = HiveMembership.joinWithCode(context, code);
                    if (joined != null && joined.startsWith("ERR:") && HiveMembership.isEnrolled(context)) {
                        p.edit().putBoolean(KEY_UNLOCKED, false).commit();
                        return new Result(false, joined.substring(4));
                    }
                    HiveMembership.rememberCode(code);
                    return new Result(true, "Controller mode unlocked.");
                }
                int fails = p.getInt(KEY_FAILS, 0) + 1;
                if (fails >= MAX_FAILED_ATTEMPTS) {
                    p.edit()
                            .putInt(KEY_FAILS, 0)
                            .putLong(KEY_LOCKED_UNTIL_ELAPSED, now + LOCKOUT_MS)
                            .putBoolean(KEY_UNLOCKED, false)
                            .commit();
                    return new Result(false, "Too many attempts. Locked for 30 seconds.");
                }
                p.edit().putInt(KEY_FAILS, fails).putBoolean(KEY_UNLOCKED, false).commit();
                int remaining = MAX_FAILED_ATTEMPTS - fails;
                return new Result(false, "Invalid access code. " + remaining + " attempts left.");
            } catch (Exception error) {
                return new Result(false, "Verification error: " + error.getMessage());
            }
        }
    }

    /**
     * Derive a deterministic 32-byte HMAC session key from the owner's Controller Access Code.
     * Matches {@code hive_core::access::derive_controller_session_key} byte-for-byte
     * (length-prefixed domain {@code hive-ctrl-v2}, stretched over 10,000 SHA-256 rounds).
     */
    public static byte[] deriveControllerSessionKey(String rawCode) {
        String code = trimUnicode(rawCode);
        try {
            byte[] acc = hashCodeV2("hive-ctrl-v2".getBytes(StandardCharsets.UTF_8), code);
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] roundBytes = new byte[4];
            for (int i = 0; i < KDF_ROUNDS; i++) {
                roundBytes[0] = (byte) (i >>> 24);
                roundBytes[1] = (byte) (i >>> 16);
                roundBytes[2] = (byte) (i >>> 8);
                roundBytes[3] = (byte) i;
                digest.reset();
                digest.update(acc);
                digest.update(roundBytes);
                acc = digest.digest();
            }
            return acc;
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 unavailable for controller key derivation", e);
        }
    }

    private static byte[] hashCodeV3(byte[] salt, String code) throws Exception {
        char[] chars = code.toCharArray();
        PBEKeySpec spec = new PBEKeySpec(chars, salt, PBKDF2_ITERATIONS, PBKDF2_KEY_BITS);
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            return factory.generateSecret(spec).getEncoded();
        } finally {
            spec.clearPassword();
            java.util.Arrays.fill(chars, '\0');
        }
    }

    private static byte[] hashCodeV2(byte[] salt, String code) throws Exception {
        byte[] codeBytes = code.getBytes(StandardCharsets.UTF_8);
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        updateBe32(digest, salt.length);
        digest.update(salt);
        updateBe32(digest, codeBytes.length);
        digest.update(codeBytes);
        return digest.digest();
    }

    private static byte[] hashCodeLegacyV1(byte[] salt, String code) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update(salt);
        digest.update((byte) ':');
        digest.update(code.getBytes(StandardCharsets.UTF_8));
        return digest.digest();
    }

    private static void updateBe32(MessageDigest digest, int value) {
        digest.update((byte) (value >>> 24));
        digest.update((byte) (value >>> 16));
        digest.update((byte) (value >>> 8));
        digest.update((byte) value);
    }

    private static void HiveNetBridgeClear() {
        com.jeevesh415.blutoothconnector.internet.HiveNetBridge.hiveClearController();
    }

    private static boolean HiveNetBridgeLoaded() {
        return com.jeevesh415.blutoothconnector.internet.HiveNetBridge.isLoaded();
    }

    private static String trimUnicode(String raw) {
        if (raw == null || raw.isEmpty()) return "";
        int start = 0;
        int end = raw.length();
        while (start < end) {
            int cp = raw.codePointAt(start);
            if (!Character.isWhitespace(cp) && !Character.isSpaceChar(cp)) break;
            start += Character.charCount(cp);
        }
        while (end > start) {
            int cp = raw.codePointBefore(end);
            if (!Character.isWhitespace(cp) && !Character.isSpaceChar(cp)) break;
            end -= Character.charCount(cp);
        }
        return raw.substring(start, end);
    }
}
