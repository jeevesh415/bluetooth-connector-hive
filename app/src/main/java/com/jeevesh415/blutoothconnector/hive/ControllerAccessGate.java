package com.jeevesh415.blutoothconnector.hive;

import android.content.Context;
import android.content.SharedPreferences;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Local Controller ("Phone A") role gate backed by salted SHA-256 and retry lockout.
 *
 * Devices start in Node mode. Entering the owner's configured Access Code unlocks full
 * Controller mode on that device. No plaintext code is ever persisted or committed.
 */
public final class ControllerAccessGate {
    public static final int MAX_FAILED_ATTEMPTS = 5;
    public static final long LOCKOUT_MS = 30_000L;
    public static final int MIN_CODE_LENGTH = 4;

    private static final String PREFS = "hive_controller_access";
    private static final String KEY_SALT = "salt_b64";
    private static final String KEY_HASH = "hash_b64";
    private static final String KEY_FAILS = "failed_attempts";
    private static final String KEY_LOCKED_UNTIL = "locked_until_ms";
    private static final String KEY_UNLOCKED = "unlocked";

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
        return context.getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    public static boolean isConfigured(Context context) {
        SharedPreferences p = prefs(context);
        return p.contains(KEY_SALT) && p.contains(KEY_HASH);
    }

    public static boolean isControllerUnlocked(Context context) {
        return prefs(context).getBoolean(KEY_UNLOCKED, false);
    }

    public static void lock(Context context) {
        prefs(context).edit().putBoolean(KEY_UNLOCKED, false).apply();
    }

    public static Result setCode(Context context, String rawCode) {
        String code = rawCode == null ? "" : rawCode.trim();
        if (code.length() < MIN_CODE_LENGTH) {
            return new Result(false, "Access code must be at least " + MIN_CODE_LENGTH + " characters.");
        }
        try {
            byte[] salt = new byte[16];
            new SecureRandom().nextBytes(salt);
            byte[] hash = hashCode(salt, code);
            prefs(context).edit()
                    .putString(KEY_SALT, Base64.getEncoder().encodeToString(salt))
                    .putString(KEY_HASH, Base64.getEncoder().encodeToString(hash))
                    .putInt(KEY_FAILS, 0)
                    .putLong(KEY_LOCKED_UNTIL, 0L)
                    .putBoolean(KEY_UNLOCKED, true)
                    .apply();
            return new Result(true, "Controller access code saved. Phone A mode unlocked.");
        } catch (Exception error) {
            return new Result(false, "Could not save access code: " + error.getMessage());
        }
    }

    public static Result unlock(Context context, String rawCode) {
        SharedPreferences p = prefs(context);
        long now = System.currentTimeMillis();
        long lockedUntil = p.getLong(KEY_LOCKED_UNTIL, 0L);
        if (now < lockedUntil) {
            long waitSec = Math.max(1L, (lockedUntil - now + 999L) / 1000L);
            return new Result(false, "Too many attempts. Try again in " + waitSec + "s.");
        }
        String saltB64 = p.getString(KEY_SALT, null);
        String hashB64 = p.getString(KEY_HASH, null);
        if (saltB64 == null || hashB64 == null) {
            return new Result(false, "No controller access code configured yet.");
        }
        String code = rawCode == null ? "" : rawCode.trim();
        try {
            byte[] salt = Base64.getDecoder().decode(saltB64);
            byte[] expected = Base64.getDecoder().decode(hashB64);
            byte[] candidate = hashCode(salt, code);
            if (MessageDigest.isEqual(candidate, expected)) {
                p.edit()
                        .putInt(KEY_FAILS, 0)
                        .putLong(KEY_LOCKED_UNTIL, 0L)
                        .putBoolean(KEY_UNLOCKED, true)
                        .apply();
                return new Result(true, "Controller mode unlocked.");
            }
            int fails = p.getInt(KEY_FAILS, 0) + 1;
            if (fails >= MAX_FAILED_ATTEMPTS) {
                p.edit()
                        .putInt(KEY_FAILS, 0)
                        .putLong(KEY_LOCKED_UNTIL, now + LOCKOUT_MS)
                        .putBoolean(KEY_UNLOCKED, false)
                        .apply();
                return new Result(false, "Too many attempts. Locked for 30 seconds.");
            }
            p.edit().putInt(KEY_FAILS, fails).putBoolean(KEY_UNLOCKED, false).apply();
            int remaining = MAX_FAILED_ATTEMPTS - fails;
            return new Result(false, "Invalid access code. " + remaining + " attempts left.");
        } catch (Exception error) {
            return new Result(false, "Verification error: " + error.getMessage());
        }
    }

    /**
     * Derive a deterministic 32-byte HMAC session key from the owner's Controller Access Code.
     * Matches {@code hive_core::access::derive_controller_session_key} byte-for-byte.
     */
    public static byte[] deriveControllerSessionKey(String rawCode) {
        String code = rawCode == null ? "" : rawCode.trim();
        try {
            return hashCode("hive-ctrl-v1".getBytes(StandardCharsets.UTF_8), code);
        } catch (Exception e) {
            return new byte[32];
        }
    }

    private static byte[] hashCode(byte[] salt, String code) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update(salt);
        digest.update((byte) ':');
        digest.update(code.getBytes(StandardCharsets.UTF_8));
        return digest.digest();
    }
}
