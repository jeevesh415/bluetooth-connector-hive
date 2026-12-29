package com.jeevesh415.blutoothconnector.transport;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Arrays;

public final class MultipathCrypto {
    public static final int TOKEN_BYTES = 32;
    public static final int HASH_BYTES = 32;
    public static final int GCM_IV_BYTES = 12;
    public static final int GCM_TAG_BYTES = 16;

    private MultipathCrypto() {}

    public static byte[] authorizationTag(
            byte[] token,
            String transferId,
            long fileSize,
            long offset,
            long length,
            byte[] fileHash,
            int chunkIndex,
            int chunkCount,
            String fileName,
            byte[] iv) throws Exception {
        validateSecret(token);
        byte[] descriptor = descriptor(
                transferId, fileSize, offset, length, fileHash,
                chunkIndex, chunkCount, fileName, iv);
        byte[] macKey = macKey(token);
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(macKey, "HmacSHA256"));
            return mac.doFinal(descriptor);
        } finally {
            Arrays.fill(macKey, (byte) 0);
        }
    }

    public static boolean verifyAuthorizationTag(
            byte[] token,
            byte[] supplied,
            String transferId,
            long fileSize,
            long offset,
            long length,
            byte[] fileHash,
            int chunkIndex,
            int chunkCount,
            String fileName,
            byte[] iv) throws Exception {
        if (supplied == null || supplied.length != HASH_BYTES) return false;
        byte[] expected = authorizationTag(
                token, transferId, fileSize, offset, length, fileHash,
                chunkIndex, chunkCount, fileName, iv);
        try {
            return MessageDigest.isEqual(expected, supplied);
        } finally {
            Arrays.fill(expected, (byte) 0);
        }
    }

    /**
     * Authenticates the complete L2CAP transfer header before the receiver
     * allocates storage based on peer-controlled size fields.
     */
    public static byte[] transferHeaderTag(
            byte[] token,
            String transferId,
            long fileSize,
            int chunkSize,
            int chunkCount,
            byte[] fileHash,
            String fileName) throws Exception {
        validateSecret(token);
        if (transferId == null || transferId.isEmpty()
                || transferId.getBytes(StandardCharsets.UTF_8).length > 64
                || fileSize < 1 || chunkSize < 1 || chunkCount < 1
                || fileHash == null || fileHash.length != HASH_BYTES
                || fileName == null || fileName.isEmpty()
                || fileName.getBytes(StandardCharsets.UTF_8).length > 512) {
            throw new IllegalArgumentException("Invalid transfer header");
        }

        ByteArrayOutputStream bytes = new ByteArrayOutputStream(128);
        DataOutputStream out = new DataOutputStream(bytes);
        out.writeUTF("BCL-L2CAP-HEADER-1");
        byte[] id = transferId.getBytes(StandardCharsets.UTF_8);
        byte[] name = fileName.getBytes(StandardCharsets.UTF_8);
        out.writeInt(id.length);
        out.write(id);
        out.writeLong(fileSize);
        out.writeInt(chunkSize);
        out.writeInt(chunkCount);
        out.write(fileHash);
        out.writeInt(name.length);
        out.write(name);
        out.flush();

        byte[] macKey = macKey(token);
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(macKey, "HmacSHA256"));
            return mac.doFinal(bytes.toByteArray());
        } finally {
            Arrays.fill(macKey, (byte) 0);
        }
    }

    public static boolean verifyTransferHeaderTag(
            byte[] token,
            byte[] supplied,
            String transferId,
            long fileSize,
            int chunkSize,
            int chunkCount,
            byte[] fileHash,
            String fileName) throws Exception {
        if (supplied == null || supplied.length != HASH_BYTES) return false;
        byte[] expected = transferHeaderTag(
                token, transferId, fileSize, chunkSize, chunkCount, fileHash, fileName);
        try {
            return MessageDigest.isEqual(expected, supplied);
        } finally {
            Arrays.fill(expected, (byte) 0);
        }
    }

    public static byte[] encrypt(
            byte[] token,
            String transferId,
            int chunkIndex,
            byte[] plaintext,
            byte[] aad,
            byte[] iv) throws Exception {
        validateIv(iv);
        validateChunkIndex(chunkIndex);
        if (!MessageDigest.isEqual(iv, deterministicIv(transferId, chunkIndex))) {
            throw new IllegalArgumentException("IV is not bound to transfer/chunk");
        }
        if (plaintext == null) throw new IllegalArgumentException("plaintext");

        byte[] encKey = key(token, transferId);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(
                    Cipher.ENCRYPT_MODE,
                    new SecretKeySpec(encKey, "AES"),
                    new GCMParameterSpec(128, iv));
            if (aad != null) cipher.updateAAD(aad);
            return cipher.doFinal(plaintext);
        } finally {
            Arrays.fill(encKey, (byte) 0);
        }
    }

    public static byte[] decrypt(
            byte[] token,
            String transferId,
            int chunkIndex,
            byte[] ciphertext,
            byte[] aad,
            byte[] iv) throws Exception {
        validateIv(iv);
        validateChunkIndex(chunkIndex);
        if (!MessageDigest.isEqual(iv, deterministicIv(transferId, chunkIndex))) {
            throw new IllegalArgumentException("IV is not bound to transfer/chunk");
        }
        if (ciphertext == null) throw new IllegalArgumentException("ciphertext");

        byte[] encKey = key(token, transferId);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(
                    Cipher.DECRYPT_MODE,
                    new SecretKeySpec(encKey, "AES"),
                    new GCMParameterSpec(128, iv));
            if (aad != null) cipher.updateAAD(aad);
            return cipher.doFinal(ciphertext);
        } finally {
            Arrays.fill(encKey, (byte) 0);
        }
    }

    public static byte[] descriptor(
            String transferId,
            long fileSize,
            long offset,
            long length,
            byte[] fileHash,
            int chunkIndex,
            int chunkCount,
            String fileName,
            byte[] iv) throws Exception {
        if (transferId == null || transferId.isEmpty()
                || fileHash == null || fileHash.length != HASH_BYTES
                || fileName == null || fileName.isEmpty()
                || fileSize < 1 || offset < 0 || length < 1
                || offset > fileSize - length
                || chunkIndex < 0 || chunkCount <= chunkIndex) {
            throw new IllegalArgumentException("Invalid transfer metadata");
        }
        validateIv(iv);

        byte[] id = transferId.getBytes(StandardCharsets.UTF_8);
        byte[] name = fileName.getBytes(StandardCharsets.UTF_8);
        ByteArrayOutputStream bytes =
                new ByteArrayOutputStream(180 + id.length + name.length);
        DataOutputStream out = new DataOutputStream(bytes);
        out.writeUTF("BCL3-DESC-1");
        out.writeInt(id.length);
        out.write(id);
        out.writeLong(fileSize);
        out.writeLong(offset);
        out.writeLong(length);
        out.writeInt(chunkIndex);
        out.writeInt(chunkCount);
        out.write(fileHash);
        out.writeInt(name.length);
        out.write(name);
        out.write(iv);
        out.flush();
        return bytes.toByteArray();
    }

    /**
     * Derives a unique GCM IV from the transfer identity and chunk index.
     * Note: callers must abort if the source file mutates mid-transfer so the
     * same (key, iv) pair is never reused with different plaintext on retry.
     */
    public static byte[] deterministicIv(String transferId, int chunkIndex) throws Exception {
        if (transferId == null || transferId.isEmpty()) {
            throw new IllegalArgumentException("transferId");
        }
        validateChunkIndex(chunkIndex);
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update("BCL3-GCM-IV".getBytes(StandardCharsets.US_ASCII));
        digest.update((byte) 0);
        digest.update(transferId.getBytes(StandardCharsets.UTF_8));
        digest.update((byte) 0);
        digest.update((byte) (chunkIndex >>> 24));
        digest.update((byte) (chunkIndex >>> 16));
        digest.update((byte) (chunkIndex >>> 8));
        digest.update((byte) chunkIndex);
        return Arrays.copyOf(digest.digest(), GCM_IV_BYTES);
    }

    private static void validateChunkIndex(int chunkIndex) {
        if (chunkIndex < 0) throw new IllegalArgumentException("chunkIndex");
    }

    private static byte[] macKey(byte[] token) throws Exception {
        validateSecret(token);
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update("BCL3-HMAC-256".getBytes(StandardCharsets.US_ASCII));
        digest.update((byte) 0);
        digest.update(token);
        return digest.digest();
    }

    private static byte[] key(byte[] token, String transferId) throws Exception {
        validateSecret(token);
        if (transferId == null || transferId.isEmpty()) {
            throw new IllegalArgumentException("transferId");
        }

        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update("BCL3-AES-256".getBytes(StandardCharsets.US_ASCII));
        digest.update((byte) 0);
        digest.update(token);
        digest.update((byte) 0);
        digest.update(transferId.getBytes(StandardCharsets.UTF_8));
        return digest.digest();
    }

    private static void validateSecret(byte[] token) {
        if (token == null || token.length != TOKEN_BYTES) {
            throw new IllegalArgumentException("Invalid BCL3 secret");
        }
        int or = 0;
        for (byte b : token) {
            or |= (b & 0xFF);
        }
        if (or == 0) {
            throw new IllegalArgumentException("Invalid BCL3 secret");
        }
    }

    private static void validateIv(byte[] iv) {
        if (iv == null || iv.length != GCM_IV_BYTES) {
            throw new IllegalArgumentException("Invalid GCM IV");
        }
    }
}
