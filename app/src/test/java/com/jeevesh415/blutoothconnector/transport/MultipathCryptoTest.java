package com.jeevesh415.blutoothconnector.transport;

import org.junit.Test;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public final class MultipathCryptoTest {
    @Test public void authorizationAndEncryptionRoundTrip() throws Exception {
        SecureRandom random = new SecureRandom();
        byte[] token = new byte[MultipathCrypto.TOKEN_BYTES];
        byte[] hash = new byte[MultipathCrypto.HASH_BYTES];
        random.nextBytes(token);
        random.nextBytes(hash);
        byte[] iv = MultipathCrypto.deterministicIv("transfer-1", 0);

        String id = "transfer-1";
        String name = "payload.bin";
        byte[] plaintext =
                "multipath-information".getBytes(StandardCharsets.UTF_8);

        byte[] aad = MultipathCrypto.descriptor(
                id, 128, 0, plaintext.length, hash,
                0, 1, name, iv);
        byte[] tag = MultipathCrypto.authorizationTag(
                token, id, 128, 0, plaintext.length, hash,
                0, 1, name, iv);

        assertTrue(MultipathCrypto.verifyAuthorizationTag(
                token, tag, id, 128, 0, plaintext.length, hash,
                0, 1, name, iv));

        byte[] tamperedDescriptorTag = MultipathCrypto.authorizationTag(
                token, id, 128, 0, plaintext.length, hash,
                0, 1, name, iv);
        tamperedDescriptorTag[0] ^= 0x01;
        assertFalse(MultipathCrypto.verifyAuthorizationTag(
                token, tamperedDescriptorTag, id, 128, 0, plaintext.length, hash,
                0, 1, name, iv));

        byte[] ciphertext = MultipathCrypto.encrypt(
                token, id, 0, plaintext, aad, iv);
        byte[] recovered = MultipathCrypto.decrypt(
                token, id, 0, ciphertext, aad, iv);

        assertArrayEquals(plaintext, recovered);
    }

    @Test public void transferHeaderAuthorizationBindsAllAllocationMetadata() throws Exception {
        byte[] token = new byte[MultipathCrypto.TOKEN_BYTES];
        byte[] hash = new byte[MultipathCrypto.HASH_BYTES];
        Arrays.fill(token, (byte) 0x31);
        Arrays.fill(hash, (byte) 0x5a);

        byte[] tag = MultipathCrypto.transferHeaderTag(
                token, "transfer-header-1", 1024L * 1024L,
                512 * 1024, 2, hash, "payload.bin");

        assertTrue(MultipathCrypto.verifyTransferHeaderTag(
                token, tag, "transfer-header-1", 1024L * 1024L,
                512 * 1024, 2, hash, "payload.bin"));
        assertFalse(MultipathCrypto.verifyTransferHeaderTag(
                token, tag, "transfer-header-1", 8L * 1024L * 1024L,
                512 * 1024, 16, hash, "payload.bin"));
        assertFalse(MultipathCrypto.verifyTransferHeaderTag(
                token, tag, "transfer-header-1", 1024L * 1024L,
                512 * 1024, 2, hash, "other.bin"));

        tag[0] ^= 1;
        assertFalse(MultipathCrypto.verifyTransferHeaderTag(
                token, tag, "transfer-header-1", 1024L * 1024L,
                512 * 1024, 2, hash, "payload.bin"));
    }

    @Test public void chunkNoncesAreDeterministicAndDistinct() throws Exception {
        byte[] first = MultipathCrypto.deterministicIv("transfer-1", 0);
        byte[] retry = MultipathCrypto.deterministicIv("transfer-1", 0);
        byte[] second = MultipathCrypto.deterministicIv("transfer-1", 1);
        byte[] otherTransfer = MultipathCrypto.deterministicIv("transfer-2", 0);

        assertArrayEquals(first, retry);
        assertFalse(Arrays.equals(first, second));
        assertFalse(Arrays.equals(first, otherTransfer));
    }

    @Test public void tamperingIsDetected() throws Exception {
        byte[] token = new byte[MultipathCrypto.TOKEN_BYTES];
        Arrays.fill(token, (byte) 0x21);
        byte[] hash = new byte[MultipathCrypto.HASH_BYTES];
        Arrays.fill(hash, (byte) 0x42);
        byte[] iv = MultipathCrypto.deterministicIv("transfer-2", 1);

        byte[] plaintext = new byte[128];
        Arrays.fill(plaintext, (byte) 0x55);

        byte[] aad = MultipathCrypto.descriptor(
                "transfer-2", 256, 128, plaintext.length,
                hash, 1, 2, "data.bin", iv);
        byte[] ciphertext = MultipathCrypto.encrypt(
                token, "transfer-2", 1, plaintext, aad, iv);
        ciphertext[0] ^= 0x01;

        boolean failed = false;
        try {
            MultipathCrypto.decrypt(
                    token, "transfer-2", 1, ciphertext, aad, iv);
        } catch (Exception expected) {
            failed = true;
        }
        assertTrue(failed);

        byte[] otherNameTag = MultipathCrypto.authorizationTag(
                token, "transfer-2", 256, 128, plaintext.length,
                hash, 1, 2, "other.bin", iv);
        assertFalse(MultipathCrypto.verifyAuthorizationTag(
                token, otherNameTag,
                "transfer-2", 256, 128, plaintext.length,
                hash, 1, 2, "data.bin", iv));
    }

    @Test public void rejectsCrossTokenSubstitutionAndCrossTransferReplay() throws Exception {
        byte[] tokenA = new byte[MultipathCrypto.TOKEN_BYTES];
        byte[] tokenB = new byte[MultipathCrypto.TOKEN_BYTES];
        byte[] hash = new byte[MultipathCrypto.HASH_BYTES];
        Arrays.fill(tokenA, (byte) 0x11);
        Arrays.fill(tokenB, (byte) 0x22);
        Arrays.fill(hash, (byte) 0x33);

        byte[] headerTagA = MultipathCrypto.transferHeaderTag(
                tokenA, "tx-a", 1024L, 512 * 1024, 1, hash, "a.bin");
        assertFalse(MultipathCrypto.verifyTransferHeaderTag(
                tokenB, headerTagA, "tx-a", 1024L, 512 * 1024, 1, hash, "a.bin"));
        assertFalse(MultipathCrypto.verifyTransferHeaderTag(
                tokenA, headerTagA, "tx-b", 1024L, 512 * 1024, 1, hash, "a.bin"));
        assertFalse(MultipathCrypto.verifyTransferHeaderTag(
                tokenA, null, "tx-a", 1024L, 512 * 1024, 1, hash, "a.bin"));
        assertFalse(MultipathCrypto.verifyTransferHeaderTag(
                tokenA, new byte[16], "tx-a", 1024L, 512 * 1024, 1, hash, "a.bin"));

        byte[] iv = MultipathCrypto.deterministicIv("tx-a", 0);
        byte[] plaintext = "secret-bytes".getBytes(StandardCharsets.UTF_8);
        byte[] aad = MultipathCrypto.descriptor("tx-a", 1024L, 0, plaintext.length, hash, 0, 1, "a.bin", iv);
        byte[] tagA = MultipathCrypto.authorizationTag(
                tokenA, "tx-a", 1024L, 0, plaintext.length, hash, 0, 1, "a.bin", iv);
        byte[] ct = MultipathCrypto.encrypt(tokenA, "tx-a", 0, plaintext, aad, iv);

        assertFalse(MultipathCrypto.verifyAuthorizationTag(
                tokenB, tagA, "tx-a", 1024L, 0, plaintext.length, hash, 0, 1, "a.bin", iv));
        assertFalse(MultipathCrypto.verifyAuthorizationTag(
                tokenA, null, "tx-a", 1024L, 0, plaintext.length, hash, 0, 1, "a.bin", iv));

        boolean wrongTokenDecryptFailed = false;
        try {
            MultipathCrypto.decrypt(tokenB, "tx-a", 0, ct, aad, iv);
        } catch (Exception expected) {
            wrongTokenDecryptFailed = true;
        }
        assertTrue(wrongTokenDecryptFailed);

        boolean ivSwapFailed = false;
        try {
            MultipathCrypto.decrypt(tokenA, "tx-a", 1, ct, aad, iv);
        } catch (IllegalArgumentException expected) {
            ivSwapFailed = true;
        }
        assertTrue(ivSwapFailed);
    }

    @Test(expected = IllegalArgumentException.class)
    public void rejectsAllZeroWipedToken() throws Exception {
        byte[] zeroToken = new byte[MultipathCrypto.TOKEN_BYTES];
        byte[] hash = new byte[MultipathCrypto.HASH_BYTES];
        Arrays.fill(hash, (byte) 0x01);
        MultipathCrypto.transferHeaderTag(
                zeroToken, "tx-zero", 1024L, 512 * 1024, 1, hash, "file.bin");
    }

    @Test(expected = IllegalArgumentException.class)
    public void rejectsShortToken() throws Exception {
        byte[] shortToken = new byte[MultipathCrypto.TOKEN_BYTES - 1];
        Arrays.fill(shortToken, (byte) 0x07);
        byte[] hash = new byte[MultipathCrypto.HASH_BYTES];
        Arrays.fill(hash, (byte) 0x01);
        MultipathCrypto.transferHeaderTag(
                shortToken, "tx-short", 1024L, 512 * 1024, 1, hash, "file.bin");
    }
}
