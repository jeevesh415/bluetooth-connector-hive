package com.jeevesh415.blutoothconnector.security;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertEquals;

import java.util.Arrays;

import org.junit.Test;

public final class SessionAuthenticatorTest {
    @Test public void transcriptIsSymmetric() {
        byte[] keyA = bytes(65, (byte) 0x11);
        byte[] keyB = bytes(65, (byte) 0x77);
        byte[] nonceA = bytes(SessionAuthenticator.NONCE_BYTES, (byte) 0x21);
        byte[] nonceB = bytes(SessionAuthenticator.NONCE_BYTES, (byte) 0x42);

        byte[] left = SessionAuthenticator.transcript(
                keyA, nonceA, keyB, nonceB);
        byte[] right = SessionAuthenticator.transcript(
                keyB, nonceB, keyA, nonceA);

        assertArrayEquals(left, right);
    }

    @Test public void transcriptChangesWhenNonceChanges() {
        byte[] keyA = bytes(65, (byte) 0x11);
        byte[] keyB = bytes(65, (byte) 0x77);
        byte[] nonceA = bytes(SessionAuthenticator.NONCE_BYTES, (byte) 0x21);
        byte[] nonceB = bytes(SessionAuthenticator.NONCE_BYTES, (byte) 0x42);
        byte[] changed = Arrays.copyOf(nonceB, nonceB.length);
        changed[0] ^= 0x01;

        assertFalse(Arrays.equals(
                SessionAuthenticator.transcript(keyA, nonceA, keyB, nonceB),
                SessionAuthenticator.transcript(keyA, nonceA, keyB, changed)));
    }

    @Test public void fingerprintIsDeterministic() {
        byte[] key = bytes(65, (byte) 0x55);
        assertEquals(
                SessionAuthenticator.publicKeyFingerprint(key),
                SessionAuthenticator.publicKeyFingerprint(key.clone()));
    }

    @Test public void acceptsOnlyTheAlreadyPinnedIdentity() {
        byte[] pinned = bytes(65, (byte) 0x11);
        SessionAuthenticator.requireConsistentPin(pinned, pinned.clone());
    }

    @Test(expected = SecurityException.class)
    public void rejectsConcurrentAttemptToReplacePinnedIdentity() {
        byte[] pinned = bytes(65, (byte) 0x11);
        byte[] replacement = bytes(65, (byte) 0x22);
        SessionAuthenticator.requireConsistentPin(pinned, replacement);
    }

    @Test(expected = SecurityException.class)
    public void rejectsSelfReflectionWithIdenticalKeys() {
        byte[] key = bytes(65, (byte) 0x11);
        SessionAuthenticator.transcript(
                key, bytes(SessionAuthenticator.NONCE_BYTES, (byte) 0x21),
                key.clone(), bytes(SessionAuthenticator.NONCE_BYTES, (byte) 0x42));
    }

    @Test(expected = SecurityException.class)
    public void rejectsSelfReflectionWithIdenticalNonces() {
        byte[] nonce = bytes(SessionAuthenticator.NONCE_BYTES, (byte) 0x21);
        SessionAuthenticator.transcript(
                bytes(65, (byte) 0x11), nonce,
                bytes(65, (byte) 0x77), nonce.clone());
    }

    @Test public void validatesPeerAddressesAndRejectsInvalidVerifyInputs() throws Exception {
        assertEquals(true, SessionAuthenticator.isValidPeerAddress("AA:BB:CC:DD:EE:FF"));
        assertEquals(true, SessionAuthenticator.isValidPeerAddress("ip:100.64.0.1:47823"));
        assertEquals(true, SessionAuthenticator.isValidPeerAddress(
                "id:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"));
        assertFalse(SessionAuthenticator.isValidPeerAddress("id:short"));
        assertFalse(SessionAuthenticator.isValidPeerAddress(null));
        assertFalse(SessionAuthenticator.isValidPeerAddress(""));
        assertFalse(SessionAuthenticator.isValidPeerAddress("ip:bad/path"));
        assertFalse(SessionAuthenticator.isValidPeerAddress("not-an-address"));

        assertFalse(SessionAuthenticator.verify(null, new byte[10], new byte[10]));
        assertFalse(SessionAuthenticator.verify(new byte[0], new byte[10], new byte[10]));
        assertFalse(SessionAuthenticator.verify(new byte[65], new byte[10], new byte[0]));
    }

    private static byte[] bytes(int count, byte value) {
        byte[] out = new byte[count];
        Arrays.fill(out, value);
        return out;
    }
}
