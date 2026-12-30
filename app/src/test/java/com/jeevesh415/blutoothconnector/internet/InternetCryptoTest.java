package com.jeevesh415.blutoothconnector.internet;

import org.junit.Test;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;

public class InternetCryptoTest {
    @Test
    public void sessionKeyIgnoresNonceOrderAndRoundTripsAesGcm() throws Exception {
        byte[] secret = new byte[32];
        for (int i = 0; i < secret.length; i++) secret[i] = (byte) i;
        byte[] n1 = new byte[16];
        byte[] n2 = new byte[16];
        n1[0] = 1;
        n2[0] = 2;
        byte[] k1 = InternetCrypto.overlaySessionKey(secret, n1, n2);
        byte[] k2 = InternetCrypto.overlaySessionKey(secret, n2, n1);
        assertArrayEquals(k1, k2);

        byte[] record = InternetCrypto.encrypt(k1, "hello-hive".getBytes());
        assertArrayEquals("hello-hive".getBytes(), InternetCrypto.decrypt(k1, record));
        assertEquals(64, InternetCrypto.pairingTopic(secret).length());
        byte[] other = secret.clone();
        other[0] ^= 1;
        assertFalse(InternetCrypto.pairingTopic(secret).equals(InternetCrypto.pairingTopic(other)));
    }
}
