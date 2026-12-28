package com.jeevesh415.blutoothconnector.push;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

import java.nio.charset.StandardCharsets;

import org.junit.Test;

public final class WakeProtocolTest {
    private static final long BASE_MS = 1_800_000_000_000L;

    @Test public void endpointValidationAcceptsHttpsAndPrivateHttpOnly() {
        assertTrue(WakeProtocol.isValidEndpointUrl("https://ntfy.sh/upAbCdEf123456"));
        assertTrue(WakeProtocol.isValidEndpointUrl("https://push.example.org:8443/up/token?foo=bar"));
        assertTrue(WakeProtocol.isValidEndpointUrl("http://127.0.0.1:8080/up123"));
        assertTrue(WakeProtocol.isValidEndpointUrl("http://192.168.1.25:8080/up123"));
        assertTrue(WakeProtocol.isValidEndpointUrl("http://100.88.12.34:8080/up123"));
        assertTrue(WakeProtocol.isValidEndpointUrl("http://10.0.0.5:8080/up123"));

        assertFalse(WakeProtocol.isValidEndpointUrl(null));
        assertFalse(WakeProtocol.isValidEndpointUrl(""));
        assertFalse(WakeProtocol.isValidEndpointUrl("http://ntfy.sh/up123")); // public plaintext blocked
        assertFalse(WakeProtocol.isValidEndpointUrl("http://100.63.0.1/up123")); // outside CGNAT
        assertFalse(WakeProtocol.isValidEndpointUrl("https://user:pass@ntfy.sh/up123"));
        assertFalse(WakeProtocol.isValidEndpointUrl("https://ntfy.sh/up123#frag"));
        assertFalse(WakeProtocol.isValidEndpointUrl("https://ntfy.sh/up123\r\nX-Evil: 1"));
        assertFalse(WakeProtocol.isValidEndpointUrl("javascript:alert(1)"));
        assertFalse(WakeProtocol.isValidEndpointUrl("https://ntfy.sh/" + "a".repeat(1000)));
    }

    @Test public void inviteEncodeParseRoundtripAndRejectsBadInputs() {
        String secret = WakeProtocol.generateSecretBase64Url();
        WakeProtocol.WakeInvite invite = new WakeProtocol.WakeInvite(
                WakeProtocol.VERSION,
                "HIVE-1234-5678",
                "https://ntfy.sh/upTestEndpointToken12345",
                secret,
                "100.77.11.22",
                5050);
        String encoded = WakeProtocol.encodeInvite(invite);
        WakeProtocol.WakeInvite parsed = WakeProtocol.parseInvite(encoded);
        assertEquals(WakeProtocol.VERSION, parsed.version);
        assertEquals("HIVE-1234-5678", parsed.deviceId);
        assertEquals("https://ntfy.sh/upTestEndpointToken12345", parsed.endpoint);
        assertEquals(secret, parsed.secretBase64Url);
        assertEquals("100.77.11.22", parsed.host);
        assertEquals(5050, parsed.port);

        boolean rejected = false;
        try {
            WakeProtocol.parseInvite(encoded + " trailing");
        } catch (IllegalArgumentException expected) {
            rejected = true;
        }
        assertTrue(rejected);

        boolean badVer = false;
        try {
            WakeProtocol.parseInvite(encoded.replace("\"v\":\"1\"", "\"v\":\"9\""));
        } catch (IllegalArgumentException expected) {
            badVer = true;
        }
        assertTrue(badVer);
    }

    @Test public void knockVerifyEnforcesHmacSkewReplayAndSize() {
        String secret = WakeProtocol.generateSecretBase64Url();
        String otherSecret = WakeProtocol.generateSecretBase64Url();
        WakeProtocol.ReplayCache cache = new WakeProtocol.ReplayCache(32);

        for (String media : new String[] {"none", "camera", "mic", "screen"}) {
            byte[] knock = WakeProtocol.createKnock(
                    secret, "HIVE-AAAA-1111", "100.64.5.6", 4545, media, BASE_MS);
            assertTrue(knock.length <= WakeProtocol.MAX_MESSAGE_BYTES);
            WakeProtocol.KnockPayload ok = WakeProtocol.verifyKnock(knock, secret, BASE_MS + 1000L, cache);
            assertNotNull(ok);
            assertEquals("HIVE-AAAA-1111", ok.fromId);
            assertEquals("100.64.5.6", ok.host);
            assertEquals(4545, ok.port);
            assertEquals(media, ok.media);

            // Replay with identical nonce must fail.
            assertNull(WakeProtocol.verifyKnock(knock, secret, BASE_MS + 2000L, cache));
        }

        byte[] fresh = WakeProtocol.createKnock(secret, "HIVE-AAAA-1111", "", 0, "none", BASE_MS);
        // Wrong secret rejected
        assertNull(WakeProtocol.verifyKnock(fresh, otherSecret, BASE_MS, cache));
        // Tampered media rejected
        String tampered = new String(fresh, StandardCharsets.UTF_8).replace("\"none\"", "\"camera\"");
        assertNull(WakeProtocol.verifyKnock(tampered.getBytes(StandardCharsets.UTF_8), secret, BASE_MS, cache));
        // Stale timestamp (> 120s) rejected
        assertNull(WakeProtocol.verifyKnock(fresh, secret, BASE_MS + WakeProtocol.MAX_CLOCK_SKEW_MS + 1L, cache));
        // Future timestamp (> 120s) rejected
        assertNull(WakeProtocol.verifyKnock(fresh, secret, BASE_MS - WakeProtocol.MAX_CLOCK_SKEW_MS - 1L, cache));
        // Oversized payload rejected
        assertNull(WakeProtocol.verifyKnock(new byte[WakeProtocol.MAX_MESSAGE_BYTES + 1], secret, BASE_MS, cache));
    }

    @Test public void replayCacheEvictsOldestEntriesWhenFull() {
        WakeProtocol.ReplayCache cache = new WakeProtocol.ReplayCache(16);
        assertTrue(cache.accept("nonce-00000000", BASE_MS));
        assertFalse(cache.accept("nonce-00000000", BASE_MS));
        for (int i = 1; i <= 20; i++) {
            assertTrue(cache.accept("nonce-000000" + i, BASE_MS + i));
        }
        // After filling beyond 16 entries, the oldest entry is evicted.
        assertTrue(cache.accept("nonce-00000000", BASE_MS + 100));
    }
}
