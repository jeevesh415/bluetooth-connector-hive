package com.jeevesh415.blutoothconnector.media;

import org.junit.Test;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class RtcIceConfigTest {
    @Test
    public void acceptsValidRelayUrlsAndRejectsHostlessOrMalformedOnes() {
        assertTrue(RtcIceConfig.isValidRelayUrl("stun:stun.l.google.com:19302"));
        assertTrue(RtcIceConfig.isValidRelayUrl("stuns:relay.example.com"));
        assertTrue(RtcIceConfig.isValidRelayUrl("turn:turn.example.com:3478?transport=tcp"));
        assertTrue(RtcIceConfig.isValidRelayUrl("turns:[2001:db8::1]:5349?transport=tcp"));

        assertFalse(RtcIceConfig.isValidRelayUrl(null));
        assertFalse(RtcIceConfig.isValidRelayUrl(""));
        assertFalse(RtcIceConfig.isValidRelayUrl("turn:"));
        assertFalse(RtcIceConfig.isValidRelayUrl("stun:"));
        assertFalse(RtcIceConfig.isValidRelayUrl("turn:?transport=udp"));
        assertFalse(RtcIceConfig.isValidRelayUrl("turn:/bad"));
        assertFalse(RtcIceConfig.isValidRelayUrl("turn:user:pass@relay.example.com:3478"));
        assertFalse(RtcIceConfig.isValidRelayUrl("turn:relay.example.com:99999"));
        assertFalse(RtcIceConfig.isValidRelayUrl("turn:relay.example.com:0"));
        assertFalse(RtcIceConfig.isValidRelayUrl("http://relay.example.com:3478"));
        assertFalse(RtcIceConfig.isValidRelayUrl("turn:relay.example.com:3478\n"));
        assertFalse(RtcIceConfig.isValidRelayUrl("turn:[::1"));
        assertFalse(RtcIceConfig.isValidRelayUrl("turn:relay.example.com:3478?"));
    }

    @Test
    public void validatesTurnCredentialCompleteness() {
        assertTrue(RtcIceConfig.isTurnScheme("turn:relay.example.com:3478"));
        assertTrue(RtcIceConfig.isTurnScheme("TURNS:relay.example.com:5349"));
        assertFalse(RtcIceConfig.isTurnScheme("stun:stun.l.google.com:19302"));

        assertTrue(RtcIceConfig.hasValidRelayCredentials("stun:stun.l.google.com:19302", "", ""));
        assertTrue(RtcIceConfig.hasValidRelayCredentials("stun:stun.l.google.com:19302", "user", ""));
        assertTrue(RtcIceConfig.hasValidRelayCredentials("turn:relay.example.com:3478", "", ""));
        assertTrue(RtcIceConfig.hasValidRelayCredentials("turn:relay.example.com:3478", "user", "pass"));
        assertFalse(RtcIceConfig.hasValidRelayCredentials("turn:relay.example.com:3478", "user", ""));
        assertFalse(RtcIceConfig.hasValidRelayCredentials("turns:relay.example.com:5349", "", "pass"));
    }
}
