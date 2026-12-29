package com.jeevesh415.blutoothconnector.transport;

import android.net.wifi.p2p.WifiP2pManager;

import org.junit.Test;

import static org.junit.Assert.assertTrue;

public final class WifiDirectPathManagerTest {
    @Test
    public void describesKnownWifiP2pFailureReasonsClearly() {
        assertTrue(WifiDirectPathManager.describeFailureReason(WifiP2pManager.ERROR)
                .contains("ERROR"));
        assertTrue(WifiDirectPathManager.describeFailureReason(WifiP2pManager.P2P_UNSUPPORTED)
                .contains("UNSUPPORTED"));
        assertTrue(WifiDirectPathManager.describeFailureReason(WifiP2pManager.BUSY)
                .contains("BUSY"));
        assertTrue(WifiDirectPathManager.describeFailureReason(WifiP2pManager.NO_SERVICE_REQUESTS)
                .contains("NO_SERVICE_REQUESTS"));
        assertTrue(WifiDirectPathManager.describeFailureReason(99)
                .contains("99"));
    }
}
