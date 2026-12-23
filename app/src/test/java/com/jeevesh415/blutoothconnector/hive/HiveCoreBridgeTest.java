package com.jeevesh415.blutoothconnector.hive;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class HiveCoreBridgeTest {
    @Test
    public void optimalWindowMatchesBdpAndSaturatesOnOverflow() {
        assertEquals(2, HiveCoreBridge.optimalInflightWindow(100_000_000.0, 20.0, 1_048_576L, 1, 64));
        assertEquals(1, HiveCoreBridge.optimalInflightWindow(0.0, 20.0, 1_048_576L, 1, 64));
        assertEquals(64, HiveCoreBridge.optimalInflightWindow(1e308, 1e10, 1024L, 1, 64));
    }

    @Test
    public void photonPhysicsMatchesSiConstantsAndFriis() {
        double visible550nmHz = 299_792_458.0 / 550e-9;
        assertEquals(2.254, HiveCoreBridge.photonEnergyEv(visible550nmHz), 0.01);
        assertEquals(0.0, HiveCoreBridge.photonEnergyEv(Double.NaN), 0.0);

        double fspl1m = HiveCoreBridge.fsplDb(1.0, 2.44e9);
        double fspl2m = HiveCoreBridge.fsplDb(2.0, 2.44e9);
        assertEquals(40.19, fspl1m, 0.1);
        assertEquals(6.02, fspl2m - fspl1m, 0.05);
    }

    @Test
    public void shannonCapacityAndFecParityMatchRustCore() {
        double cap0 = HiveCoreBridge.shannonCapacityBps(20e6, 0.0);
        double cap20 = HiveCoreBridge.shannonCapacityBps(20e6, 20.0);
        assertEquals(20e6, cap0, 1.0);
        assertTrue(cap20 > cap0);
        assertTrue(Double.isFinite(HiveCoreBridge.shannonCapacityBps(160e6, 500.0)));

        assertEquals(0, HiveCoreBridge.recommendedFecParity(16, 0.0));
        assertEquals(0, HiveCoreBridge.recommendedFecParity(0, 0.1));
        int parity = HiveCoreBridge.recommendedFecParity(16, 0.05);
        assertTrue(parity >= 1 && parity <= 16);
    }
}
