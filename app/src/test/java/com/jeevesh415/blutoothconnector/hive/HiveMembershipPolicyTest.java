package com.jeevesh415.blutoothconnector.hive;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public final class HiveMembershipPolicyTest {
    @Test public void strongCodeMinimumIsEightCharacters() {
        assertEquals(8, ControllerAccessGate.MIN_CODE_LENGTH);
    }

    @Test public void lockedControllerHasNoInMemoryCode() {
        HiveMembership.forgetCode();
        assertFalse(HiveMembership.hasControllerCode());
        HiveMembership.rememberCode("correct-horse");
        assertTrue(HiveMembership.hasControllerCode());
        HiveMembership.forgetCode();
        assertFalse(HiveMembership.hasControllerCode());
    }
}
