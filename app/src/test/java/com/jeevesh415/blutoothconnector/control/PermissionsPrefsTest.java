package com.jeevesh415.blutoothconnector.control;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

import com.jeevesh415.blutoothconnector.control.PermissionsPrefs.PermissionPlan;

import java.util.List;

import org.junit.Test;

public final class PermissionsPrefsTest {
    @Test public void api29And30UseLocationInsteadOfNearbyWifiAndNoBtRuntime() {
        for (int sdk : new int[] {29, 30}) {
            assertTrue(PermissionPlan.bluetoothPermissions(sdk).isEmpty());
            assertTrue(PermissionPlan.notificationPermissions(sdk).isEmpty());
            assertEquals(
                    List.of(PermissionsPrefs.PERM_FINE_LOCATION),
                    PermissionPlan.nearbyWifiPermissions(sdk));
            List<String> all = PermissionPlan.allRuntimePermissions(sdk);
            assertEquals(3, all.size());
            assertTrue(all.contains(PermissionsPrefs.PERM_FINE_LOCATION));
            assertTrue(all.contains(PermissionsPrefs.PERM_CAMERA));
            assertTrue(all.contains(PermissionsPrefs.PERM_RECORD_AUDIO));
        }
    }

    @Test public void api31And32RequestBluetoothRuntimeAndLocation() {
        for (int sdk : new int[] {31, 32}) {
            assertEquals(3, PermissionPlan.bluetoothPermissions(sdk).size());
            assertTrue(PermissionPlan.notificationPermissions(sdk).isEmpty());
            assertEquals(
                    List.of(PermissionsPrefs.PERM_FINE_LOCATION, PermissionsPrefs.PERM_COARSE_LOCATION),
                    PermissionPlan.nearbyWifiPermissions(sdk));
            List<String> all = PermissionPlan.allRuntimePermissions(sdk);
            assertEquals(7, all.size());
            assertTrue(all.contains(PermissionsPrefs.PERM_BLUETOOTH_SCAN));
            assertTrue(all.contains(PermissionsPrefs.PERM_BLUETOOTH_CONNECT));
            assertTrue(all.contains(PermissionsPrefs.PERM_BLUETOOTH_ADVERTISE));
            assertTrue(all.contains(PermissionsPrefs.PERM_FINE_LOCATION));
            assertTrue(all.contains(PermissionsPrefs.PERM_COARSE_LOCATION));
            assertTrue(all.contains(PermissionsPrefs.PERM_CAMERA));
            assertTrue(all.contains(PermissionsPrefs.PERM_RECORD_AUDIO));
        }
    }

    @Test public void api33Through36UseNearbyWifiAndPostNotifications() {
        for (int sdk : new int[] {33, 34, 35, 36, 37}) {
            assertEquals(3, PermissionPlan.bluetoothPermissions(sdk).size());
            assertEquals(
                    List.of(PermissionsPrefs.PERM_NEARBY_WIFI),
                    PermissionPlan.nearbyWifiPermissions(sdk));
            assertEquals(
                    List.of(PermissionsPrefs.PERM_POST_NOTIFICATIONS),
                    PermissionPlan.notificationPermissions(sdk));
            List<String> all = PermissionPlan.allRuntimePermissions(sdk);
            assertEquals(7, all.size());
            assertFalse(all.contains(PermissionsPrefs.PERM_FINE_LOCATION));
            assertTrue(all.contains(PermissionsPrefs.PERM_NEARBY_WIFI));
            assertTrue(all.contains(PermissionsPrefs.PERM_POST_NOTIFICATIONS));
            assertTrue(all.contains(PermissionsPrefs.PERM_CAMERA));
            assertTrue(all.contains(PermissionsPrefs.PERM_RECORD_AUDIO));
        }
    }

    @Test public void readinessSummaryAndCountReflectCameraAndStandbyMode() {
        assertEquals(0, PermissionPlan.grantedCount(false, false, false, false, false, false, false, false));
        assertEquals(8, PermissionPlan.grantedCount(true, true, true, true, true, true, true, true));
        assertEquals(5, PermissionPlan.grantedCount(true, true, true, false, true, false, false, true));

        String onDemand = PermissionPlan.formatReadinessSummary(true, true, true, false, true, false, false);
        assertTrue(onDemand.contains("✓ BT"));
        assertTrue(onDemand.contains("✓ Wi-Fi"));
        assertTrue(onDemand.contains("✓ Notify"));
        assertTrue(onDemand.contains("○ Cam"));
        assertTrue(onDemand.contains("✓ Mic"));
        assertTrue(onDemand.contains("○ Touch"));
        assertTrue(onDemand.contains("○ On-Demand"));

        String standby = PermissionPlan.formatReadinessSummary(true, false, true, true, false, true, true);
        assertTrue(standby.contains("! Wi-Fi"));
        assertTrue(standby.contains("✓ Cam"));
        assertTrue(standby.contains("○ Mic"));
        assertTrue(standby.contains("✓ Touch"));
        assertTrue(standby.contains("● Standby"));
    }
}
