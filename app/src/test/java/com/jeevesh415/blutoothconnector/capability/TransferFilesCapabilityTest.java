package com.jeevesh415.blutoothconnector.capability;

import org.junit.Test;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class TransferFilesCapabilityTest {
    @Test
    public void filenameValidationAllowsDoubleDotsButBlocksTraversalAndNul() {
        assertTrue(TransferFilesCapability.isSafeSingleFilename("backup..2026.bin"));
        assertTrue(TransferFilesCapability.isSafeSingleFilename("photo.jpg"));
        assertTrue(TransferFilesCapability.isSafeSingleFilename(".hidden"));

        assertFalse(TransferFilesCapability.isSafeSingleFilename(null));
        assertFalse(TransferFilesCapability.isSafeSingleFilename(""));
        assertFalse(TransferFilesCapability.isSafeSingleFilename("."));
        assertFalse(TransferFilesCapability.isSafeSingleFilename(".."));
        assertFalse(TransferFilesCapability.isSafeSingleFilename("../secret"));
        assertFalse(TransferFilesCapability.isSafeSingleFilename("dir/file"));
        assertFalse(TransferFilesCapability.isSafeSingleFilename("dir\\file"));
        assertFalse(TransferFilesCapability.isSafeSingleFilename("evil\0.txt"));
    }
}
