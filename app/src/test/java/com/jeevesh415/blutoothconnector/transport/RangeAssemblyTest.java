package com.jeevesh415.blutoothconnector.transport;

import org.junit.Test;

import java.io.File;
import java.nio.file.Files;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.assertNull;
import static org.junit.Assert.assertTrue;

public final class RangeAssemblyTest {
    @Test public void outOfOrderHalvesFinalizeOnlyWhenCompleteAndHashed() throws Exception {
        File dir = Files.createTempDirectory("hive-assembly").toFile();
        byte[] data = "abcdefghij".getBytes();
        File source = new File(dir, "source.bin");
        Files.write(source.toPath(), data);
        String hash = RangeAssembly.sha256Hex(source);

        assertNull(RangeAssembly.acceptRange(dir, "demo file.bin", 10, 5, "fghij".getBytes(), hash));
        assertFalse(new File(dir, "demo_file.bin").exists());

        File done = RangeAssembly.acceptRange(dir, "demo file.bin", 10, 0, "abcde".getBytes(), hash);
        assertNotNull(done);
        assertArrayEquals(data, Files.readAllBytes(done.toPath()));
    }

    @Test public void failedHalfDoesNotFinalize() throws Exception {
        File dir = Files.createTempDirectory("hive-assembly-fail").toFile();
        String hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        assertNull(RangeAssembly.acceptRange(dir, "demo.bin", 10, 0, "abcde".getBytes(), hash));
        assertFalse(new File(dir, "demo.bin").exists());
        assertTrue(new File(dir, "demo.bin.part").exists());
    }
}
