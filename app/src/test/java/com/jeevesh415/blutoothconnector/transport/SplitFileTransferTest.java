package com.jeevesh415.blutoothconnector.transport;

import org.junit.Test;

import java.io.File;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

public final class SplitFileTransferTest {
    @Test public void failedHalfIsRetriedOnSurvivingPath() throws Exception {
        File dir = Files.createTempDirectory("hive-split").toFile();
        byte[] data = new byte[2_500_000];
        for (int i = 0; i < data.length; i++) data[i] = (byte) (i * 17);
        File source = new File(dir, "source.bin");
        Files.write(source.toPath(), data);
        File inbox = new File(dir, "inbox");
        assertTrue(inbox.mkdirs());

        AtomicInteger lanAttempts = new AtomicInteger();
        ConcurrentHashMap<Long, Boolean> received = new ConcurrentHashMap<>();
        SplitFileTransfer.PathSender internet = new SplitFileTransfer.PathSender() {
            @Override public String name() { return "internet"; }
            @Override public void send(File file, String remoteName, long offset, long length, String sha256)
                    throws Exception {
                byte[] chunk = Files.readAllBytes(file.toPath());
                byte[] slice = Arrays.copyOfRange(chunk, (int) offset, (int) (offset + length));
                RangeAssembly.acceptRange(inbox, remoteName, file.length(), offset, slice, sha256);
                received.put(offset, Boolean.TRUE);
            }
        };
        SplitFileTransfer.PathSender lan = new SplitFileTransfer.PathSender() {
            @Override public String name() { return "lan"; }
            @Override public void send(File file, String remoteName, long offset, long length, String sha256)
                    throws Exception {
                if (lanAttempts.getAndIncrement() == 0) {
                    throw new java.io.IOException("lan half failed");
                }
                byte[] chunk = Files.readAllBytes(file.toPath());
                byte[] slice = Arrays.copyOfRange(chunk, (int) offset, (int) (offset + length));
                RangeAssembly.acceptRange(inbox, remoteName, file.length(), offset, slice, sha256);
                received.put(offset, Boolean.TRUE);
            }
        };

        long sent = SplitFileTransfer.send(source, "source.bin", Arrays.asList(internet, lan));
        org.junit.Assert.assertEquals(data.length, sent);
        File assembled = new File(inbox, "source.bin");
        assertTrue(assembled.isFile());
        assertArrayEquals(data, Files.readAllBytes(assembled.toPath()));
    }

    @Test public void incompleteTransferReportsFailure() throws Exception {
        File dir = Files.createTempDirectory("hive-split-fail").toFile();
        File source = new File(dir, "source.bin");
        Files.write(source.toPath(), new byte[] {1, 2, 3, 4});
        SplitFileTransfer.PathSender dead = new SplitFileTransfer.PathSender() {
            @Override public String name() { return "dead"; }
            @Override public void send(File file, String remoteName, long offset, long length, String sha256)
                    throws Exception {
                throw new java.io.IOException("path down");
            }
        };
        try {
            SplitFileTransfer.send(source, "source.bin", Arrays.asList(dead));
            fail("expected failure");
        } catch (java.io.IOException expected) {
            assertTrue(expected.getMessage().contains("incomplete"));
        }
    }
}
