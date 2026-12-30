package com.jeevesh415.blutoothconnector.transport;

import java.io.File;
import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Adaptive split sender. Workers pull the next unfinished chunk, so a slow
 * path does not hold the transfer. A failed chunk is retried on a surviving
 * path. Success is reported only after every chunk is acknowledged.
 */
public final class SplitFileTransfer {
    public static final long CHUNK_BYTES = 1024L * 1024L;

    public interface PathSender {
        String name();
        void send(File file, String remoteName, long offset, long length, String sha256) throws Exception;
    }

    private SplitFileTransfer() {}

    public static long send(File file, String remoteName, List<PathSender> paths) throws Exception {
        if (file == null || !file.isFile() || file.length() <= 0L) {
            throw new IOException("File is missing or empty");
        }
        if (paths == null || paths.isEmpty()) {
            throw new IOException("No transfer path available");
        }
        String sha256 = RangeAssembly.sha256Hex(file);
        String safeName = RangeAssembly.sanitize(remoteName == null ? file.getName() : remoteName);
        ConcurrentLinkedQueue<long[]> pending = new ConcurrentLinkedQueue<>();
        long size = file.length();
        for (long offset = 0; offset < size; offset += CHUNK_BYTES) {
            pending.add(new long[] {offset, Math.min(CHUNK_BYTES, size - offset)});
        }
        AtomicInteger remaining = new AtomicInteger(pending.size());
        AtomicBoolean[] alive = new AtomicBoolean[paths.size()];
        for (int i = 0; i < alive.length; i++) alive[i] = new AtomicBoolean(true);
        AtomicReference<Exception> lastError = new AtomicReference<>();
        List<Thread> workers = new ArrayList<>();
        for (int i = 0; i < paths.size(); i++) {
            final int index = i;
            Thread worker = new Thread(() -> {
                PathSender path = paths.get(index);
                while (remaining.get() > 0 && alive[index].get()) {
                    long[] chunk = pending.poll();
                    if (chunk == null) {
                        try { Thread.sleep(15); } catch (InterruptedException e) { return; }
                        continue;
                    }
                    try {
                        path.send(file, safeName, chunk[0], chunk[1], sha256);
                        remaining.decrementAndGet();
                    } catch (Exception error) {
                        lastError.set(error);
                        alive[index].set(false);
                        pending.add(chunk);
                    }
                }
            }, "hive-split-" + paths.get(i).name());
            worker.start();
            workers.add(worker);
        }
        for (Thread worker : workers) worker.join();
        if (remaining.get() > 0) {
            Exception error = lastError.get();
            throw new IOException(
                    "Split transfer incomplete: " + remaining.get() + " chunks missing",
                    error);
        }
        return size;
    }
}
