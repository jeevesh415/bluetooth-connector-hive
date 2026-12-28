package com.jeevesh415.blutoothconnector.protocol;

import org.json.JSONObject;
import org.junit.Test;

import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

public class ReliableCommandClientTest {
    @Test
    public void sequencedSenderMaintainsStrictMonotonicOrderUnderConcurrency() throws Exception {
        Object txLock = new Object();
        AtomicLong seq = new AtomicLong(0);
        List<Long> wireOrder = Collections.synchronizedList(new ArrayList<>());

        try (ReliableCommandClient client = new ReliableCommandClient(
                (version, type, ts, payload) -> {
                    synchronized (txLock) {
                        long s = seq.incrementAndGet();
                        wireOrder.add(s);
                        return s;
                    }
                },
                () -> 3000L)) {
            int threads = 8;
            int perThread = 25;
            ExecutorService pool = Executors.newFixedThreadPool(threads);
            CountDownLatch start = new CountDownLatch(1);
            List<CompletableFuture<Frame>> futures = new ArrayList<>();

            for (int t = 0; t < threads; t++) {
                final int tid = t;
                pool.execute(() -> {
                    try {
                        start.await();
                        for (int i = 0; i < perThread; i++) {
                            client.execute(0L, "device.info", "get",
                                    new JSONObject().put("t", tid).put("i", i));
                        }
                    } catch (Exception e) {
                        throw new RuntimeException(e);
                    }
                });
            }
            start.countDown();
            pool.shutdown();
            assertTrue(pool.awaitTermination(10, TimeUnit.SECONDS));

            // Allow immediate sends to complete before asserting monotonic wire sequence.
            Thread.sleep(150);
            assertTrue(wireOrder.size() >= threads * perThread);
            for (int i = 1; i < wireOrder.size(); i++) {
                assertTrue("Expected strictly increasing sequence at index " + i,
                        wireOrder.get(i) > wireOrder.get(i - 1));
            }
            assertEquals(Long.valueOf(1L), wireOrder.get(0));
            futures.clear();
        }
    }
}
