package com.jeevesh415.blutoothconnector.protocol;

import org.json.JSONObject;

import java.io.IOException;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ArrayBlockingQueue;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.LongSupplier;

public final class ReliableCommandClient implements AutoCloseable {
    public interface Sender {
        void send(Frame frame) throws Exception;
    }

    /** Atomically allocates the next wire sequence number and transmits under the session TX lock. */
    public interface SequencedSender {
        long send(int version, String type, long timestampMs, JSONObject payload) throws Exception;
    }

    private static final long DEFAULT_FINAL_TIMEOUT_MS = 8000;
    private static final long MIN_FINAL_TIMEOUT_MS = 3000;
    private static final long MAX_FINAL_TIMEOUT_MS = 30000;
    private static final long RETRY_BASE_MS = 400;
    private static final int MAX_ATTEMPTS = 4;

    private final Sender sender;
    private final SequencedSender sequencedSender;
    private final LongSupplier timeoutSupplier;
    private final LongSupplier sequenceSupplier;
    private final Map<String, Pending> pending = new ConcurrentHashMap<>();
    private final Object lifecycleLock = new Object();
    private volatile boolean closed;

    // Timer scheduler never performs blocking socket I/O so timeout tasks cannot starve.
    private final ScheduledExecutorService scheduler = Executors.newSingleThreadScheduledExecutor(runnable -> {
        Thread t = new Thread(runnable, "reliable-cmd-timer");
        t.setDaemon(true);
        return t;
    });
    private final ThreadPoolExecutor sendExecutor = new ThreadPoolExecutor(
            1,
            1,
            30L,
            TimeUnit.SECONDS,
            new ArrayBlockingQueue<>(256),
            runnable -> {
                Thread t = new Thread(runnable, "reliable-cmd-io");
                t.setDaemon(true);
                return t;
            },
            new ThreadPoolExecutor.AbortPolicy());

    private static final class Pending {
        final CompletableFuture<Frame> future;
        final String capability;
        final String operation;
        final JSONObject arguments;
        final AtomicInteger attempts = new AtomicInteger(0);
        final AtomicLong lastSequence = new AtomicLong(0);
        final AtomicReference<ScheduledFuture<?>> retryTask = new AtomicReference<>();
        final AtomicReference<ScheduledFuture<?>> timeoutTask = new AtomicReference<>();

        Pending(CompletableFuture<Frame> future, long initialSequence,
                String capability, String operation, JSONObject arguments) {
            this.future = future;
            this.lastSequence.set(initialSequence);
            this.capability = capability;
            this.operation = operation;
            this.arguments = arguments;
        }

        void cancelTasks() {
            ScheduledFuture<?> retry = retryTask.getAndSet(null);
            if (retry != null) retry.cancel(false);
            ScheduledFuture<?> timeout = timeoutTask.getAndSet(null);
            if (timeout != null) timeout.cancel(false);
        }
    }

    public ReliableCommandClient(Sender sender) {
        this(sender, () -> DEFAULT_FINAL_TIMEOUT_MS, null);
    }

    public ReliableCommandClient(Sender sender, LongSupplier timeoutSupplier) {
        this(sender, timeoutSupplier, null);
    }

    public ReliableCommandClient(
            Sender sender,
            LongSupplier timeoutSupplier,
            LongSupplier sequenceSupplier) {
        if (sender == null) throw new IllegalArgumentException("sender");
        this.sender = sender;
        this.sequencedSender = null;
        this.timeoutSupplier = timeoutSupplier == null
                ? () -> DEFAULT_FINAL_TIMEOUT_MS
                : timeoutSupplier;
        this.sequenceSupplier = sequenceSupplier;
    }

    public ReliableCommandClient(
            SequencedSender sequencedSender,
            LongSupplier timeoutSupplier) {
        if (sequencedSender == null) throw new IllegalArgumentException("sequencedSender");
        this.sender = null;
        this.sequencedSender = sequencedSender;
        this.timeoutSupplier = timeoutSupplier == null
                ? () -> DEFAULT_FINAL_TIMEOUT_MS
                : timeoutSupplier;
        this.sequenceSupplier = null;
    }

    public CompletableFuture<Frame> execute(
            long sequence, String capability, String operation, JSONObject arguments) {
        if (capability == null || capability.isEmpty()) {
            return failedFuture(new IllegalArgumentException("Capability is required"));
        }
        if (operation == null || operation.isEmpty()) {
            return failedFuture(new IllegalArgumentException("Operation is required"));
        }

        final JSONObject argsCopy;
        try {
            argsCopy = copyJson(arguments);
        } catch (Exception badJson) {
            return failedFuture(badJson);
        }

        String requestId = UUID.randomUUID().toString();
        CompletableFuture<Frame> future = new CompletableFuture<>();
        Pending state = new Pending(future, Math.max(0L, sequence), capability, operation, argsCopy);

        synchronized (lifecycleLock) {
            if (closed) {
                return failedFuture(new IOException("Command client closed"));
            }
            pending.put(requestId, state);
            try {
                ScheduledFuture<?> timeout = scheduler.schedule(() -> {
                    Pending current = pending.remove(requestId);
                    if (current != null) {
                        current.cancelTasks();
                        current.future.completeExceptionally(
                                new IOException("Command timed out: " + requestId));
                    }
                }, finalTimeoutMs(), TimeUnit.MILLISECONDS);
                state.timeoutTask.set(timeout);
            } catch (RejectedExecutionException closedErr) {
                pending.remove(requestId);
                return failedFuture(new IOException("Command client closed", closedErr));
            }
        }

        future.whenComplete((ok, error) -> {
            Pending current = pending.remove(requestId);
            if (current != null) {
                current.cancelTasks();
            } else {
                state.cancelTasks();
            }
        });

        // Dispatch initial attempt off the caller thread (prevents NetworkOnMainThreadException).
        dispatchSendAttempt(requestId, state, true);
        return future;
    }

    private void dispatchSendAttempt(String requestId, Pending state, boolean firstAttempt) {
        if (closed || state.future.isDone()) return;
        try {
            sendExecutor.execute(() -> sendAttempt(requestId, state, firstAttempt));
        } catch (RejectedExecutionException busy) {
            Pending removed = pending.remove(requestId);
            if (removed != null) removed.cancelTasks();
            state.future.completeExceptionally(new IOException("Command client busy or closed", busy));
        }
    }

    private static CompletableFuture<Frame> failedFuture(Throwable error) {
        CompletableFuture<Frame> failed = new CompletableFuture<>();
        failed.completeExceptionally(error);
        return failed;
    }

    private static JSONObject copyJson(JSONObject src) {
        if (src == null) return new JSONObject();
        try {
            return new JSONObject(src.toString());
        } catch (Exception error) {
            throw new IllegalArgumentException("Could not copy command arguments", error);
        }
    }

    private long nextSequence(Pending state, boolean firstAttempt) {
        if (sequenceSupplier != null) {
            return Math.max(0L, sequenceSupplier.getAsLong());
        }
        return firstAttempt ? state.lastSequence.get() : state.lastSequence.incrementAndGet();
    }

    private long adaptiveTimeoutMs() {
        long adaptive;
        try {
            adaptive = timeoutSupplier.getAsLong();
        } catch (Exception ignored) {
            adaptive = DEFAULT_FINAL_TIMEOUT_MS;
        }
        return Math.max(1000L, Math.min(MAX_FINAL_TIMEOUT_MS, adaptive));
    }

    private long finalTimeoutMs() {
        long adaptive = adaptiveTimeoutMs();
        return Math.max(
                MIN_FINAL_TIMEOUT_MS,
                Math.min(MAX_FINAL_TIMEOUT_MS, adaptive * MAX_ATTEMPTS));
    }

    private void sendAttempt(String requestId, Pending state, boolean firstAttempt) {
        if (closed || state.future.isDone()) return;
        int attempt = state.attempts.incrementAndGet();
        if (attempt > MAX_ATTEMPTS) return;

        try {
            JSONObject payload = new JSONObject();
            payload.put("requestId", requestId);
            payload.put("capability", state.capability);
            payload.put("operation", state.operation);
            payload.put("arguments", state.arguments);

            if (sequencedSender != null) {
                sequencedSender.send(
                        Protocol.VERSION,
                        Protocol.COMMAND,
                        System.currentTimeMillis(),
                        payload);
            } else {
                long seq = nextSequence(state, firstAttempt);
                sender.send(new Frame(
                        Protocol.VERSION,
                        Protocol.COMMAND,
                        seq,
                        System.currentTimeMillis(),
                        payload));
            }
        } catch (Exception e) {
            if (attempt >= MAX_ATTEMPTS) {
                Pending removed = pending.remove(requestId);
                if (removed != null) removed.cancelTasks();
                state.future.completeExceptionally(e);
                return;
            }
        }

        if (attempt < MAX_ATTEMPTS && !closed && !state.future.isDone()) {
            long delayBase = Math.max(
                    RETRY_BASE_MS,
                    Math.min(2000L, adaptiveTimeoutMs() / 4));
            long delay = delayBase * (1L << Math.min(attempt - 1, 2));
            synchronized (lifecycleLock) {
                if (closed || state.future.isDone()) return;
                try {
                    ScheduledFuture<?> retry = scheduler.schedule(
                            () -> dispatchSendAttempt(requestId, state, false),
                            delay,
                            TimeUnit.MILLISECONDS);
                    ScheduledFuture<?> prev = state.retryTask.getAndSet(retry);
                    if (prev != null) prev.cancel(false);
                    if (state.future.isDone()) {
                        retry.cancel(false);
                    }
                } catch (RejectedExecutionException ignored) {
                    // Client closed concurrently.
                }
            }
        }
    }

    public boolean accept(Frame frame) {
        if (frame == null
                || (!Protocol.RESULT.equals(frame.type)
                && !Protocol.ERROR.equals(frame.type))) {
            return false;
        }

        String requestId = frame.payload.optString("requestId", "");
        if (requestId.isEmpty()) return false;

        Pending state = pending.remove(requestId);
        if (state == null) return false;
        state.cancelTasks();
        state.future.complete(frame);
        return true;
    }

    @Override public void close() {
        synchronized (lifecycleLock) {
            if (closed) return;
            closed = true;
            scheduler.shutdownNow();
            sendExecutor.shutdownNow();
        }
        for (Map.Entry<String, Pending> entry : pending.entrySet()) {
            Pending state = pending.remove(entry.getKey());
            if (state != null) {
                state.cancelTasks();
                state.future.completeExceptionally(new IOException("Command client closed"));
            }
        }
    }
}
