package com.jeevesh415.blutoothconnector.transport;

import android.content.Context;
import android.net.Network;

import com.jeevesh415.blutoothconnector.coordinator.CoordinatorPolicy;
import com.jeevesh415.blutoothconnector.coordinator.CoordinatorTypes;
import com.jeevesh415.blutoothconnector.coordinator.HeuristicCoordinatorPolicy;
import com.jeevesh415.blutoothconnector.coordinator.HiveTelemetryHub;
import com.jeevesh415.blutoothconnector.coordinator.TelemetryRecorder;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.File;
import java.io.RandomAccessFile;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.nio.ByteBuffer;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletionService;
import java.util.concurrent.ExecutorCompletionService;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;

public final class MultipathFileTransfer {
    private static final int MAGIC = 0x42434C32;
    private static final int VERSION = 3;
    private static final int MAX_NAME = 512;
    private static final int MAX_ID = 64;
    private static final int CHUNK = 1024 * 1024;
    private static final int MAX_CHUNKS = 1_000_000;
    private static final int MAX_ENDPOINTS = 32;
    private static final int MAX_WORKERS = 8;
    private static final long MAX_TRANSFER_BYTES = 8L * 1024L * 1024L * 1024L;

    private static final class Candidate {
        final BulkEndpointInfo endpoint;
        final Network network;
        final String interfaceName;
        final String pathId;

        Candidate(
                BulkEndpointInfo endpoint,
                Network network,
                String interfaceName,
                String pathId) {
            this.endpoint = endpoint;
            this.network = network;
            this.interfaceName = interfaceName == null ? "" : interfaceName;
            this.pathId = pathId;
        }
    }

    private static final class ChunkTransferResult {
        final Candidate candidate;
        final long bytes;

        ChunkTransferResult(
                Candidate candidate,
                long bytes) {
            this.candidate = candidate;
            this.bytes = bytes;
        }
    }

    private static final class ChunkOutcome {
        final Candidate candidate;
        final long bytes;
        final long durationNanos;
        final Exception error;

        ChunkOutcome(
                Candidate candidate,
                long bytes,
                long durationNanos,
                Exception error) {
            this.candidate = candidate;
            this.bytes = bytes;
            this.durationNanos = durationNanos;
            this.error = error;
        }
    }

    private MultipathFileTransfer() {}

    public static long send(
            File file,
            List<BulkEndpointInfo> endpoints,
            int maxAttempts) throws Exception {
        return send(null, file, endpoints, maxAttempts);
    }

    public static long send(
            Context context,
            File file,
            List<BulkEndpointInfo> endpoints,
            int maxAttempts) throws Exception {
        return send(context, file, endpoints, maxAttempts, null, null, null, null, null);
    }

    public static long send(
            Context context,
            File file,
            List<BulkEndpointInfo> endpoints,
            int maxAttempts,
            SpectralPathScheduler persistentScheduler,
            CoordinatorPolicy policy,
            HiveTelemetryHub telemetryHub,
            TelemetryRecorder recorder,
            String peerAddress) throws Exception {
        if (!file.isFile()) {
            throw new IllegalArgumentException(
                    "Not a file: " + file);
        }
        if (file.length() == 0) {
            throw new IllegalArgumentException(
                    "Empty files are not supported");
        }
        if (file.length() > MAX_TRANSFER_BYTES) {
            throw new IllegalArgumentException(
                    "File exceeds multipath transfer size limit");
        }
        if (endpoints == null || endpoints.isEmpty()) {
            throw new IllegalArgumentException("No paths");
        }
        if (endpoints.size() > MAX_ENDPOINTS) {
            throw new IllegalArgumentException(
                    "Too many bulk endpoints: maximum is " + MAX_ENDPOINTS);
        }
        if (maxAttempts < 1) {
            throw new IllegalArgumentException("maxAttempts");
        }

        final long initialFileSize = file.length();
        final long initialLastModified = file.lastModified();
        byte[] hash = BulkTransferProtocol.sha256(file);
        if (file.length() != initialFileSize || file.lastModified() != initialLastModified) {
            throw new java.io.IOException("Source file changed during hashing");
        }
        String transferId = UUID.randomUUID().toString();
        long countLong = (initialFileSize + CHUNK - 1L) / CHUNK;

        if (countLong > MAX_CHUNKS) {
            throw new IllegalArgumentException(
                    "File exceeds multipath transfer limit");
        }

        int chunkCount = (int) countLong;
        NetworkPathCatalog catalog =
                context == null
                        ? null
                        : new NetworkPathCatalog(context);
        List<NetworkPathCatalog.Path> localPaths =
                catalog == null
                        ? Collections.emptyList()
                        : catalog.snapshot();

        List<Candidate> candidates =
                new ArrayList<>();

        for (BulkEndpointInfo advertisedEndpoint : endpoints) {
            if (advertisedEndpoint == null
                    || advertisedEndpoint.port < 1
                    || advertisedEndpoint.port > 65535
                    || advertisedEndpoint.tokenBase64 == null
                    || advertisedEndpoint.tokenBase64.isEmpty()) {
                continue;
            }

            String safeHost = normalizeLocalEndpointHost(
                    advertisedEndpoint.host, context == null);
            if (safeHost == null) continue;
            BulkEndpointInfo endpoint =
                    safeHost.equals(advertisedEndpoint.host)
                            ? advertisedEndpoint
                            : new BulkEndpointInfo(
                                    safeHost,
                                    advertisedEndpoint.port,
                                    advertisedEndpoint.tokenBase64,
                                    advertisedEndpoint.transport,
                                    advertisedEndpoint.psm);

            boolean matchedNetwork = false;

            for (NetworkPathCatalog.Path path : localPaths) {
                if (!endpoint.transport.equals(path.kind)) continue;
                if (!path.canRouteTo(endpoint.host)) continue;

                String pathId = endpoint.transport
                        + ":" + endpoint.host
                        + ":" + endpoint.port
                        + "@" + path.id;

                candidates.add(new Candidate(endpoint, path.network, path.interfaceName, pathId));
                matchedNetwork = true;
            }

            boolean requiresBoundNetwork = "wifi-direct".equals(endpoint.transport)
                    || "wifi-aware".equals(endpoint.transport);
            if (!matchedNetwork && !requiresBoundNetwork) {
                String pathId = endpoint.transport
                        + ":" + endpoint.host
                        + ":" + endpoint.port
                        + "@unbound";
                candidates.add(new Candidate(endpoint, null, "", pathId));
            }
        }

        List<Candidate> unique = new ArrayList<>();
        Set<String> seenPathIds = new HashSet<>();
        for (Candidate candidate : candidates) {
            if (seenPathIds.add(candidate.pathId)) {
                unique.add(candidate);
            }
        }
        candidates = unique;

        if (candidates.isEmpty()) {
            throw new IllegalArgumentException("No usable TCP paths");
        }

        SpectralPathScheduler scheduler = persistentScheduler != null
                ? persistentScheduler
                : new SpectralPathScheduler();
        for (Candidate candidate : candidates) {
            scheduler.path(candidate.pathId, candidate.endpoint.transport);
            if (telemetryHub != null) {
                telemetryHub.markLinkUp(
                        peerAddress,
                        CoordinatorTypes.LinkSlot.fromTransport(candidate.endpoint.transport),
                        true);
            }
        }

        double windowScale = 1.0;
        if (telemetryHub != null) {
            CoordinatorPolicy activePolicy = policy != null
                    ? policy
                    : new HeuristicCoordinatorPolicy(scheduler);
            telemetryHub.setBulkBacklogNorm(Math.min(1.0f, chunkCount / 16.0f));
            CoordinatorTypes.TelemetrySnapshot snap = telemetryHub.snapshot(peerAddress);
            CoordinatorTypes.CoordinatorAction act = activePolicy.decide(snap);
            windowScale = act.windowMultiplier;
            if (recorder != null) {
                recorder.record(snap, act, activePolicy.name());
            }
        }

        int bdpWorkers = 1;
        for (Candidate candidate : candidates) {
            int rec = scheduler.path(candidate.pathId, candidate.endpoint.transport)
                    .recommendedWindow(CHUNK, 1, MAX_WORKERS);
            bdpWorkers = Math.max(bdpWorkers, rec);
        }
        int baseWorkers = Math.max(candidates.size() * 2, bdpWorkers);
        int scaledWorkers = (int) Math.max(1, Math.round(baseWorkers * windowScale));
        int workers = Math.min(
                MAX_WORKERS,
                Math.min(scaledWorkers, Math.max(1, chunkCount)));

        ExecutorService pool = Executors.newFixedThreadPool(workers);
        CompletionService<ChunkOutcome> completion = new ExecutorCompletionService<>(pool);

        int nextChunk = 0;
        int inFlight = 0;
        long total = 0;

        try (RandomAccessFile sharedSource = new RandomAccessFile(file, "r");
             FileChannel sharedChannel = sharedSource.getChannel()) {
            while (nextChunk < chunkCount
                    && inFlight < workers) {
                submitChunk(
                        completion,
                        scheduler,
                        candidates,
                        file,
                        sharedChannel,
                        initialFileSize,
                        initialLastModified,
                        transferId,
                        hash,
                        nextChunk++,
                        chunkCount,
                        maxAttempts);
                inFlight++;
            }

            while (inFlight > 0) {
                ChunkOutcome outcome =
                        completion.take().get();
                inFlight--;

                SpectralPathScheduler.Path path =
                        scheduler.path(
                                outcome.candidate.pathId,
                                outcome.candidate.endpoint.transport);
                CoordinatorTypes.LinkSlot slot =
                        CoordinatorTypes.LinkSlot.fromTransport(outcome.candidate.endpoint.transport);

                if (outcome.error != null) {
                    path.observeFailure();
                    if (telemetryHub != null) telemetryHub.observeFailure(peerAddress, slot);
                    throw outcome.error;
                }

                double seconds =
                        Math.max(
                                1e-6,
                                outcome.durationNanos / 1e9);
                double bps = outcome.bytes / seconds;
                double chunkMs = outcome.durationNanos / 1e6;

                path.observe(bps, chunkMs);
                if (telemetryHub != null) {
                    telemetryHub.observeThroughput(peerAddress, slot, bps);
                    telemetryHub.observeRtt(peerAddress, slot, chunkMs, -1.0);
                }
                total += outcome.bytes;

                if (nextChunk < chunkCount) {
                    submitChunk(
                            completion,
                            scheduler,
                            candidates,
                            file,
                            sharedChannel,
                            initialFileSize,
                            initialLastModified,
                            transferId,
                            hash,
                            nextChunk++,
                            chunkCount,
                            maxAttempts);
                    inFlight++;
                }
            }

            if (file.length() != initialFileSize || file.lastModified() != initialLastModified) {
                throw new java.io.IOException("Source file changed during multipath transfer");
            }
            if (total != initialFileSize) {
                throw new java.io.IOException(
                        "Multipath byte count mismatch: "
                                + total + "/"
                                + initialFileSize);
            }

            return total;
        } finally {
            if (telemetryHub != null) telemetryHub.setBulkBacklogNorm(0.0f);
            pool.shutdownNow();
        }
    }

    static String normalizeLocalEndpointHost(
            String host, boolean allowLoopback) {
        if (host == null || host.isEmpty() || !host.equals(host.trim())) {
            return null;
        }

        try {
            if (host.indexOf(':') >= 0) {
                String addressPart = host;
                int scope = host.indexOf('%');
                if (scope >= 0) {
                    String zone = host.substring(scope + 1);
                    if (zone.isEmpty()
                            || !zone.matches("[A-Za-z0-9_.-]{1,64}")) {
                        return null;
                    }
                    addressPart = host.substring(0, scope);
                }
                if (!addressPart.contains(":")
                        || !addressPart.matches("(?i)[0-9a-f:.]+")) {
                    return null;
                }
                InetAddress parsed = InetAddress.getByName(addressPart);
                if (!(parsed instanceof Inet6Address)) return null;

                byte[] raw = parsed.getAddress();
                boolean uniqueLocal = (raw[0] & 0xfe) == 0xfc;
                if ((allowLoopback && parsed.isLoopbackAddress())
                        || parsed.isLinkLocalAddress()
                        || parsed.isSiteLocalAddress()
                        || uniqueLocal) {
                    // The peer's interface scope is not meaningful on this phone.
                    return parsed.getHostAddress();
                }
                return null;
            }

            if (!host.matches("[0-9]{1,3}(\\.[0-9]{1,3}){3}")) {
                return null; // no hostnames, shorthand IPv4, or numeric tricks
            }
            String[] octets = host.split("\\.");
            byte[] raw = new byte[4];
            for (int i = 0; i < octets.length; i++) {
                int value = Integer.parseInt(octets[i]);
                if (value < 0 || value > 255) return null;
                raw[i] = (byte) value;
            }
            InetAddress parsed = InetAddress.getByAddress(raw);
            boolean sharedAddressSpace = (raw[0] & 0xff) == 100
                    && (raw[1] & 0xff) >= 64
                    && (raw[1] & 0xff) <= 127;
            if ((allowLoopback && parsed.isLoopbackAddress())
                    || parsed.isLinkLocalAddress()
                    || parsed.isSiteLocalAddress()
                    || sharedAddressSpace) {
                return parsed.getHostAddress();
            }
            return null;
        } catch (Exception invalidAddress) {
            return null;
        }
    }

    private static void submitChunk(
            CompletionService<ChunkOutcome> completion,
            SpectralPathScheduler scheduler,
            List<Candidate> candidates,
            File file,
            FileChannel sharedChannel,
            long initialFileSize,
            long initialLastModified,
            String transferId,
            byte[] hash,
            int index,
            int chunkCount,
            int maxAttempts) {
        completion.submit(() -> {
            Candidate candidate =
                    chooseCandidate(
                            scheduler,
                            candidates,
                            index);
            long offset =
                    (long) index * CHUNK;
            long length =
                    Math.min(
                            CHUNK,
                            initialFileSize - offset);
            long started =
                    System.nanoTime();

            try {
                ChunkTransferResult sent =
                        sendChunk(
                                file,
                                sharedChannel,
                                initialFileSize,
                                initialLastModified,
                                candidate,
                                scheduler,
                                candidates,
                                transferId,
                                hash,
                                index,
                                chunkCount,
                                offset,
                                length,
                                maxAttempts);

                return new ChunkOutcome(
                        sent.candidate,
                        sent.bytes,
                        System.nanoTime() - started,
                        null);
            } catch (Exception error) {
                return new ChunkOutcome(
                        candidate,
                        0,
                        System.nanoTime() - started,
                        error);
            }
        });
    }

    private static Candidate chooseCandidate(
            SpectralPathScheduler scheduler,
            List<Candidate> candidates,
            int chunk) {
        List<SpectralPathScheduler.Allocation>
                allocations = scheduler.allocate();

        if (allocations.isEmpty()) {
            return candidates.get(
                    chunk % candidates.size());
        }

        double target =
                (chunk * 0.6180339887498949) % 1.0;
        double cumulative = 0.0;
        String selected =
                allocations.get(
                        allocations.size() - 1)
                        .pathId;

        for (SpectralPathScheduler.Allocation allocation
                : allocations) {
            cumulative += allocation.fraction;
            if (target <= cumulative) {
                selected = allocation.pathId;
                break;
            }
        }

        for (Candidate candidate : candidates) {
            if (candidate.pathId.equals(selected)) {
                return candidate;
            }
        }

        return candidates.get(
                chunk % candidates.size());
    }

    private static ChunkTransferResult sendChunk(
            File file,
            FileChannel sharedChannel,
            long initialFileSize,
            long initialLastModified,
            Candidate initialCandidate,
            SpectralPathScheduler scheduler,
            List<Candidate> candidates,
            String transferId,
            byte[] hash,
            int chunkIndex,
            int chunkCount,
            long offset,
            long length,
            int maxAttempts) throws Exception {
        Exception last = null;
        Candidate candidate = initialCandidate;
        Set<String> failedPaths = new HashSet<>();

        // Read the chunk once before retrying so a concurrent same-size source edit can never
        // cause AES-GCM (key, deterministicIv) reuse with two different plaintexts.
        byte[] plaintext = readChunkOnce(
                file, sharedChannel, initialFileSize, initialLastModified, offset, length);
        try {
            for (int attempt = 1;
                    attempt <= maxAttempts;
                    attempt++) {
                try {
                    long sent =
                            sendChunkOnce(
                                    file,
                                    initialFileSize,
                                    plaintext,
                                    candidate,
                                    transferId,
                                    hash,
                                    chunkIndex,
                                    chunkCount,
                                    offset,
                                    length);

                    return new ChunkTransferResult(
                            candidate, sent);
                } catch (Exception error) {
                    last = error;
                    failedPaths.add(candidate.pathId);

                    if (attempt == maxAttempts) {
                        break;
                    }
                    scheduler.path(
                            candidate.pathId,
                            candidate.endpoint.transport)
                            .observeFailure();

                    candidate = chooseAlternative(
                            scheduler,
                            candidates,
                            failedPaths,
                            chunkIndex,
                            attempt);

                    try {
                        Thread.sleep(
                                Math.min(
                                        2000L,
                                        100L * attempt * attempt));
                    } catch (InterruptedException interrupted) {
                        Thread.currentThread().interrupt();
                        throw interrupted;
                    }
                }
            }
        } finally {
            java.util.Arrays.fill(plaintext, (byte) 0);
        }

        throw last == null
                ? new java.io.IOException(
                        "Chunk transfer failed")
                : last;
    }

    private static byte[] readChunkOnce(
            File file,
            FileChannel sharedChannel,
            long initialFileSize,
            long initialLastModified,
            long offset,
            long length) throws Exception {
        if (file.length() != initialFileSize || file.lastModified() != initialLastModified) {
            throw new java.io.IOException("Source file changed before chunk read");
        }
        byte[] plaintext = new byte[(int) length];
        ByteBuffer buffer = ByteBuffer.wrap(plaintext);
        long position = offset;
        while (buffer.hasRemaining()) {
            int n = sharedChannel.read(buffer, position);
            if (n < 0) {
                java.util.Arrays.fill(plaintext, (byte) 0);
                throw new EOFException("Unexpected file EOF");
            }
            if (n == 0) continue;
            position += n;
        }
        if (file.length() != initialFileSize || file.lastModified() != initialLastModified) {
            java.util.Arrays.fill(plaintext, (byte) 0);
            throw new java.io.IOException("Source file changed during chunk read");
        }
        return plaintext;
    }

    private static Candidate chooseAlternative(
            SpectralPathScheduler scheduler,
            List<Candidate> candidates,
            Set<String> failedPaths,
            int chunk,
            int attempt) {
        if (failedPaths.size()
                >= candidates.size()) {
            failedPaths.clear();
            return chooseCandidate(
                    scheduler,
                    candidates,
                    chunk + attempt * 7919);
        }

        List<SpectralPathScheduler.Allocation>
                allocations =
                scheduler.allocate();

        if (!allocations.isEmpty()) {
            double total = 0;

            for (SpectralPathScheduler.Allocation allocation
                    : allocations) {
                if (!failedPaths.contains(
                        allocation.pathId)) {
                    total += allocation.fraction;
                }
            }

            if (total > 0) {
                double target =
                        ((chunk + attempt * 0.5)
                                * 0.6180339887498949)
                                % 1.0;
                double cumulative = 0;

                for (SpectralPathScheduler.Allocation allocation
                        : allocations) {
                    if (failedPaths.contains(
                            allocation.pathId)) {
                        continue;
                    }

                    cumulative +=
                            allocation.fraction / total;

                    if (target <= cumulative) {
                        for (Candidate candidate
                                : candidates) {
                            if (candidate.pathId.equals(
                                    allocation.pathId)) {
                                return candidate;
                            }
                        }
                    }
                }
            }
        }

        for (Candidate candidate : candidates) {
            if (!failedPaths.contains(
                    candidate.pathId)) {
                return candidate;
            }
        }

        return candidates.get(
                chunk % candidates.size());
    }

    private static String scopedConnectHost(Candidate candidate) {
        String host = candidate.endpoint.host;
        if (host != null && host.indexOf(':') >= 0 && host.indexOf('%') < 0
                && !candidate.interfaceName.isEmpty()) {
            try {
                InetAddress addr = InetAddress.getByName(host);
                if (addr instanceof Inet6Address && addr.isLinkLocalAddress()) {
                    return host + "%" + candidate.interfaceName;
                }
            } catch (Exception ignored) {}
        }
        return host;
    }

    private static long sendChunkOnce(
            File file,
            long initialFileSize,
            byte[] plaintext,
            Candidate candidate,
            String transferId,
            byte[] hash,
            int chunkIndex,
            int chunkCount,
            long offset,
            long length) throws Exception {
        byte[] token =
                BulkTransferProtocol.decodeToken(
                        candidate.endpoint.tokenBase64);

        try {
            if (token.length != MultipathCrypto.TOKEN_BYTES) {
                throw new java.io.IOException("Invalid endpoint token");
            }

            byte[] iv = MultipathCrypto.deterministicIv(transferId, chunkIndex);
            byte[] aad = MultipathCrypto.descriptor(
                    transferId,
                    initialFileSize,
                    offset,
                    length,
                    hash,
                    chunkIndex,
                    chunkCount,
                    file.getName(),
                    iv);
            byte[] authorizationTag = MultipathCrypto.authorizationTag(
                    token,
                    transferId,
                    initialFileSize,
                    offset,
                    length,
                    hash,
                    chunkIndex,
                    chunkCount,
                    file.getName(),
                    iv);

            Socket socket = candidate.network == null
                    ? new Socket()
                    : candidate.network.getSocketFactory().createSocket();

            try (Socket closeable = socket) {
                closeable.setTcpNoDelay(true);
                closeable.setKeepAlive(true);
                closeable.setSoTimeout(15_000);
                closeable.setSendBufferSize(4 * 1024 * 1024);
                closeable.setReceiveBufferSize(4 * 1024 * 1024);

                closeable.connect(
                        new InetSocketAddress(
                                scopedConnectHost(candidate),
                                candidate.endpoint.port),
                        5000);

                DataOutputStream out = new DataOutputStream(
                        new java.io.BufferedOutputStream(closeable.getOutputStream(), 64 * 1024));
                DataInputStream in = new DataInputStream(closeable.getInputStream());

                writeRequest(
                        out,
                        authorizationTag,
                        transferId,
                        initialFileSize,
                        offset,
                        length,
                        hash,
                        file.getName(),
                        chunkIndex,
                        chunkCount,
                        iv);

                byte[] ciphertext = MultipathCrypto.encrypt(
                        token,
                        transferId,
                        chunkIndex,
                        plaintext,
                        aad,
                        iv);
                try {
                    out.writeInt(ciphertext.length);
                    out.write(ciphertext);
                    out.flush();
                } finally {
                    java.util.Arrays.fill(ciphertext, (byte) 0);
                }

                int responseMagic = in.readInt();
                int version = in.readInt();
                int status = in.readInt();
                long acknowledged = in.readLong();

                if (responseMagic != 0x4241434B
                        || version != VERSION
                        || status != 0
                        || acknowledged != length) {
                    throw new java.io.IOException(
                            "Chunk rejected: status=" + status + " ack=" + acknowledged);
                }

                return length;
            }
        } finally {
            java.util.Arrays.fill(token, (byte) 0);
        }
    }

    private static void writeRequest(
            DataOutputStream out,
            byte[] authorizationTag,
            String transferId,
            long fileSize,
            long offset,
            long length,
            byte[] hash,
            String name,
            int chunkIndex,
            int chunkCount,
            byte[] iv) throws Exception {
        byte[] id =
                transferId.getBytes(
                        StandardCharsets.UTF_8);
        byte[] filename =
                name.getBytes(
                        StandardCharsets.UTF_8);

        if (authorizationTag.length
                    != MultipathCrypto.HASH_BYTES
                || hash.length
                    != MultipathCrypto.HASH_BYTES
                || iv.length
                    != MultipathCrypto.GCM_IV_BYTES
                || id.length == 0
                || id.length > MAX_ID
                || filename.length == 0
                || filename.length > MAX_NAME
                || fileSize < 1
                || offset < 0
                || length <= 0
                || length > CHUNK
                || offset > fileSize - length
                || chunkIndex < 0
                || chunkIndex >= chunkCount
                || chunkCount > MAX_CHUNKS) {
            throw new java.io.IOException(
                    "Invalid chunk request");
        }

        out.writeInt(MAGIC);
        out.writeInt(VERSION);
        out.writeInt(
                authorizationTag.length);
        out.write(
                authorizationTag);
        out.writeInt(id.length);
        out.write(id);
        out.writeLong(fileSize);
        out.writeLong(offset);
        out.writeLong(length);
        out.writeInt(chunkIndex);
        out.writeInt(chunkCount);
        out.write(hash);
        out.writeInt(filename.length);
        out.write(filename);
        out.write(iv);
        out.flush();
    }
}
