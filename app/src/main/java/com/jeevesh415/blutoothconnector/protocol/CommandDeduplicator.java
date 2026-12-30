package com.jeevesh415.blutoothconnector.protocol;

import org.json.JSONException;
import org.json.JSONObject;

import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;

public final class CommandDeduplicator {
    private static final int MAX_PEERS = 32;
    private static final int MAX_ENTRIES_PER_PEER = 64;
    private static final long TTL_NS = 5L * 60L * 1_000_000_000L;

    // Partition cache per peer scope so one noisy peer cannot evict another peer's retry entries.
    private final LinkedHashMap<String, LinkedHashMap<String, Entry>> peerCaches =
            new LinkedHashMap<>(MAX_PEERS, 0.75f, true);

    private static final class Entry {
        final Frame result;
        final long storedAtNs;

        Entry(Frame result) {
            this.result = result;
            this.storedAtNs = System.nanoTime();
        }
    }

    public synchronized Frame get(String requestId) {
        return get("default", requestId);
    }

    public synchronized Frame get(String scope, String requestId) {
        if (requestId == null || requestId.isEmpty()) return null;
        String safeScope = (scope == null || scope.isEmpty()) ? "default" : scope;
        LinkedHashMap<String, Entry> cache = peerCaches.get(safeScope);
        if (cache == null) return null;
        purge(cache);
        if (cache.isEmpty()) {
            peerCaches.remove(safeScope);
            return null;
        }
        Entry entry = cache.get(requestId);
        return entry == null ? null : copyFrame(entry.result);
    }

    public synchronized void put(String requestId, Frame result) {
        put("default", requestId, result);
    }

    public synchronized void put(String scope, String requestId, Frame result) {
        if (requestId == null || requestId.isEmpty() || result == null) return;
        String safeScope = (scope == null || scope.isEmpty()) ? "default" : scope;
        LinkedHashMap<String, Entry> cache = peerCaches.get(safeScope);
        if (cache == null) {
            cache = new LinkedHashMap<>(MAX_ENTRIES_PER_PEER, 0.75f, true);
            peerCaches.put(safeScope, cache);
            while (peerCaches.size() > MAX_PEERS) {
                Iterator<String> it = peerCaches.keySet().iterator();
                if (!it.hasNext()) break;
                it.next();
                it.remove();
            }
        }
        purge(cache);
        cache.put(requestId, new Entry(copyFrame(result)));
        while (cache.size() > MAX_ENTRIES_PER_PEER) {
            Iterator<String> it = cache.keySet().iterator();
            if (!it.hasNext()) break;
            it.next();
            it.remove();
        }
    }

    public synchronized void clearScope(String scope) {
        if (scope != null) {
            peerCaches.remove(scope);
        }
    }

    private void purge(LinkedHashMap<String, Entry> cache) {
        long now = System.nanoTime();
        cache.entrySet().removeIf(e -> now - e.getValue().storedAtNs > TTL_NS);
    }

    private static Frame copyFrame(Frame src) {
        JSONObject payloadCopy;
        try {
            payloadCopy = new JSONObject(src.payload.toString());
        } catch (JSONException error) {
            throw new IllegalStateException("Could not clone cached frame payload", error);
        }
        return new Frame(src.version, src.type, src.sequence, src.timestampMs, payloadCopy);
    }
}
