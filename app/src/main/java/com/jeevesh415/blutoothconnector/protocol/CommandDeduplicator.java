package com.jeevesh415.blutoothconnector.protocol;

import org.json.JSONException;
import org.json.JSONObject;

import java.util.LinkedHashMap;

public final class CommandDeduplicator {
    private static final int MAX_ENTRIES = 256;
    private static final long TTL_NS = 5L * 60L * 1_000_000_000L;

    private final LinkedHashMap<String, Entry> cache =
            new LinkedHashMap<>(MAX_ENTRIES, 0.75f, true);

    private static final class Entry {
        final Frame result;
        final long storedAtNs;

        Entry(Frame result) {
            this.result = result;
            this.storedAtNs = System.nanoTime();
        }
    }

    public synchronized Frame get(String requestId) {
        if (requestId == null || requestId.isEmpty()) return null;
        purge();
        Entry entry = cache.get(requestId);
        return entry == null ? null : copyFrame(entry.result);
    }

    public synchronized void put(String requestId, Frame result) {
        if (requestId == null || requestId.isEmpty() || result == null) return;
        purge();
        cache.put(requestId, new Entry(copyFrame(result)));
        while (cache.size() > MAX_ENTRIES) {
            String first = cache.keySet().iterator().next();
            cache.remove(first);
        }
    }

    private void purge() {
        long now = System.nanoTime();
        cache.entrySet().removeIf(e -> now - e.getValue().storedAtNs > TTL_NS);
    }

    private static Frame copyFrame(Frame src) {
        JSONObject payloadCopy;
        try {
            payloadCopy = new JSONObject(src.payload.toString());
        } catch (JSONException ignored) {
            payloadCopy = src.payload;
        }
        return new Frame(src.version, src.type, src.sequence, src.timestampMs, payloadCopy);
    }
}
