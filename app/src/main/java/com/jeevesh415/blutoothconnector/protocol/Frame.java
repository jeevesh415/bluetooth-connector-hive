package com.jeevesh415.blutoothconnector.protocol;

import org.json.JSONException;
import org.json.JSONObject;

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;

public final class Frame {
    public final int version;
    public final String type;
    public final long sequence;
    public final long timestampMs;
    public final JSONObject payload;

    public Frame(int version, String type, long sequence, long timestampMs, JSONObject payload) {
        if (type == null || type.isEmpty()) {
            throw new IllegalArgumentException("Frame type is required");
        }
        if (sequence < 0) {
            throw new IllegalArgumentException("Frame sequence must be non-negative");
        }
        this.version = version;
        this.type = type;
        this.sequence = sequence;
        this.timestampMs = timestampMs;
        this.payload = payload == null ? new JSONObject() : payload;
    }

    public JSONObject toJson() throws JSONException {
        JSONObject root = new JSONObject();
        root.put("v", version);
        root.put("type", type);
        root.put("seq", sequence);
        root.put("ts", timestampMs);
        root.put("payload", payload);
        return root;
    }

    public byte[] toBytes() throws JSONException {
        return toJson().toString().getBytes(StandardCharsets.UTF_8);
    }

    public static Frame fromBytes(byte[] bytes) throws JSONException {
        if (bytes == null || bytes.length == 0) {
            throw new JSONException("Empty frame");
        }
        if (bytes.length > Protocol.MAX_FRAME_BYTES) {
            throw new JSONException("Frame exceeds max allowed size");
        }
        String json;
        try {
            json = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes))
                    .toString();
        } catch (CharacterCodingException e) {
            throw new JSONException("Invalid UTF-8 in frame");
        }
        JSONObject root = new JSONObject(json);
        int version = root.getInt("v");
        if (version != Protocol.VERSION) {
            throw new JSONException("Unsupported frame version: " + version);
        }
        String type = root.getString("type");
        long seq = root.getLong("seq");
        long ts = root.getLong("ts");
        if (root.has("payload") && !root.isNull("payload") && !(root.opt("payload") instanceof JSONObject)) {
            throw new JSONException("Frame payload must be a JSON object");
        }
        JSONObject payload = root.optJSONObject("payload");
        return new Frame(version, type, seq, ts, payload);
    }
}
