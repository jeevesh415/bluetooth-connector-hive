package com.jeevesh415.blutoothconnector.internet;

import android.content.Context;
import android.content.SharedPreferences;

import org.json.JSONArray;
import org.json.JSONObject;

import java.util.ArrayList;
import java.util.List;

/** Persistent one-time pairings used for automatic internet reconnect. */
public final class PairingStore {
    private static final String PREFS = "hive_internet_pairings";
    private static final String KEY = "peers";

    public static final class Peer {
        public final String hiveId;
        public final String name;
        public final byte[] secret;
        public final String lastHost;
        public final int lastPort;
        public final String endpointId;
        public final String kind;
        public final String caps;

        public Peer(String hiveId, String name, byte[] secret, String lastHost, int lastPort) {
            this(hiveId, name, secret, lastHost, lastPort, "", "phone");
        }

        public Peer(String hiveId, String name, byte[] secret, String lastHost, int lastPort, String endpointId) {
            this(hiveId, name, secret, lastHost, lastPort, endpointId, "phone");
        }

        public Peer(String hiveId, String name, byte[] secret, String lastHost, int lastPort,
                    String endpointId, String kind) {
            this.hiveId = hiveId;
            this.name = name;
            this.secret = secret;
            this.lastHost = lastHost;
            this.lastPort = lastPort;
            this.endpointId = endpointId == null ? "" : endpointId;
            this.kind = kind == null || kind.isEmpty() ? "phone" : kind;
            this.caps = "";
        }

        public Peer(String hiveId, String name, byte[] secret, String lastHost, int lastPort,
                    String endpointId, String kind, String caps) {
            this.hiveId = hiveId;
            this.name = name;
            this.secret = secret;
            this.lastHost = lastHost;
            this.lastPort = lastPort;
            this.endpointId = endpointId == null ? "" : endpointId;
            this.kind = kind == null || kind.isEmpty() ? "phone" : kind;
            this.caps = caps == null ? "" : caps;
        }

        public boolean desktop() {
            return "desktop".equals(kind);
        }

        public boolean server() {
            return "server".equals(kind);
        }

        public boolean screen() {
            return caps.contains("screen") || desktop() || "phone".equals(kind) || "tablet".equals(kind);
        }
    }

    private PairingStore() {}

    public static synchronized List<Peer> list(Context context) {
        ArrayList<Peer> out = new ArrayList<>();
        try {
            JSONArray arr = new JSONArray(prefs(context).getString(KEY, "[]"));
            for (int i = 0; i < arr.length(); i++) {
                JSONObject item = arr.optJSONObject(i);
                if (item == null) continue;
                String id = item.optString("id", "");
                String secretHex = item.optString("secret", "");
                if (id.isEmpty() || secretHex.length() != 64) continue;
                out.add(new Peer(
                        id,
                        item.optString("name", id),
                        InternetCrypto.unhex(secretHex),
                        item.optString("host", ""),
                        item.optInt("port", 0),
                        item.optString("endpointId", ""),
                        item.optString("kind", "phone"),
                        item.optString("caps", "")));
            }
        } catch (Exception ignored) {}
        return out;
    }

    public static synchronized void put(Context context, Peer peer) {
        if (context == null || peer == null || peer.hiveId == null || peer.secret == null) return;
        try {
            JSONArray next = new JSONArray();
            boolean replaced = false;
            JSONArray arr = new JSONArray(prefs(context).getString(KEY, "[]"));
            for (int i = 0; i < arr.length(); i++) {
                JSONObject item = arr.optJSONObject(i);
                if (item == null) continue;
                boolean sameId = peer.hiveId.equals(item.optString("id"));
                boolean sameEndpoint = !peer.endpointId.isEmpty()
                        && peer.endpointId.equals(item.optString("endpointId"));
                if (sameId || sameEndpoint) {
                    next.put(toJson(merge(item, peer)));
                    replaced = true;
                } else {
                    next.put(item);
                }
            }
            if (!replaced) next.put(toJson(peer));
            prefs(context).edit().putString(KEY, next.toString()).commit();
        } catch (Exception ignored) {}
    }

    private static Peer merge(JSONObject existing, Peer incoming) throws Exception {
        String endpoint = incoming.endpointId;
        if (endpoint == null || endpoint.isEmpty()) {
            endpoint = existing.optString("endpointId", "");
        }
        String kind = incoming.kind;
        if (kind == null || kind.isEmpty() || "phone".equals(kind)) {
            String previous = existing.optString("kind", "");
            if (!previous.isEmpty()) kind = previous;
        }
        byte[] secret = incoming.secret;
        String existingSecret = existing.optString("secret", "");
        if (existingSecret.length() == 64) {
            secret = InternetCrypto.unhex(existingSecret);
        }
        return new Peer(
                incoming.hiveId,
                incoming.name == null || incoming.name.isEmpty()
                        ? existing.optString("name", incoming.hiveId)
                        : incoming.name,
                secret,
                incoming.lastHost == null || incoming.lastHost.isEmpty()
                        ? existing.optString("host", "")
                        : incoming.lastHost,
                incoming.lastPort > 0 ? incoming.lastPort : existing.optInt("port", 0),
                endpoint,
                kind,
                incoming.caps == null || incoming.caps.isEmpty()
                        ? existing.optString("caps", "")
                        : incoming.caps);
    }

    public static synchronized void remove(Context context, String hiveId) {
        if (context == null || hiveId == null) return;
        try {
            JSONArray next = new JSONArray();
            JSONArray arr = new JSONArray(prefs(context).getString(KEY, "[]"));
            for (int i = 0; i < arr.length(); i++) {
                JSONObject item = arr.optJSONObject(i);
                if (item != null && !hiveId.equals(item.optString("id"))) next.put(item);
            }
            prefs(context).edit().putString(KEY, next.toString()).commit();
        } catch (Exception ignored) {}
    }

    private static JSONObject toJson(Peer peer) throws Exception {
        return new JSONObject()
                .put("id", peer.hiveId)
                .put("name", peer.name)
                .put("secret", InternetCrypto.hex(peer.secret))
                .put("host", peer.lastHost == null ? "" : peer.lastHost)
                .put("port", peer.lastPort)
                .put("endpointId", peer.endpointId)
                .put("kind", peer.kind)
                .put("caps", peer.caps == null ? "" : peer.caps);
    }

    private static SharedPreferences prefs(Context context) {
        return context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }
}
