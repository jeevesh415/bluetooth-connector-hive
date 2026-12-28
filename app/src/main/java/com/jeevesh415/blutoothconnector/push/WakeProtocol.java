package com.jeevesh415.blutoothconnector.push;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.InetAddress;
import java.net.URI;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * Pure-Java UnifiedPush knock protocol (zero Android/org.json dependency).
 *
 * Only a tiny authenticated wake ping ("knock") traverses the UnifiedPush relay
 * (e.g. ntfy or NextPush). All control commands, video, audio, sensors, and files
 * travel directly between Phone A and Phone B once Phone B wakes.
 */
public final class WakeProtocol {
    public static final int VERSION = 1;
    public static final int MAX_MESSAGE_BYTES = 4096;
    public static final int MAX_ENDPOINT_CHARS = 1000;
    public static final int SECRET_BYTES = 32;
    public static final int NONCE_BYTES = 12;
    public static final long MAX_CLOCK_SKEW_MS = 120_000L;
    public static final int MAX_INVITE_CHARS = 2048;

    private static final String HMAC_ALG = "HmacSHA256";
    private static final SecureRandom RNG = new SecureRandom();

    private WakeProtocol() {}

    public static final class WakeInvite {
        public final int version;
        public final String deviceId;
        public final String endpoint;
        public final String secretBase64Url;
        public final String host;
        public final int port;

        public WakeInvite(
                int version,
                String deviceId,
                String endpoint,
                String secretBase64Url,
                String host,
                int port) {
            this.version = version;
            this.deviceId = deviceId;
            this.endpoint = endpoint;
            this.secretBase64Url = secretBase64Url;
            this.host = host == null ? "" : host;
            this.port = port;
        }
    }

    public static final class KnockPayload {
        public final int version;
        public final String op;
        public final String fromId;
        public final String host;
        public final int port;
        public final String media;
        public final long timestampMs;
        public final String nonce;

        public KnockPayload(
                int version,
                String op,
                String fromId,
                String host,
                int port,
                String media,
                long timestampMs,
                String nonce) {
            this.version = version;
            this.op = op;
            this.fromId = fromId;
            this.host = host;
            this.port = port;
            this.media = media;
            this.timestampMs = timestampMs;
            this.nonce = nonce;
        }
    }

    public static final class ReplayCache {
        private final Map<String, Long> seen;

        public ReplayCache(int maxEntries) {
            final int cap = Math.max(16, maxEntries);
            this.seen = Collections.synchronizedMap(
                    new LinkedHashMap<String, Long>(cap, 0.75f, true) {
                        @Override protected boolean removeEldestEntry(Map.Entry<String, Long> eldest) {
                            return size() > cap;
                        }
                    });
        }

        /** Returns true when nonce is fresh and recorded; false if already seen. */
        public boolean accept(String nonce, long timestampMs) {
            if (nonce == null || nonce.isEmpty()) return false;
            synchronized (seen) {
                if (seen.containsKey(nonce)) return false;
                seen.put(nonce, timestampMs);
                return true;
            }
        }
    }

    public static final class SendResult {
        public final int httpStatus;
        public final String message;

        public SendResult(int httpStatus, String message) {
            this.httpStatus = httpStatus;
            this.message = message;
        }

        public boolean isOk() {
            return httpStatus >= 200 && httpStatus < 300;
        }
    }

    public static String generateSecretBase64Url() {
        byte[] secret = new byte[SECRET_BYTES];
        RNG.nextBytes(secret);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(secret);
    }

    public static String generateNonceBase64Url() {
        byte[] nonce = new byte[NONCE_BYTES];
        RNG.nextBytes(nonce);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(nonce);
    }

    public static byte[] decodeSecret(String base64Url) {
        if (base64Url == null || base64Url.isEmpty() || base64Url.length() > 128) {
            throw new IllegalArgumentException("Invalid wake secret");
        }
        byte[] decoded = Base64.getUrlDecoder().decode(base64Url);
        if (decoded.length != SECRET_BYTES) {
            throw new IllegalArgumentException("Wake secret must be 32 bytes");
        }
        return decoded;
    }

    public static String normalizeMedia(String raw) {
        if (raw == null) return "none";
        String m = raw.trim().toLowerCase(Locale.US);
        if ("camera".equals(m) || "mic".equals(m) || "screen".equals(m)) return m;
        return "none";
    }

    public static boolean isValidEndpointUrl(String raw) {
        if (raw == null || raw.isEmpty() || raw.length() > MAX_ENDPOINT_CHARS) return false;
        for (int i = 0; i < raw.length(); i++) {
            char c = raw.charAt(i);
            if (c <= 0x20 || c == 0x7F) return false;
        }
        URI uri;
        try {
            uri = URI.create(raw);
        } catch (Exception ignored) {
            return false;
        }
        String scheme = uri.getScheme();
        if (scheme == null) return false;
        String lowerScheme = scheme.toLowerCase(Locale.US);
        if (!"https".equals(lowerScheme) && !"http".equals(lowerScheme)) return false;
        if (uri.getRawUserInfo() != null || uri.getRawFragment() != null) return false;
        String host = uri.getHost();
        if (host == null || host.isEmpty()) return false;
        int port = uri.getPort();
        if (port != -1 && (port < 1 || port > 65535)) return false;
        // Allow plaintext HTTP only for local/private/Tailscale self-hosted relays.
        if ("http".equals(lowerScheme) && !isPrivateOrTailscaleHost(host)) {
            return false;
        }
        return true;
    }

    private static boolean isPrivateOrTailscaleHost(String host) {
        String h = host.toLowerCase(Locale.US);
        if ("localhost".equals(h) || "127.0.0.1".equals(h) || "::1".equals(h)) {
            return true;
        }
        String stripped = h.startsWith("[") && h.endsWith("]")
                ? h.substring(1, h.length() - 1)
                : h;
        // Parse IPv4 literals strictly without triggering DNS lookup.
        String[] parts = stripped.split("\\.");
        if (parts.length == 4) {
            try {
                int a = Integer.parseInt(parts[0]);
                int b = Integer.parseInt(parts[1]);
                int c = Integer.parseInt(parts[2]);
                int d = Integer.parseInt(parts[3]);
                if (a < 0 || a > 255 || b < 0 || b > 255 || c < 0 || c > 255 || d < 0 || d > 255) {
                    return false;
                }
                if (a == 10 || a == 127) return true;
                if (a == 192 && b == 168) return true;
                if (a == 172 && b >= 16 && b <= 31) return true;
                if (a == 100 && b >= 64 && b <= 127) return true; // Tailscale / CGNAT
                return false;
            } catch (NumberFormatException ignored) {
                return false;
            }
        }
        try {
            if (stripped.contains(":")) {
                InetAddress addr = InetAddress.getByName(stripped);
                return addr.isLoopbackAddress() || addr.isLinkLocalAddress() || addr.isSiteLocalAddress();
            }
        } catch (Exception ignored) {}
        return false;
    }

    public static boolean isValidCallbackHost(String host) {
        if (host == null || host.isEmpty()) return true; // optional
        if (host.length() > 253) return false;
        for (int i = 0; i < host.length(); i++) {
            char c = host.charAt(i);
            boolean ok = (c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9')
                    || c == '.' || c == '-' || c == ':' || c == '[' || c == ']';
            if (!ok) return false;
        }
        return !host.startsWith("-") && !host.startsWith(".");
    }

    public static String encodeInvite(WakeInvite invite) {
        if (invite == null) throw new IllegalArgumentException("invite is null");
        if (!isValidEndpointUrl(invite.endpoint)) {
            throw new IllegalArgumentException("Invalid UnifiedPush endpoint URL");
        }
        decodeSecret(invite.secretBase64Url);
        if (invite.deviceId == null || invite.deviceId.trim().isEmpty() || invite.deviceId.length() > 64) {
            throw new IllegalArgumentException("Invalid device ID");
        }
        if (!isValidCallbackHost(invite.host)) {
            throw new IllegalArgumentException("Invalid callback host");
        }
        int safePort = (invite.port >= 1 && invite.port <= 65535) ? invite.port : 0;
        Map<String, String> map = new LinkedHashMap<>();
        map.put("v", String.valueOf(VERSION));
        map.put("id", invite.deviceId.trim());
        map.put("endpoint", invite.endpoint);
        map.put("secret", invite.secretBase64Url);
        if (!invite.host.isEmpty()) {
            map.put("host", invite.host);
        }
        if (safePort > 0) {
            map.put("port", String.valueOf(safePort));
        }
        return encodeFlatJson(map);
    }

    public static WakeInvite parseInvite(String raw) {
        if (raw == null) throw new IllegalArgumentException("Wake invite is empty");
        String trimmed = raw.trim();
        if (trimmed.isEmpty() || trimmed.length() > MAX_INVITE_CHARS) {
            throw new IllegalArgumentException("Wake invite has invalid length");
        }
        Map<String, String> map = decodeFlatJson(trimmed);
        int v = parseIntStrict(map.get("v"), -1);
        if (v != VERSION) {
            throw new IllegalArgumentException("Unsupported wake invite version");
        }
        String id = map.get("id");
        String endpoint = map.get("endpoint");
        String secret = map.get("secret");
        String host = map.getOrDefault("host", "");
        int port = map.containsKey("port") ? parseIntStrict(map.get("port"), -1) : 0;
        if (id == null || id.trim().isEmpty() || id.length() > 64) {
            throw new IllegalArgumentException("Missing device ID");
        }
        if (!isValidEndpointUrl(endpoint)) {
            throw new IllegalArgumentException("Invalid UnifiedPush endpoint URL");
        }
        decodeSecret(secret);
        if (!isValidCallbackHost(host)) {
            throw new IllegalArgumentException("Invalid callback host");
        }
        if (port < 0 || port > 65535) {
            throw new IllegalArgumentException("Invalid callback port");
        }
        return new WakeInvite(v, id.trim(), endpoint, secret, host, port);
    }

    public static byte[] createKnock(
            String secretBase64Url,
            String fromId,
            String callbackHost,
            int callbackPort,
            String media,
            long nowMs) {
        byte[] secret = decodeSecret(secretBase64Url);
        String safeFrom = sanitizeShortField(fromId, 64, "unknown");
        String safeHost = callbackHost == null ? "" : callbackHost.trim();
        if (!isValidCallbackHost(safeHost)) {
            throw new IllegalArgumentException("Invalid callback host");
        }
        int safePort = (callbackPort >= 1 && callbackPort <= 65535) ? callbackPort : 0;
        String safeMedia = normalizeMedia(media);
        String nonce = generateNonceBase64Url();
        String canonical = canonicalString(VERSION, "wake", safeFrom, safeHost, safePort, safeMedia, nowMs, nonce);
        String mac = computeMac(secret, canonical);

        Map<String, String> map = new LinkedHashMap<>();
        map.put("v", String.valueOf(VERSION));
        map.put("op", "wake");
        map.put("fromId", safeFrom);
        if (!safeHost.isEmpty()) map.put("host", safeHost);
        if (safePort > 0) map.put("port", String.valueOf(safePort));
        map.put("media", safeMedia);
        map.put("ts", String.valueOf(nowMs));
        map.put("nonce", nonce);
        map.put("mac", mac);
        byte[] bytes = encodeFlatJson(map).getBytes(StandardCharsets.UTF_8);
        if (bytes.length > MAX_MESSAGE_BYTES) {
            throw new IllegalStateException("Knock payload exceeds UnifiedPush limit");
        }
        return bytes;
    }

    public static KnockPayload verifyKnock(
            byte[] rawBytes,
            String secretBase64Url,
            long nowMs,
            ReplayCache replayCache) {
        if (rawBytes == null || rawBytes.length == 0 || rawBytes.length > MAX_MESSAGE_BYTES) {
            return null;
        }
        byte[] secret;
        try {
            secret = decodeSecret(secretBase64Url);
        } catch (Exception ignored) {
            return null;
        }
        Map<String, String> map;
        try {
            map = decodeFlatJson(new String(rawBytes, StandardCharsets.UTF_8));
        } catch (Exception ignored) {
            return null;
        }
        int v = parseIntStrict(map.get("v"), -1);
        String op = map.get("op");
        String fromId = map.get("fromId");
        String host = map.getOrDefault("host", "");
        int port = map.containsKey("port") ? parseIntStrict(map.get("port"), -1) : 0;
        String mediaRaw = map.get("media");
        long ts = parseLongStrict(map.get("ts"), Long.MIN_VALUE);
        String nonce = map.get("nonce");
        String mac = map.get("mac");

        if (v != VERSION || !"wake".equals(op)) return null;
        if (fromId == null || fromId.isEmpty() || fromId.length() > 64) return null;
        if (!isValidCallbackHost(host) || port < 0 || port > 65535) return null;
        if (mediaRaw == null || nonce == null || nonce.length() < 8 || nonce.length() > 64) return null;
        if (mac == null || mac.isEmpty() || mac.length() > 128) return null;
        if (ts == Long.MIN_VALUE) return null;
        long skew = Math.abs(nowMs - ts);
        if (skew > MAX_CLOCK_SKEW_MS) return null;

        String media = normalizeMedia(mediaRaw);
        if (!media.equals(mediaRaw)) return null;

        String canonical = canonicalString(v, op, fromId, host, port, media, ts, nonce);
        byte[] expectedBytes = computeMac(secret, canonical).getBytes(StandardCharsets.US_ASCII);
        byte[] providedBytes = mac.getBytes(StandardCharsets.US_ASCII);
        if (!MessageDigest.isEqual(expectedBytes, providedBytes)) {
            return null;
        }
        if (replayCache != null && !replayCache.accept(nonce, ts)) {
            return null;
        }
        return new KnockPayload(v, op, fromId, host, port, media, ts, nonce);
    }

    public static SendResult sendKnock(WakeInvite invite, byte[] knockBytes) {
        if (invite == null || !isValidEndpointUrl(invite.endpoint)) {
            return new SendResult(0, "Invalid endpoint URL");
        }
        if (knockBytes == null || knockBytes.length == 0 || knockBytes.length > MAX_MESSAGE_BYTES) {
            return new SendResult(0, "Invalid knock payload size");
        }
        HttpURLConnection conn = null;
        try {
            URL url = URI.create(invite.endpoint).toURL();
            conn = (HttpURLConnection) url.openConnection();
            conn.setInstanceFollowRedirects(false);
            conn.setRequestMethod("POST");
            conn.setConnectTimeout(5000);
            conn.setReadTimeout(8000);
            conn.setDoOutput(true);
            conn.setFixedLengthStreamingMode(knockBytes.length);
            conn.setRequestProperty("Content-Type", "application/octet-stream");
            conn.setRequestProperty("Urgency", "high");
            conn.setRequestProperty("TTL", "60");
            try (OutputStream out = conn.getOutputStream()) {
                out.write(knockBytes);
            }
            int code = conn.getResponseCode();
            String body = readBoundedBody(code >= 200 && code < 400 ? conn.getInputStream() : conn.getErrorStream());
            if (code >= 200 && code < 300) {
                return new SendResult(code, "Wake knock delivered");
            }
            if (code >= 300 && code < 400) {
                return new SendResult(code, "Redirect blocked (HTTP " + code + ")");
            }
            return new SendResult(code, body.isEmpty() ? ("HTTP " + code) : ("HTTP " + code + ": " + body));
        } catch (IOException error) {
            String msg = error.getMessage();
            return new SendResult(0, msg == null || msg.isEmpty() ? error.getClass().getSimpleName() : msg);
        } finally {
            if (conn != null) conn.disconnect();
        }
    }

    private static String readBoundedBody(InputStream in) {
        if (in == null) return "";
        try (InputStream stream = in; ByteArrayOutputStream out = new ByteArrayOutputStream()) {
            byte[] buf = new byte[256];
            int remaining = 256;
            int n;
            while (remaining > 0 && (n = stream.read(buf, 0, Math.min(buf.length, remaining))) != -1) {
                out.write(buf, 0, n);
                remaining -= n;
            }
            return new String(out.toByteArray(), StandardCharsets.UTF_8)
                    .replaceAll("[\\r\\n]+", " ")
                    .trim();
        } catch (Exception ignored) {
            return "";
        }
    }

    private static String canonicalString(
            int version,
            String op,
            String fromId,
            String host,
            int port,
            String media,
            long ts,
            String nonce) {
        return version + "\n" + op + "\n" + fromId + "\n" + host + "\n"
                + port + "\n" + media + "\n" + ts + "\n" + nonce;
    }

    private static String computeMac(byte[] secret, String canonical) {
        try {
            Mac mac = Mac.getInstance(HMAC_ALG);
            mac.init(new SecretKeySpec(secret, HMAC_ALG));
            byte[] tag = mac.doFinal(canonical.getBytes(StandardCharsets.UTF_8));
            return Base64.getUrlEncoder().withoutPadding().encodeToString(tag);
        } catch (Exception error) {
            throw new IllegalStateException("HMAC-SHA256 unavailable", error);
        }
    }

    private static String sanitizeShortField(String raw, int maxLen, String fallback) {
        if (raw == null) return fallback;
        String trimmed = raw.trim();
        if (trimmed.isEmpty()) return fallback;
        StringBuilder out = new StringBuilder(Math.min(maxLen, trimmed.length()));
        for (int i = 0; i < trimmed.length() && out.length() < maxLen; i++) {
            char c = trimmed.charAt(i);
            if (c >= 0x20 && c != 0x7F && c != '\n' && c != '\r') {
                out.append(c);
            }
        }
        return out.length() == 0 ? fallback : out.toString();
    }

    private static int parseIntStrict(String s, int fallback) {
        if (s == null || s.isEmpty()) return fallback;
        try {
            return Integer.parseInt(s);
        } catch (NumberFormatException ignored) {
            return fallback;
        }
    }

    private static long parseLongStrict(String s, long fallback) {
        if (s == null || s.isEmpty()) return fallback;
        try {
            return Long.parseLong(s);
        } catch (NumberFormatException ignored) {
            return fallback;
        }
    }

    static String encodeFlatJson(Map<String, String> entries) {
        StringBuilder sb = new StringBuilder(160);
        sb.append('{');
        boolean first = true;
        for (Map.Entry<String, String> e : entries.entrySet()) {
            if (!first) sb.append(',');
            first = false;
            appendJsonString(sb, e.getKey());
            sb.append(':');
            appendJsonString(sb, e.getValue() == null ? "" : e.getValue());
        }
        sb.append('}');
        return sb.toString();
    }

    private static void appendJsonString(StringBuilder sb, String s) {
        sb.append('"');
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            switch (c) {
                case '"': sb.append("\\\""); break;
                case '\\': sb.append("\\\\"); break;
                case '\b': sb.append("\\b"); break;
                case '\f': sb.append("\\f"); break;
                case '\n': sb.append("\\n"); break;
                case '\r': sb.append("\\r"); break;
                case '\t': sb.append("\\t"); break;
                default:
                    if (c < 0x20) {
                        sb.append(String.format(Locale.US, "\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
            }
        }
        sb.append('"');
    }

    static Map<String, String> decodeFlatJson(String raw) {
        int[] idx = {0};
        skipWs(raw, idx);
        expect(raw, idx, '{');
        Map<String, String> out = new LinkedHashMap<>();
        skipWs(raw, idx);
        if (peek(raw, idx) == '}') {
            idx[0]++;
            skipWs(raw, idx);
            if (idx[0] != raw.length()) throw new IllegalArgumentException("Trailing bytes");
            return out;
        }
        while (true) {
            if (out.size() >= 16) throw new IllegalArgumentException("Too many fields");
            skipWs(raw, idx);
            String key = readJsonString(raw, idx);
            if (out.containsKey(key)) throw new IllegalArgumentException("Duplicate key: " + key);
            skipWs(raw, idx);
            expect(raw, idx, ':');
            skipWs(raw, idx);
            String val = readJsonString(raw, idx);
            out.put(key, val);
            skipWs(raw, idx);
            char next = peek(raw, idx);
            if (next == ',') {
                idx[0]++;
                continue;
            }
            if (next == '}') {
                idx[0]++;
                break;
            }
            throw new IllegalArgumentException("Expected ',' or '}'");
        }
        skipWs(raw, idx);
        if (idx[0] != raw.length()) throw new IllegalArgumentException("Trailing bytes");
        return out;
    }

    private static String readJsonString(String s, int[] idx) {
        expect(s, idx, '"');
        StringBuilder out = new StringBuilder();
        while (idx[0] < s.length()) {
            char c = s.charAt(idx[0]++);
            if (c == '"') return out.toString();
            if (c == '\\') {
                if (idx[0] >= s.length()) throw new IllegalArgumentException("Truncated escape");
                char esc = s.charAt(idx[0]++);
                switch (esc) {
                    case '"': out.append('"'); break;
                    case '\\': out.append('\\'); break;
                    case '/': out.append('/'); break;
                    case 'b': out.append('\b'); break;
                    case 'f': out.append('\f'); break;
                    case 'n': out.append('\n'); break;
                    case 'r': out.append('\r'); break;
                    case 't': out.append('\t'); break;
                    case 'u':
                        if (idx[0] + 4 > s.length()) throw new IllegalArgumentException("Bad unicode escape");
                        int code = Integer.parseInt(s.substring(idx[0], idx[0] + 4), 16);
                        out.append((char) code);
                        idx[0] += 4;
                        break;
                    default:
                        throw new IllegalArgumentException("Invalid escape: \\" + esc);
                }
            } else if (c < 0x20) {
                throw new IllegalArgumentException("Control character in string");
            } else {
                out.append(c);
            }
        }
        throw new IllegalArgumentException("Unterminated string");
    }

    private static void skipWs(String s, int[] idx) {
        while (idx[0] < s.length()) {
            char c = s.charAt(idx[0]);
            if (c == ' ' || c == '\t' || c == '\r' || c == '\n') idx[0]++;
            else break;
        }
    }

    private static char peek(String s, int[] idx) {
        if (idx[0] >= s.length()) throw new IllegalArgumentException("Unexpected end");
        return s.charAt(idx[0]);
    }

    private static void expect(String s, int[] idx, char expected) {
        if (peek(s, idx) != expected) {
            throw new IllegalArgumentException("Expected '" + expected + "'");
        }
        idx[0]++;
    }
}
