package com.jeevesh415.blutoothconnector.hive;

import android.content.Context;
import android.content.SharedPreferences;

import com.jeevesh415.blutoothconnector.internet.HiveNetBridge;
import com.jeevesh415.blutoothconnector.internet.InternetCrypto;
import com.jeevesh415.blutoothconnector.internet.PairingStore;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;

/**
 * Hive enrollment and in-memory controller proof material.
 *
 * Nodes persist salt, controller public key, and discovery topics. The raw
 * access code is kept only in memory while this device is unlocked.
 */
public final class HiveMembership {
    private static final String PREFS = "hive_membership";
    private static final Object LOCK = new Object();
    private static volatile String memoryCode = "";
    private static volatile String controllerSalt = "";
    private static volatile String controllerPub = "";
    private static volatile String controllerTopic = "";
    private static volatile String controllerBootstrap = "";
    private static volatile long lastPublishMs;

    public static final class Node {
        public final String endpointId;
        public final String name;
        public final String kind;
        Node(String endpointId, String name, String kind) {
            this.endpointId = endpointId;
            this.name = name;
            this.kind = kind;
        }
        public boolean desktop() { return "desktop".equals(kind); }
    }

    private HiveMembership() {}

    private static SharedPreferences prefs(Context context) {
        return context.getApplicationContext().getSharedPreferences(PREFS, Context.MODE_PRIVATE);
    }

    public static boolean isEnrolled(Context context) {
        SharedPreferences p = prefs(context);
        return p.getString("salt", "").length() >= 16
                && p.getString("pub", "").length() == 64;
    }

    public static String saltHex(Context context) {
        return prefs(context).getString("salt", "");
    }

    public static String publicKeyHex(Context context) {
        return prefs(context).getString("pub", "");
    }

    public static String discoveryTopic(Context context) {
        return prefs(context).getString("topic", "");
    }

    public static String bootstrapTopic(Context context) {
        return prefs(context).getString("bootstrap", "");
    }

    public static void rememberCode(String code) {
        memoryCode = code == null ? "" : code.trim();
        String salt = !controllerSalt.isEmpty() ? controllerSalt : saltHexSafe();
        if (!memoryCode.isEmpty() && salt.length() >= 16) {
            HiveNetBridge.hiveCacheController(memoryCode, salt);
        }
    }

    public static void forgetCode() {
        memoryCode = "";
        controllerSalt = "";
        controllerPub = "";
        controllerTopic = "";
        controllerBootstrap = "";
        HiveNetBridge.hiveClearController();
    }

    public static boolean hasControllerCode() {
        return memoryCode != null && !memoryCode.isEmpty();
    }

    private static String saltHexSafe() {
        return controllerSalt;
    }

    public static String createHive(Context context, String code) {
        byte[] salt = InternetCrypto.randomBytes(16);
        String saltHex = InternetCrypto.hex(salt);
        String pub = HiveNetBridge.hivePublicKey(code, saltHex);
        if (pub == null || pub.startsWith("ERR:")) {
            return pub == null ? "ERR:hive crypto unavailable" : pub;
        }
        String topic = HiveNetBridge.hiveDiscoveryTopic(code, saltHex);
        String bootstrap = HiveNetBridge.hiveBootstrapTopic(code);
        if (topic.startsWith("ERR:") || bootstrap.startsWith("ERR:")) {
            return topic.startsWith("ERR:") ? topic : bootstrap;
        }
        prefs(context).edit()
                .putString("salt", saltHex)
                .putString("pub", pub)
                .putString("topic", topic)
                .putString("bootstrap", bootstrap)
                .putBoolean("enrolled", true)
                .commit();
        controllerSalt = saltHex;
        controllerPub = pub;
        controllerTopic = topic;
        controllerBootstrap = bootstrap;
        rememberCode(code);
        HiveNetBridge.hiveSetPublic(pub);
        publishSelf(context);
        return "ok";
    }

    public static String joinWithCode(Context context, String code) {
        if (isEnrolled(context)) {
            String expected = publicKeyHex(context);
            String actual = HiveNetBridge.hivePublicKey(code, saltHex(context));
            if (actual == null || actual.startsWith("ERR:")) return actual;
            if (!expected.equalsIgnoreCase(actual)) return "ERR:code does not match this hive";
            controllerSalt = saltHex(context);
            controllerPub = expected;
            controllerTopic = discoveryTopic(context);
            controllerBootstrap = bootstrapTopic(context);
            rememberCode(code);
            HiveNetBridge.hiveSetPublic(expected);
            return "ok";
        }
        String bootstrap = HiveNetBridge.hiveBootstrapTopic(code);
        if (bootstrap == null || bootstrap.startsWith("ERR:")) return bootstrap;
        String polled = HiveNetBridge.hivePollPresence(bootstrap);
        if (polled == null || polled.startsWith("ERR:") || polled.isEmpty()) {
            return "ERR:no hive found for this code yet";
        }
        String salt = "";
        String pub = "";
        for (String line : polled.split("\n")) {
            String[] parts = line.split("\\|", -1);
            if (parts.length >= 5 && parts[3].length() >= 16 && parts[4].length() == 64) {
                salt = parts[3];
                pub = parts[4];
                break;
            }
        }
        if (salt.isEmpty()) return "ERR:hive discovery did not include enrollment data";
        String actual = HiveNetBridge.hivePublicKey(code, salt);
        if (actual == null || !pub.equalsIgnoreCase(actual)) {
            return "ERR:code does not match this hive";
        }
        controllerSalt = salt;
        controllerPub = pub;
        controllerTopic = HiveNetBridge.hiveDiscoveryTopic(code, salt);
        controllerBootstrap = bootstrap;
        rememberCode(code);
        return "ok";
    }

    public static String enrollThisDevice(Context context, String code) {
        String joined = joinWithCode(context, code);
        if (joined == null || !joined.startsWith("ok")) return joined;
        prefs(context).edit()
                .putString("salt", controllerSalt)
                .putString("pub", controllerPub)
                .putString("topic", controllerTopic)
                .putString("bootstrap", controllerBootstrap)
                .putBoolean("enrolled", true)
                .commit();
        HiveNetBridge.hiveSetPublic(controllerPub);
        publishSelf(context);
        return "ok";
    }

    public static void enrollFromController(Context context, String salt, String pub,
                                            String topic, String bootstrap) {
        if (salt == null || pub == null || salt.length() < 16 || pub.length() != 64) return;
        prefs(context).edit()
                .putString("salt", salt)
                .putString("pub", pub)
                .putString("topic", topic == null ? "" : topic)
                .putString("bootstrap", bootstrap == null ? "" : bootstrap)
                .putBoolean("enrolled", true)
                .commit();
        HiveNetBridge.hiveSetPublic(pub);
    }

    public static void leave(Context context) {
        forgetCode();
        prefs(context).edit().clear().commit();
    }

    public static String enrollPayload(Context context) {
        return saltHex(context) + "|" + publicKeyHex(context) + "|"
                + discoveryTopic(context) + "|" + bootstrapTopic(context);
    }

    public static void publishSelf(Context context) {
        if (!isEnrolled(context)) return;
        long now = System.currentTimeMillis();
        if (now - lastPublishMs < 180_000L) return;
        lastPublishMs = now;
        String endpoint = HiveNetBridge.endpointId();
        if (endpoint == null || endpoint.isEmpty()) return;
        String name = android.os.Build.MODEL == null ? "phone" : android.os.Build.MODEL;
        String salt = saltHex(context);
        String pub = publicKeyHex(context);
        String topic = discoveryTopic(context);
        String bootstrap = bootstrapTopic(context);
        if (!topic.isEmpty()) {
            HiveNetBridge.hivePublishPresence(topic, endpoint, name, "phone", salt, pub);
        }
        if (!bootstrap.isEmpty()) {
            HiveNetBridge.hivePublishPresence(bootstrap, endpoint, name, "phone", salt, pub);
        }
    }

    public static List<Node> discover(Context context) {
        ArrayList<Node> out = new ArrayList<>();
        if (!hasControllerCode()) return out;
        String topic = !controllerTopic.isEmpty() ? controllerTopic : discoveryTopic(context);
        if (topic.isEmpty() && !controllerSalt.isEmpty()) {
            topic = HiveNetBridge.hiveDiscoveryTopic(memoryCode, controllerSalt);
        }
        String polled = HiveNetBridge.hivePollPresence(topic);
        if (polled == null || polled.startsWith("ERR:") || polled.isEmpty()) {
            String bootstrap = !controllerBootstrap.isEmpty() ? controllerBootstrap : bootstrapTopic(context);
            polled = HiveNetBridge.hivePollPresence(bootstrap);
        }
        if (polled == null || polled.startsWith("ERR:")) return out;
        String self = HiveNetBridge.endpointId();
        for (String line : polled.split("\n")) {
            String[] parts = line.split("\\|", -1);
            if (parts.length < 3 || parts[0].isEmpty()) continue;
            if (self != null && self.equals(parts[0])) continue;
            out.add(new Node(parts[0], parts[1], parts[2]));
            HiveNetBridge.hiveProve(parts[0]);
            PairingStore.put(context, new PairingStore.Peer(
                    parts[0], parts[1], InternetCrypto.randomBytes(32),
                    "", 0, parts[0], parts[2]));
        }
        return out;
    }

    public static String signProof(Context context, String nonceHex, String nodeId, String controllerId) {
        if (!hasControllerCode()) return "";
        String salt = !controllerSalt.isEmpty() ? controllerSalt : saltHex(context);
        return HiveNetBridge.hiveSign(memoryCode, salt, nonceHex, nodeId, controllerId);
    }

    public static boolean verifyProof(Context context, String signatureHex, String nonceHex,
                                      String nodeId, String controllerId) {
        if (!isEnrolled(context)) return false;
        return HiveNetBridge.hiveVerify(
                publicKeyHex(context), signatureHex, nonceHex, nodeId, controllerId);
    }

    public static String hex(byte[] bytes) {
        StringBuilder out = new StringBuilder(bytes.length * 2);
        for (byte b : bytes) out.append(String.format(Locale.US, "%02x", b));
        return out.toString();
    }

    public static byte[] unhex(String hex) {
        if (hex == null || hex.length() % 2 != 0) return new byte[0];
        byte[] out = new byte[hex.length() / 2];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) Integer.parseInt(hex.substring(i * 2, i * 2 + 2), 16);
        }
        return out;
    }
}
