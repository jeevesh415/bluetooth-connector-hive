package com.jeevesh415.blutoothconnector;

import android.app.Activity;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.jeevesh415.blutoothconnector.internet.HiveNetBridge;
import com.jeevesh415.blutoothconnector.internet.IrohSessionStream;
import com.jeevesh415.blutoothconnector.ui.HiveUi;

import org.json.JSONObject;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.nio.charset.StandardCharsets;

/** Status, files, and a proved remote terminal for an enrolled headless server. */
public final class ServerViewerActivity extends Activity {
    private final Handler handler = new Handler(Looper.getMainLooper());
    private TextView status;
    private TextView output;
    private String endpointId;
    private long sessionId = -1L;
    private DataOutputStream controlOut;
    private volatile boolean open;

    private final Runnable pollTerminal = new Runnable() {
        @Override public void run() {
            if (!open) return;
            byte[] chunk = HiveNetBridge.terminalRead();
            if (chunk != null && chunk.length > 0) {
                output.append(new String(chunk, StandardCharsets.UTF_8));
            }
            handler.postDelayed(this, 200);
        }
    };

    @Override protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        endpointId = getIntent().getStringExtra("endpoint_id");
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(HiveUi.BG);
        root.setPadding(24, 32, 24, 24);
        TextView title = new TextView(this);
        title.setText(getIntent().getStringExtra("name") == null ? "Server" : getIntent().getStringExtra("name"));
        title.setTextColor(HiveUi.TEXT);
        title.setGravity(Gravity.CENTER);
        root.addView(title);
        status = new TextView(this);
        status.setText("Connecting…");
        status.setTextColor(HiveUi.MUTED);
        root.addView(status);
        Button refresh = new Button(this);
        refresh.setText("Refresh status and files");
        refresh.setOnClickListener(v -> new Thread(this::loadStatus, "server-status").start());
        root.addView(refresh);
        output = new TextView(this);
        output.setTextColor(HiveUi.TEXT);
        output.setTextIsSelectable(true);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(output);
        root.addView(scroll, new LinearLayout.LayoutParams(-1, 0, 1f));
        EditText command = new EditText(this);
        command.setHint("Terminal command");
        root.addView(command);
        Button run = new Button(this);
        run.setText("Run");
        run.setOnClickListener(v -> {
            String text = command.getText() == null ? "" : command.getText().toString();
            if (!text.isEmpty()) {
                HiveNetBridge.terminalWrite((text + "\n").getBytes(StandardCharsets.UTF_8));
                command.setText("");
            }
        });
        root.addView(run);
        setContentView(root);
        HiveUi.styleSystemBars(this, HiveUi.BG);
    }

    @Override protected void onResume() {
        super.onResume();
        open = true;
        new Thread(this::startSession, "server-viewer-start").start();
        handler.post(pollTerminal);
    }

    @Override protected void onPause() {
        open = false;
        handler.removeCallbacks(pollTerminal);
        if (sessionId > 0) HiveNetBridge.sessionClose(sessionId);
        super.onPause();
    }

    private void startSession() {
        if (endpointId == null || endpointId.isEmpty()) {
            runOnUiThread(() -> status.setText("Missing server id."));
            return;
        }
        HiveNetBridge.allow(endpointId);
        String proved = HiveNetBridge.hiveProve(endpointId);
        if (proved != null && proved.startsWith("ERR:")) {
            runOnUiThread(() -> status.setText(proved));
            return;
        }
        sessionId = HiveNetBridge.connectControl(endpointId);
        if (sessionId <= 0) {
            runOnUiThread(() -> status.setText("Could not open the server session."));
            return;
        }
        IrohSessionStream stream = new IrohSessionStream(sessionId);
        controlOut = new DataOutputStream(stream.output());
        try {
            handshake(stream);
            String terminal = HiveNetBridge.openTerminal(endpointId);
            runOnUiThread(() -> status.setText(
                    terminal != null && terminal.startsWith("ERR:")
                            ? "Server connected. Terminal unavailable: " + terminal
                            : "Server connected"));
            loadStatus();
        } catch (Exception error) {
            runOnUiThread(() -> status.setText("Server handshake failed: " + error.getMessage()));
        }
    }

    private void loadStatus() {
        try {
            sendCommand("device.state", "get");
            sendCommand("files.manage", "list");
        } catch (Exception error) {
            runOnUiThread(() -> status.setText("Could not read the server: " + error.getMessage()));
        }
    }

    private void handshake(IrohSessionStream stream) throws Exception {
        DataInputStream in = new DataInputStream(stream.input());
        byte[] localKey = com.jeevesh415.blutoothconnector.security.SessionAuthenticator.publicKey(this);
        byte[] localNonce = com.jeevesh415.blutoothconnector.security.SessionAuthenticator.newNonce(
                new java.security.SecureRandom());
        java.security.KeyPair localEph = com.jeevesh415.blutoothconnector.security.SessionAuthenticator.generateEphemeralKeyPair();
        byte[] localEphPub = localEph.getPublic().getEncoded();
        writeFrame(new JSONObject()
                .put("v", 1).put("type", "HELLO").put("seq", 1).put("ts", System.currentTimeMillis())
                .put("payload", new JSONObject()
                        .put("identityKey", android.util.Base64.encodeToString(localKey, android.util.Base64.NO_WRAP))
                        .put("authNonce", android.util.Base64.encodeToString(localNonce, android.util.Base64.NO_WRAP))
                        .put("ephKey", android.util.Base64.encodeToString(localEphPub, android.util.Base64.NO_WRAP))
                        .put("hiveId", com.jeevesh415.blutoothconnector.hive.DeviceIdentity.getHiveId(this))));
        byte[] remoteKey = null;
        byte[] remoteNonce = null;
        byte[] remoteEph = null;
        boolean remoteAuthVerified = false;
        boolean hiveProofSent = false;
        boolean authed = false;
        for (int i = 0; i < 16 && !authed; i++) {
            JSONObject frame = readFrame(in);
            String type = frame.optString("type", "");
            JSONObject payload = frame.optJSONObject("payload");
            if (payload == null) payload = new JSONObject();
            if ("HELLO".equals(type)) {
                remoteKey = android.util.Base64.decode(payload.optString("identityKey", ""), android.util.Base64.NO_WRAP);
                remoteNonce = android.util.Base64.decode(payload.optString("authNonce", ""), android.util.Base64.NO_WRAP);
                String encodedEph = payload.optString("ephKey", "");
                remoteEph = encodedEph.isEmpty()
                        ? null
                        : android.util.Base64.decode(encodedEph, android.util.Base64.NO_WRAP);
                if (com.jeevesh415.blutoothconnector.security.SessionAuthenticator.parseAndValidateP256PublicKey(remoteKey) == null) {
                    throw new SecurityException("invalid server identity key");
                }
                if (remoteEph != null
                        && com.jeevesh415.blutoothconnector.security.SessionAuthenticator.parseAndValidateP256PublicKey(remoteEph) == null) {
                    throw new SecurityException("invalid server ephemeral key");
                }
                byte[] transcript = remoteEph != null
                        ? com.jeevesh415.blutoothconnector.security.SessionAuthenticator.transcript(
                                localKey, localNonce, localEphPub, remoteKey, remoteNonce, remoteEph)
                        : com.jeevesh415.blutoothconnector.security.SessionAuthenticator.transcript(
                                localKey, localNonce, remoteKey, remoteNonce);
                byte[] signature = com.jeevesh415.blutoothconnector.security.SessionAuthenticator.sign(this, transcript);
                writeFrame(new JSONObject()
                        .put("v", 1).put("type", "AUTH").put("seq", 2).put("ts", System.currentTimeMillis())
                        .put("payload", new JSONObject()
                                .put("identityKey", android.util.Base64.encodeToString(localKey, android.util.Base64.NO_WRAP))
                                .put("signature", android.util.Base64.encodeToString(signature, android.util.Base64.NO_WRAP))));
            } else if ("AUTH".equals(type) && remoteKey != null && remoteNonce != null) {
                byte[] transcript = remoteEph != null
                        ? com.jeevesh415.blutoothconnector.security.SessionAuthenticator.transcript(
                                localKey, localNonce, localEphPub, remoteKey, remoteNonce, remoteEph)
                        : com.jeevesh415.blutoothconnector.security.SessionAuthenticator.transcript(
                                localKey, localNonce, remoteKey, remoteNonce);
                byte[] signature = android.util.Base64.decode(payload.optString("signature", ""), android.util.Base64.NO_WRAP);
                if (!com.jeevesh415.blutoothconnector.security.SessionAuthenticator.verify(remoteKey, transcript, signature)) {
                    throw new SecurityException("server AUTH failed");
                }
                remoteAuthVerified = true;
                writeFrame(new JSONObject()
                        .put("v", 1).put("type", "AUTH_OK").put("seq", 3).put("ts", System.currentTimeMillis())
                        .put("payload", new JSONObject().put("fingerprint",
                                com.jeevesh415.blutoothconnector.security.SessionAuthenticator.publicKeyFingerprint(remoteKey))));
            } else if ("HIVE_CHALLENGE".equals(type)) {
                if (!remoteAuthVerified) {
                    throw new SecurityException("server sent HIVE_CHALLENGE before AUTH");
                }
                String nonce = payload.optString("nonce", "");
                String controller = HiveNetBridge.endpointId();
                String signature = com.jeevesh415.blutoothconnector.hive.HiveMembership.signProof(
                        this, nonce, endpointId, controller);
                if (signature == null || signature.isEmpty() || signature.startsWith("ERR:")) {
                    throw new SecurityException("hive proof unavailable");
                }
                writeFrame(new JSONObject()
                        .put("v", 1).put("type", "HIVE_PROOF").put("seq", 4).put("ts", System.currentTimeMillis())
                        .put("payload", new JSONObject()
                                .put("sig", signature)
                                .put("controller", controller)
                                .put("node", endpointId)));
                hiveProofSent = true;
                authed = true;
            } else if (("AUTH_OK".equals(type) || "CAPABILITIES".equals(type)) && remoteAuthVerified) {
                if (!com.jeevesh415.blutoothconnector.hive.HiveMembership.isEnrolled(this) || hiveProofSent) {
                    authed = true;
                }
            }
        }
        if (!remoteAuthVerified || !authed) {
            throw new IllegalStateException("server did not finish authentication");
        }
        new Thread(() -> drain(stream), "server-viewer-replies").start();
    }

    private void drain(IrohSessionStream stream) {
        try {
            DataInputStream in = new DataInputStream(stream.input());
            while (open && !isFinishing() && !isDestroyed()) {
                JSONObject frame = readFrame(in);
                String text = frame.toString();
                runOnUiThread(() -> {
                    if (open && !isFinishing() && !isDestroyed()) {
                        output.append(text + "\n");
                    }
                });
            }
        } catch (Exception ignored) {}
    }

    private void sendCommand(String capability, String operation) throws Exception {
        writeFrame(new JSONObject()
                .put("v", 1).put("type", "COMMAND").put("seq", 8).put("ts", System.currentTimeMillis())
                .put("payload", new JSONObject()
                        .put("capability", capability)
                        .put("operation", operation)
                        .put("requestId", capability)));
    }

    private JSONObject readFrame(DataInputStream in) throws Exception {
        int len = in.readInt();
        if (len <= 0 || len > 64 * 1024) throw new IllegalStateException("bad frame");
        byte[] buf = new byte[len];
        in.readFully(buf);
        return new JSONObject(new String(buf, StandardCharsets.UTF_8));
    }

    private void writeFrame(JSONObject frame) throws Exception {
        byte[] bytes = frame.toString().getBytes(StandardCharsets.UTF_8);
        synchronized (controlOut) {
            controlOut.writeInt(bytes.length);
            controlOut.write(bytes);
            controlOut.flush();
        }
    }
}
