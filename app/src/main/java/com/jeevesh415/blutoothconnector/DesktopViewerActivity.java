package com.jeevesh415.blutoothconnector;

import android.app.Activity;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.graphics.RectF;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.MotionEvent;
import android.widget.Button;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.jeevesh415.blutoothconnector.internet.HiveNetBridge;
import com.jeevesh415.blutoothconnector.internet.IrohSessionStream;
import com.jeevesh415.blutoothconnector.ui.HiveUi;

import org.json.JSONObject;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.nio.charset.StandardCharsets;

/** Live desktop screen with touch-to-click and keyboard input over iroh. */
public final class DesktopViewerActivity extends Activity {
    private final Handler handler = new Handler(Looper.getMainLooper());
    private ImageView screen;
    private TextView status;
    private String endpointId;
    private long sessionId = -1L;
    private DataOutputStream controlOut;
    private volatile boolean streaming;
    private Bitmap lastBitmap;
    private float downX;
    private float downY;

    private final Runnable refresh = new Runnable() {
        @Override public void run() {
            if (!streaming) return;
            byte[] jpeg = HiveNetBridge.latestScreen();
            if (jpeg != null && jpeg.length > 0) {
                Bitmap bitmap = BitmapFactory.decodeByteArray(jpeg, 0, jpeg.length);
                if (bitmap != null) {
                    lastBitmap = bitmap;
                    screen.setImageBitmap(bitmap);
                }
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
        TextView title = new TextView(this);
        title.setText("Desktop control");
        title.setTextColor(HiveUi.TEXT);
        title.setGravity(Gravity.CENTER);
        title.setPadding(16, 24, 16, 8);
        root.addView(title);
        status = new TextView(this);
        status.setText("Connecting…");
        status.setTextColor(HiveUi.MUTED);
        status.setGravity(Gravity.CENTER);
        root.addView(status);
        screen = new ImageView(this);
        screen.setAdjustViewBounds(true);
        screen.setScaleType(ImageView.ScaleType.FIT_CENTER);
        screen.setOnTouchListener(this::onScreenTouch);
        root.addView(screen, new LinearLayout.LayoutParams(-1, 0, 1f));

        LinearLayout keysRow = new LinearLayout(this);
        keysRow.setOrientation(LinearLayout.HORIZONTAL);
        String kind = getIntent().getStringExtra("kind");
        boolean phone = "phone".equals(kind) || "tablet".equals(kind);
        if (phone) {
            keysRow.addView(actionButton("Back", () -> sendPhoneAction("back")));
            keysRow.addView(actionButton("Home", () -> sendPhoneAction("home")));
        } else {
            keysRow.addView(actionButton("Enter", () -> sendKey("enter")));
            keysRow.addView(actionButton("Backspace", () -> sendKey("backspace")));
            keysRow.addView(actionButton("Right click", () -> sendClick(0.5f, 0.5f, "right")));
            keysRow.addView(actionButton("Scroll", () -> sendScroll(0, -3)));
        }
        root.addView(keysRow);

        EditText keys = new EditText(this);
        keys.setHint("Type on the computer, then press done");
        keys.setOnEditorActionListener((v, actionId, event) -> {
            String text = keys.getText() == null ? "" : keys.getText().toString();
            if (!text.isEmpty()) {
                sendText(text);
                keys.setText("");
            }
            return true;
        });
        root.addView(keys);
        setContentView(root);
        HiveUi.styleSystemBars(this, HiveUi.BG);
    }

    @Override protected void onResume() {
        super.onResume();
        streaming = true;
        new Thread(this::startSession, "desktop-viewer-start").start();
        handler.post(refresh);
    }

    @Override protected void onPause() {
        streaming = false;
        handler.removeCallbacks(refresh);
        HiveNetBridge.stopScreen();
        super.onPause();
    }

    @Override protected void onDestroy() {
        streaming = false;
        handler.removeCallbacks(refresh);
        HiveNetBridge.stopScreen();
        if (sessionId > 0) HiveNetBridge.sessionClose(sessionId);
        super.onDestroy();
    }

    private void startSession() {
        if (endpointId == null || endpointId.isEmpty()) {
            runOnUiThread(() -> status.setText("Missing computer id."));
            return;
        }
        HiveNetBridge.allow(endpointId);
        HiveNetBridge.hiveProve(endpointId);
        sessionId = HiveNetBridge.connectControl(endpointId);
        if (sessionId <= 0) {
            runOnUiThread(() -> status.setText("Could not open the computer session."));
            return;
        }
        IrohSessionStream stream = new IrohSessionStream(sessionId);
        controlOut = new DataOutputStream(stream.output());
        try {
            handshake(stream);
        } catch (Exception error) {
            runOnUiThread(() -> status.setText("Desktop handshake failed: " + error.getMessage()));
            stream.close();
            return;
        }
        new Thread(() -> drainReplies(stream), "desktop-viewer-replies").start();
        String started = HiveNetBridge.startScreen(endpointId);
        runOnUiThread(() -> status.setText(
                started != null && started.startsWith("ERR:") ? started : "Live desktop"));
        sendCommand("desktop.screen", "start", null);
    }

    private void handshake(IrohSessionStream stream) throws Exception {
        DataInputStream in = new DataInputStream(stream.input());
        byte[] localKey = com.jeevesh415.blutoothconnector.security.SessionAuthenticator.publicKey(this);
        byte[] localNonce = com.jeevesh415.blutoothconnector.security.SessionAuthenticator.newNonce(
                new java.security.SecureRandom());
        writeFrame(new JSONObject()
                .put("v", 1)
                .put("type", "HELLO")
                .put("seq", 1)
                .put("ts", System.currentTimeMillis())
                .put("payload", new JSONObject()
                        .put("identityKey", android.util.Base64.encodeToString(localKey, android.util.Base64.NO_WRAP))
                        .put("authNonce", android.util.Base64.encodeToString(localNonce, android.util.Base64.NO_WRAP))
                        .put("hiveId", "phone")));
        byte[] remoteKey = null;
        byte[] remoteNonce = null;
        boolean authed = false;
        boolean proved = !com.jeevesh415.blutoothconnector.hive.HiveMembership.isEnrolled(this);
        for (int i = 0; i < 16 && !(authed && proved); i++) {
            JSONObject frame = readFrame(in);
            String type = frame.optString("type", "");
            JSONObject payload = frame.optJSONObject("payload");
            if (payload == null) payload = new JSONObject();
            if ("HELLO".equals(type)) {
                remoteKey = android.util.Base64.decode(payload.optString("identityKey", ""), android.util.Base64.NO_WRAP);
                remoteNonce = android.util.Base64.decode(payload.optString("authNonce", ""), android.util.Base64.NO_WRAP);
                byte[] transcript = com.jeevesh415.blutoothconnector.security.SessionAuthenticator.transcript(
                        localKey, localNonce, remoteKey, remoteNonce);
                byte[] signature = com.jeevesh415.blutoothconnector.security.SessionAuthenticator.sign(this, transcript);
                writeFrame(new JSONObject()
                        .put("v", 1).put("type", "AUTH").put("seq", 2).put("ts", System.currentTimeMillis())
                        .put("payload", new JSONObject()
                                .put("identityKey", android.util.Base64.encodeToString(localKey, android.util.Base64.NO_WRAP))
                                .put("signature", android.util.Base64.encodeToString(signature, android.util.Base64.NO_WRAP))));
            } else if ("AUTH".equals(type) && remoteKey != null && remoteNonce != null) {
                byte[] transcript = com.jeevesh415.blutoothconnector.security.SessionAuthenticator.transcript(
                        localKey, localNonce, remoteKey, remoteNonce);
                byte[] signature = android.util.Base64.decode(payload.optString("signature", ""), android.util.Base64.NO_WRAP);
                if (!com.jeevesh415.blutoothconnector.security.SessionAuthenticator.verify(remoteKey, transcript, signature)) {
                    throw new SecurityException("computer AUTH failed");
                }
                writeFrame(new JSONObject()
                        .put("v", 1).put("type", "AUTH_OK").put("seq", 3).put("ts", System.currentTimeMillis())
                        .put("payload", new JSONObject().put("fingerprint",
                                com.jeevesh415.blutoothconnector.security.SessionAuthenticator.publicKeyFingerprint(remoteKey))));
            } else if ("AUTH_OK".equals(type) || "CAPABILITIES".equals(type) || "PAIR_INTERNET".equals(type)) {
                authed = true;
            } else if ("HIVE_CHALLENGE".equals(type)) {
                String nonce = payload.optString("nonce", "");
                String controller = com.jeevesh415.blutoothconnector.internet.HiveNetBridge.endpointId();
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
                proved = true;
                authed = true;
            }
        }
        if (!authed) throw new IllegalStateException("computer did not finish authentication");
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

    private void drainReplies(IrohSessionStream stream) {
        try {
            DataInputStream in = new DataInputStream(stream.input());
            while (streaming) {
                int len = in.readInt();
                if (len <= 0 || len > 64 * 1024) break;
                byte[] buf = new byte[len];
                in.readFully(buf);
            }
        } catch (Exception ignored) {}
    }

    private boolean onScreenTouch(android.view.View v, MotionEvent event) {
        if (event.getAction() == MotionEvent.ACTION_DOWN) {
            downX = event.getX();
            downY = event.getY();
        } else if (event.getAction() == MotionEvent.ACTION_UP) {
            float[] start = mapToImage(downX, downY);
            float[] mapped = mapToImage(event.getX(), event.getY());
            if (mapped == null) return true;
            float dx = event.getX() - downX;
            float dy = event.getY() - downY;
            if (start != null && (dx * dx + dy * dy) > 400f) sendSwipe(start, mapped);
            else sendClick(mapped[0], mapped[1], "left");
        }
        return true;
    }

    private float[] mapToImage(float x, float y) {
        if (lastBitmap == null || screen.getWidth() <= 0 || screen.getHeight() <= 0) return null;
        RectF bounds = new RectF(0, 0, lastBitmap.getWidth(), lastBitmap.getHeight());
        screen.getImageMatrix().mapRect(bounds);
        if (bounds.width() <= 1 || bounds.height() <= 1) {
            float viewW = screen.getWidth();
            float viewH = screen.getHeight();
            float scale = Math.min(viewW / lastBitmap.getWidth(), viewH / lastBitmap.getHeight());
            float drawW = lastBitmap.getWidth() * scale;
            float drawH = lastBitmap.getHeight() * scale;
            float left = (viewW - drawW) / 2f;
            float top = (viewH - drawH) / 2f;
            bounds.set(left, top, left + drawW, top + drawH);
        }
        if (!bounds.contains(x, y)) return null;
        return new float[] {
                (x - bounds.left) / bounds.width(),
                (y - bounds.top) / bounds.height()
        };
    }

    private Button actionButton(String label, Runnable action) {
        Button button = new Button(this);
        button.setText(label);
        button.setOnClickListener(v -> action.run());
        return button;
    }

    private void sendSwipe(float[] start, float[] end) {
        try {
            sendCommand("remote.control", "input", new JSONObject()
                    .put("type", "swipe")
                    .put("x1", start[0]).put("y1", start[1])
                    .put("x2", end[0]).put("y2", end[1])
                    .put("durationMs", 250));
        } catch (Exception ignored) {}
    }

    private void sendClick(float x, float y, String button) {
        try {
            sendCommand("remote.control", "input", new JSONObject()
                    .put("type", "tap")
                    .put("button", button)
                    .put("x", x)
                    .put("y", y));
        } catch (Exception ignored) {}
    }

    private void sendScroll(int dx, int dy) {
        try {
            sendCommand("remote.control", "input", new JSONObject()
                    .put("type", "scroll")
                    .put("dx", dx)
                    .put("dy", dy));
        } catch (Exception ignored) {}
    }

    private void sendPhoneAction(String type) {
        try {
            sendCommand("remote.control", "input", new JSONObject().put("type", type));
        } catch (Exception ignored) {}
    }

    private void sendKey(String key) {
        try {
            sendCommand("remote.control", "input", new JSONObject()
                    .put("type", "key")
                    .put("key", key));
        } catch (Exception ignored) {}
    }

    private void sendText(String text) {
        try {
            sendCommand("remote.control", "input", new JSONObject()
                    .put("type", "text")
                    .put("text", text));
        } catch (Exception ignored) {}
    }

    private void sendCommand(String capability, String operation, JSONObject arguments) {
        DataOutputStream out = controlOut;
        if (out == null) return;
        new Thread(() -> {
            try {
                JSONObject payload = new JSONObject()
                        .put("capability", capability)
                        .put("operation", operation)
                        .put("requestId", Long.toString(System.nanoTime()));
                if (arguments != null) payload.put("arguments", arguments);
                JSONObject frame = new JSONObject()
                        .put("v", 1)
                        .put("type", "COMMAND")
                        .put("seq", System.nanoTime())
                        .put("ts", System.currentTimeMillis())
                        .put("payload", payload);
                byte[] bytes = frame.toString().getBytes(StandardCharsets.UTF_8);
                synchronized (out) {
                    out.writeInt(bytes.length);
                    out.write(bytes);
                    out.flush();
                }
            } catch (Exception error) {
                runOnUiThread(() -> status.setText("Control failed: " + error.getMessage()));
            }
        }, "desktop-viewer-cmd").start();
    }
}
