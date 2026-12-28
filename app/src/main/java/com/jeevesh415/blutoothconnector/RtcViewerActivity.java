package com.jeevesh415.blutoothconnector;

import android.app.Activity;
import android.content.ComponentName;
import android.content.Intent;
import android.content.ServiceConnection;
import android.graphics.Color;
import android.graphics.PointF;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.os.IBinder;
import android.view.Gravity;
import android.view.MotionEvent;
import android.view.View;
import android.view.ViewConfiguration;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

import com.jeevesh415.blutoothconnector.media.RtcPeerManager;
import com.jeevesh415.blutoothconnector.transport.DeviceSession;
import com.jeevesh415.blutoothconnector.transport.MultiDeviceManager;
import com.jeevesh415.blutoothconnector.ui.HiveUi;

import org.json.JSONObject;
import org.webrtc.EglBase;
import org.webrtc.RendererCommon;
import org.webrtc.SurfaceViewRenderer;
import org.webrtc.VideoSink;
import org.webrtc.VideoTrack;

import java.util.concurrent.atomic.AtomicLong;

/**
 * Full-screen remote viewer/controller.
 */
public final class RtcViewerActivity extends Activity {
    private static final int ACCENT = 0xFF58D6FF;
    private static final int LIVE = 0xFF5BE38A;
    private static final int DANGER = 0xFFFF6B6B;

    private final Object renderLock = new Object();
    private volatile boolean released;
    private volatile SurfaceViewRenderer renderer;
    private TextView status;
    private TextView connectionBadge;
    private TextView liveDot;
    private CheckBox controlToggle;
    private ServiceConnection connection;
    private boolean serviceBound;
    private volatile ConnectionService service;
    private volatile MultiDeviceManager peers;
    private volatile String peerAddress;
    private RtcPeerManager.Listener rtcListener;
    private float downX;
    private float downY;
    private long downAt;
    private int touchSlop;

    private EglBase eglBase;
    private VideoTrack activeTrack;
    private VideoSink activeSink;
    private final AtomicLong remoteDims = new AtomicLong((1280L << 32) | 720L);
    private boolean audioMuted;
    private boolean streamPaused;
    private int qualityIdx = 1; // 0=480p@24, 1=720p@30, 2=1080p@30

    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        touchSlop = ViewConfiguration.get(this).getScaledTouchSlop();
        String requestedPeer = getIntent().getStringExtra("peer_address");
        if (requestedPeer != null && !requestedPeer.isEmpty()) {
            peerAddress = requestedPeer;
        }

        HiveUi.styleSystemBars(this, Color.BLACK);
        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(Color.BLACK);

        renderer = new SurfaceViewRenderer(this);
        root.addView(renderer, new FrameLayout.LayoutParams(-1, -1));

        FrameLayout overlay = new FrameLayout(this);
        HiveUi.applyEdgeToEdgeInsets(overlay, 0, 0, 0, 0);
        root.addView(overlay, new FrameLayout.LayoutParams(-1, -1));

        LinearLayout peerCard = new LinearLayout(this);
        peerCard.setOrientation(LinearLayout.VERTICAL);
        peerCard.setPadding(dp(16), dp(12), dp(16), dp(12));
        peerCard.setBackground(roundBackground(0xCC101820, dp(18), 0x443B5664));

        TextView eyebrow = label("REMOTE DEVICE", 10, 0xFF8EA7B4);
        eyebrow.setLetterSpacing(0.14f);
        peerCard.addView(eyebrow);

        connectionBadge = label("Connecting…", 13, Color.WHITE);
        peerCard.addView(connectionBadge);

        LinearLayout.LayoutParams peerParams = new LinearLayout.LayoutParams(-2, -2);
        peerParams.topMargin = dp(4);
        peerCard.addView(label("SCREEN + CONTROL", 10, ACCENT), peerParams);

        FrameLayout.LayoutParams peerCardParams =
                new FrameLayout.LayoutParams(-2, -2, Gravity.TOP | Gravity.START);
        peerCardParams.setMargins(dp(16), dp(14), dp(16), 0);
        overlay.addView(peerCard, peerCardParams);

        LinearLayout livePill = new LinearLayout(this);
        livePill.setGravity(Gravity.CENTER_VERTICAL);
        livePill.setPadding(dp(12), dp(7), dp(12), dp(7));
        livePill.setBackground(roundBackground(0xCC101820, dp(20), 0x443B5664));

        liveDot = label("●", 10, ACCENT);
        livePill.addView(liveDot);

        status = label("Starting secure stream…", 11, Color.WHITE);
        LinearLayout.LayoutParams statusTextParams = new LinearLayout.LayoutParams(-2, -2);
        statusTextParams.leftMargin = dp(6);
        livePill.addView(status, statusTextParams);

        FrameLayout.LayoutParams liveParams =
                new FrameLayout.LayoutParams(-2, -2, Gravity.TOP | Gravity.CENTER_HORIZONTAL);
        liveParams.topMargin = dp(18);
        overlay.addView(livePill, liveParams);

        LinearLayout palette = new LinearLayout(this);
        palette.setOrientation(LinearLayout.VERTICAL);
        palette.setGravity(Gravity.CENTER_HORIZONTAL);
        palette.setPadding(dp(7), dp(8), dp(7), dp(8));

        controlToggle = new CheckBox(this);
        controlToggle.setText("CTRL");
        controlToggle.setTextColor(Color.WHITE);
        controlToggle.setTextSize(9);
        controlToggle.setGravity(Gravity.CENTER);
        controlToggle.setButtonTintList(android.content.res.ColorStateList.valueOf(ACCENT));
        controlToggle.setChecked(true);
        controlToggle.setPadding(0, 0, 0, dp(4));
        palette.addView(controlToggle);

        LinearLayout back = vectorTile(R.drawable.ic_back, "Back", Color.WHITE);
        back.setOnClickListener(v -> sendGlobal("back"));
        palette.addView(back, tileParams());

        LinearLayout home = vectorTile(R.drawable.ic_home, "Home", Color.WHITE);
        home.setOnClickListener(v -> sendGlobal("home"));
        palette.addView(home, tileParams());

        LinearLayout recents = vectorTile(R.drawable.ic_recents, "Recent", Color.WHITE);
        recents.setOnClickListener(v -> sendGlobal("recents"));
        palette.addView(recents, tileParams());

        LinearLayout lock = vectorTile(R.drawable.ic_lock, "Lock", Color.WHITE);
        lock.setOnClickListener(v -> sendGlobal("lock"));
        palette.addView(lock, tileParams());

        LinearLayout flipCam = vectorTile(R.drawable.ic_flip_cam, "Cam", HiveUi.CYAN);
        flipCam.setOnClickListener(v -> switchRemoteCameraAsync());
        palette.addView(flipCam, tileParams());

        LinearLayout audioBtn = vectorTile(R.drawable.ic_mic, "Audio", HiveUi.VIOLET);
        audioBtn.setOnClickListener(v -> toggleAudioMute(audioBtn));
        palette.addView(audioBtn, tileParams());

        LinearLayout shotBtn = vectorTile(R.drawable.ic_screenshot, "Shot", HiveUi.GREEN);
        shotBtn.setOnClickListener(v -> captureScreenshot());
        palette.addView(shotBtn, tileParams());

        LinearLayout pauseBtn = vectorTile(R.drawable.ic_pause, "Pause", HiveUi.AMBER);
        pauseBtn.setOnClickListener(v -> togglePrivacyPause(pauseBtn));
        palette.addView(pauseBtn, tileParams());

        LinearLayout qualBtn = vectorTile(R.drawable.ic_hd, "720p", ACCENT);
        qualBtn.setOnClickListener(v -> cycleQuality(qualBtn));
        palette.addView(qualBtn, tileParams());

        ScrollView paletteScroll = new ScrollView(this);
        paletteScroll.setVerticalScrollBarEnabled(false);
        paletteScroll.setBackground(roundBackground(0xD90E1626, dp(22), 0x553B566F));
        paletteScroll.addView(palette);

        FrameLayout.LayoutParams paletteParams =
                new FrameLayout.LayoutParams(dp(72), -2, Gravity.END | Gravity.CENTER_VERTICAL);
        paletteParams.setMargins(0, dp(72), dp(10), dp(86));
        overlay.addView(paletteScroll, paletteParams);

        LinearLayout rail = new LinearLayout(this);
        rail.setGravity(Gravity.CENTER_VERTICAL);
        rail.setPadding(dp(10), dp(8), dp(10), dp(8));
        rail.setBackground(roundBackground(0xE60E1626, dp(22), 0x553B566F));

        LinearLayout stop = vectorTile(R.drawable.ic_stop, "Stop", DANGER);
        stop.setOnClickListener(v -> stopRemoteStreamAsync());
        rail.addView(stop, railParams(0, 1f));

        TextView hint = label("Tap or drag the screen", 11, 0xFFB0C2D8);
        hint.setGravity(Gravity.CENTER);
        rail.addView(hint, railParams(0, 2.5f));

        LinearLayout disconnect = vectorTile(R.drawable.ic_close, "Close", Color.WHITE);
        disconnect.setOnClickListener(v -> finish());
        rail.addView(disconnect, railParams(0, 1f));

        FrameLayout.LayoutParams railLayout =
                new FrameLayout.LayoutParams(-1, -2, Gravity.BOTTOM);
        railLayout.setMargins(dp(12), 0, dp(12), dp(14));
        overlay.addView(rail, railLayout);

        setContentView(root);

        eglBase = EglBase.create();
        renderer.init(eglBase.getEglBaseContext(), null);
        renderer.setEnableHardwareScaler(true);
        renderer.setMirror(false);
        renderer.setScalingType(RendererCommon.ScalingType.SCALE_ASPECT_FIT);
        renderer.setOnTouchListener(this::handleTouch);

        bindConnectionService();
    }

    private void bindConnectionService() {
        connection = new ServiceConnection() {
            @Override public void onServiceConnected(ComponentName name, IBinder binder) {
                ConnectionService.LocalBinder local = (ConnectionService.LocalBinder) binder;
                service = local.service();
                peers = service == null ? null : service.peers();
                if (peerAddress == null && peers != null && !peers.sessions().isEmpty()) {
                    peerAddress = peers.sessions().iterator().next().address();
                }

                rtcListener = new RtcPeerManager.Listener() {
                    @Override public void onRemoteVideo(String peer, VideoTrack track) {
                        if (peerAddress == null) peerAddress = peer;
                        if (peer == null || !peer.equals(peerAddress) || released) return;
                        runOnUiThread(() -> {
                            if (!isFinishing() && !isDestroyed()) attachTrack(track, peer);
                        });
                    }

                    @Override public void onState(String peer, String state) {
                        if (peerAddress != null && peer != null && !peer.equals(peerAddress)) return;
                        runOnUiThread(() -> {
                            if (!isFinishing() && !isDestroyed()) updateState(peer, state);
                        });
                    }

                    @Override public void onError(String peer, Exception error) {
                        if (peerAddress != null && peer != null && !peer.equals(peerAddress)) return;
                        runOnUiThread(() -> {
                            if (isFinishing() || isDestroyed()) return;
                            if (connectionBadge != null) {
                                connectionBadge.setText((peer == null ? "Peer" : peer) + "  •  ERROR");
                            }
                            if (liveDot != null) liveDot.setTextColor(DANGER);
                            if (status != null) {
                                String msg = error == null ? null : error.getMessage();
                                status.setText(msg == null || msg.isEmpty() ? "Stream error" : msg);
                            }
                        });
                    }
                };
                if (service != null) {
                    service.rtc().setListener(rtcListener);
                }

                status.setText(
                        peerAddress == null
                                ? "Waiting for a connected publisher…"
                                : "Waiting for screen stream…");
            }

            @Override public void onServiceDisconnected(ComponentName name) {
                service = null;
                peers = null;
                if (connectionBadge != null) connectionBadge.setText("Disconnected");
                if (liveDot != null) liveDot.setTextColor(DANGER);
            }
        };

        try {
            serviceBound = ConnectionService.attach(this, connection);
        } catch (Exception error) {
            status.setText("Connection service error");
        }
    }

    private void updateState(String peer, String state) {
        String s = state == null ? "" : state;
        String upper = s.toUpperCase(java.util.Locale.US);
        if (connectionBadge != null) connectionBadge.setText((peer == null ? "Peer" : peer) + "  •  " + s);
        if (status != null) status.setText(s);
        if (liveDot != null) {
            if (upper.contains("FAIL") || upper.contains("CLOSE") || upper.contains("STOP") || upper.contains("DISCONNECT")) {
                liveDot.setTextColor(DANGER);
            } else if (upper.contains("CONNECTED") || upper.contains("LIVE")) {
                liveDot.setTextColor(LIVE);
            } else {
                liveDot.setTextColor(ACCENT);
            }
        }
    }

    private void attachTrack(VideoTrack track, String peer) {
        synchronized (renderLock) {
            if (released || renderer == null || track == null) return;
            if (activeTrack != null && activeSink != null) {
                try { activeTrack.removeSink(activeSink); } catch (Exception ignored) {}
            }
            activeTrack = track;
            activeSink = frame -> {
                if (frame == null) return;
                synchronized (renderLock) {
                    if (released || renderer == null) return;
                    long rw = Math.max(1, frame.getRotatedWidth());
                    long rh = Math.max(1, frame.getRotatedHeight());
                    remoteDims.set((rw << 32) | (rh & 0xFFFFFFFFL));
                    renderer.onFrame(frame);
                }
            };
            track.addSink(activeSink);
        }

        if (connectionBadge != null) connectionBadge.setText(peer + "  •  LIVE");
        if (liveDot != null) liveDot.setTextColor(LIVE);
        if (status != null) status.setText("Screen live  •  control ready");
    }

    private PointF mapToRemote(View view, float x, float y) {
        float viewWidth = Math.max(1, view.getWidth());
        float viewHeight = Math.max(1, view.getHeight());
        long dims = remoteDims.get();
        float rw = Math.max(1, (int) (dims >>> 32));
        float rh = Math.max(1, (int) (dims & 0xFFFFFFFFL));
        float aspect = rw / rh;

        float contentWidth = viewWidth;
        float contentHeight = viewWidth / aspect;
        if (contentHeight > viewHeight) {
            contentHeight = viewHeight;
            contentWidth = viewHeight * aspect;
        }

        float left = (viewWidth - contentWidth) / 2f;
        float top = (viewHeight - contentHeight) / 2f;
        if (x < left || x > left + contentWidth || y < top || y > top + contentHeight) {
            return null; // Ignore touches inside letterbox bars.
        }
        float nx = clamp((x - left) / Math.max(1f, contentWidth), 0f, 1f);
        float ny = clamp((y - top) / Math.max(1f, contentHeight), 0f, 1f);
        return new PointF(nx * rw, ny * rh);
    }

    private boolean handleTouch(View view, MotionEvent event) {
        ConnectionService localService = service;
        String peer = peerAddress;
        if (localService == null || peer == null) return true;
        if (controlToggle != null && !controlToggle.isChecked()) return true;

        float x = clamp(event.getX(), 0, view.getWidth());
        float y = clamp(event.getY(), 0, view.getHeight());

        try {
            if (event.getActionMasked() == MotionEvent.ACTION_DOWN) {
                downX = x;
                downY = y;
                downAt = System.currentTimeMillis();
                return true;
            }
            if (event.getActionMasked() == MotionEvent.ACTION_UP) {
                PointF start = mapToRemote(view, downX, downY);
                PointF end = mapToRemote(view, x, y);
                if (start == null || end == null) return true;
                long duration = System.currentTimeMillis() - downAt;

                JSONObject command;
                if (Math.hypot(x - downX, y - downY) < touchSlop) {
                    command = new JSONObject()
                            .put("type", "tap")
                            .put("x", end.x)
                            .put("y", end.y);
                } else {
                    command = new JSONObject()
                            .put("type", "swipe")
                            .put("x1", start.x)
                            .put("y1", start.y)
                            .put("x2", end.x)
                            .put("y2", end.y)
                            .put("durationMs", Math.max(10, Math.min(2000, duration)));
                }
                localService.rtc().sendControl(peer, command);
                return true;
            }
        } catch (Exception error) {
            if (status != null) status.setText("Control error");
        }
        return true;
    }

    private void sendGlobal(String type) {
        ConnectionService localService = service;
        String peer = peerAddress;
        if (localService == null || peer == null) {
            if (status != null) status.setText("Peer is not connected");
            return;
        }
        if (controlToggle != null && !controlToggle.isChecked()) {
            if (status != null) status.setText("Turn CTRL on first");
            return;
        }
        try {
            localService.rtc().sendControl(peer, new JSONObject().put("type", type));
            if (status != null) status.setText("Sent " + type);
        } catch (Exception error) {
            if (status != null) status.setText("Control error");
        }
    }

    private void toggleAudioMute(LinearLayout btn) {
        ConnectionService localService = service;
        String peer = peerAddress;
        if (localService == null || peer == null) {
            if (status != null) status.setText("No active stream");
            return;
        }
        audioMuted = !audioMuted;
        localService.rtc().setRemoteAudioEnabled(peer, !audioMuted);
        updateVectorTile(
                btn,
                audioMuted ? R.drawable.ic_mic_off : R.drawable.ic_mic,
                audioMuted ? "Muted" : "Audio",
                audioMuted ? DANGER : HiveUi.VIOLET);
        if (status != null) status.setText(audioMuted ? "Remote audio muted" : "Remote audio unmuted");
    }

    private void togglePrivacyPause(LinearLayout btn) {
        ConnectionService localService = service;
        MultiDeviceManager localPeers = peers;
        String peer = peerAddress;
        if (localService == null || localPeers == null || peer == null) {
            if (status != null) status.setText("No active stream");
            return;
        }
        DeviceSession session = localPeers.session(peer);
        if (session == null) {
            if (status != null) status.setText("Peer disconnected");
            return;
        }
        final boolean next = !streamPaused;
        streamPaused = next;
        updateVectorTile(
                btn,
                next ? R.drawable.ic_play : R.drawable.ic_pause,
                next ? "Resume" : "Pause",
                next ? LIVE : HiveUi.AMBER);
        Thread t = new Thread(() -> {
            try {
                localService.rtc().requestPause(session, next);
                runOnUiThread(() -> {
                    if (!isFinishing() && !isDestroyed() && status != null) {
                        status.setText(next ? "Stream paused (privacy)" : "Stream resumed");
                    }
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    if (!isFinishing() && !isDestroyed() && status != null) {
                        status.setText("Pause failed");
                    }
                });
            }
        }, "rtc-pause");
        t.setDaemon(true);
        t.start();
    }

    private void cycleQuality(LinearLayout btn) {
        ConnectionService localService = service;
        MultiDeviceManager localPeers = peers;
        String peer = peerAddress;
        if (localService == null || localPeers == null || peer == null) {
            if (status != null) status.setText("No active stream");
            return;
        }
        DeviceSession session = localPeers.session(peer);
        if (session == null) {
            if (status != null) status.setText("Peer disconnected");
            return;
        }
        qualityIdx = (qualityIdx + 1) % 3;
        final int w = qualityIdx == 0 ? 854 : (qualityIdx == 1 ? 1280 : 1920);
        final int h = qualityIdx == 0 ? 480 : (qualityIdx == 1 ? 720 : 1080);
        final int fps = qualityIdx == 0 ? 24 : 30;
        final String label = qualityIdx == 0 ? "480p" : (qualityIdx == 1 ? "720p" : "1080p");
        updateVectorTile(btn, R.drawable.ic_hd, label, ACCENT);
        Thread t = new Thread(() -> {
            try {
                localService.rtc().requestQuality(session, w, h, fps);
                runOnUiThread(() -> {
                    if (!isFinishing() && !isDestroyed() && status != null) {
                        status.setText("Requested " + label + " @ " + fps + "fps");
                    }
                });
            } catch (Exception e) {
                runOnUiThread(() -> {
                    if (!isFinishing() && !isDestroyed() && status != null) {
                        status.setText("Quality change failed");
                    }
                });
            }
        }, "rtc-quality");
        t.setDaemon(true);
        t.start();
    }

    private void captureScreenshot() {
        final SurfaceViewRenderer view = renderer;
        if (view == null || view.getWidth() <= 0 || view.getHeight() <= 0) {
            if (status != null) status.setText("No video frame to capture");
            return;
        }
        final android.graphics.Bitmap bmp = android.graphics.Bitmap.createBitmap(
                view.getWidth(), view.getHeight(), android.graphics.Bitmap.Config.ARGB_8888);
        android.view.PixelCopy.request(
                view,
                bmp,
                result -> {
                    if (result != android.view.PixelCopy.SUCCESS) {
                        bmp.recycle();
                        runOnUiThread(() -> {
                            if (!isFinishing() && !isDestroyed() && status != null) {
                                status.setText("Screenshot failed (" + result + ")");
                            }
                        });
                        return;
                    }
                    Thread saver = new Thread(() -> {
                        try {
                            java.io.File dir = getExternalFilesDir(android.os.Environment.DIRECTORY_PICTURES);
                            if (dir == null) dir = new java.io.File(getFilesDir(), "screenshots");
                            if (!dir.exists()) dir.mkdirs();
                            java.io.File out = new java.io.File(dir, "hive-shot-" + System.currentTimeMillis() + ".png");
                            try (java.io.FileOutputStream fos = new java.io.FileOutputStream(out)) {
                                bmp.compress(android.graphics.Bitmap.CompressFormat.PNG, 95, fos);
                            }
                            runOnUiThread(() -> {
                                if (!isFinishing() && !isDestroyed() && status != null) {
                                    status.setText("Saved " + out.getName());
                                }
                            });
                        } catch (Exception e) {
                            runOnUiThread(() -> {
                                if (!isFinishing() && !isDestroyed() && status != null) {
                                    status.setText("Save failed: " + e.getMessage());
                                }
                            });
                        } finally {
                            bmp.recycle();
                        }
                    }, "rtc-shot-save");
                    saver.setDaemon(true);
                    saver.start();
                },
                new android.os.Handler(android.os.Looper.getMainLooper()));
    }

    private void switchRemoteCameraAsync() {
        final ConnectionService localService = service;
        final MultiDeviceManager localPeers = peers;
        final String peer = peerAddress;
        if (localService == null || localPeers == null || peer == null) {
            if (status != null) status.setText("No active remote stream");
            return;
        }
        final DeviceSession session = localPeers.session(peer);
        if (session == null) {
            if (status != null) status.setText("Peer is no longer connected");
            return;
        }
        Thread t = new Thread(() -> {
            try {
                localService.rtc().requestSwitchCamera(session);
                runOnUiThread(() -> {
                    if (!isFinishing() && !isDestroyed() && status != null) {
                        status.setText("Switching remote camera…");
                    }
                });
            } catch (Exception error) {
                runOnUiThread(() -> {
                    if (!isFinishing() && !isDestroyed() && status != null) {
                        status.setText("Could not switch camera");
                    }
                });
            }
        }, "rtc-cam-flip");
        t.setDaemon(true);
        t.start();
    }

    private void stopRemoteStreamAsync() {
        final ConnectionService localService = service;
        final MultiDeviceManager localPeers = peers;
        final String peer = peerAddress;
        if (localService == null || localPeers == null || peer == null) {
            if (status != null) status.setText("No active remote stream");
            return;
        }
        final DeviceSession session = localPeers.session(peer);
        if (session == null) {
            if (status != null) status.setText("Peer is no longer connected");
            return;
        }
        Thread stopThread = new Thread(() -> {
            try {
                localService.rtc().requestStop(session);
                runOnUiThread(() -> {
                    if (!isFinishing() && !isDestroyed()) {
                        if (liveDot != null) liveDot.setTextColor(DANGER);
                        if (status != null) status.setText("Remote stream stopped");
                    }
                });
            } catch (Exception error) {
                runOnUiThread(() -> {
                    if (!isFinishing() && !isDestroyed() && status != null) {
                        status.setText("Could not stop stream");
                    }
                });
            }
        }, "rtc-stop");
        stopThread.setDaemon(true);
        stopThread.start();
    }

    private LinearLayout vectorTile(int iconRes, String labelText, int tintColor) {
        LinearLayout tile = new LinearLayout(this);
        tile.setOrientation(LinearLayout.VERTICAL);
        tile.setGravity(Gravity.CENTER);
        tile.setPadding(dp(4), dp(6), dp(4), dp(5));
        tile.setClickable(true);
        tile.setFocusable(true);
        tile.setContentDescription(labelText);
        tile.setBackground(HiveUi.rippleCard(0x401E293B, dp(14), 0x44475569, dp(1)));

        ImageView icon = new ImageView(this);
        icon.setImageResource(iconRes);
        icon.setImageTintList(android.content.res.ColorStateList.valueOf(tintColor));
        icon.setScaleType(ImageView.ScaleType.FIT_CENTER);
        int ip = dp(18);
        tile.addView(icon, new LinearLayout.LayoutParams(ip, ip));

        TextView text = new TextView(this);
        text.setText(labelText);
        text.setTextColor(Color.WHITE);
        text.setTextSize(9);
        text.setGravity(Gravity.CENTER);
        text.setMaxLines(1);
        text.setPadding(0, dp(2), 0, 0);
        tile.addView(text);
        return tile;
    }

    private void updateVectorTile(LinearLayout tile, int iconRes, String labelText, int tintColor) {
        if (tile == null || tile.getChildCount() < 2) return;
        if (tile.getChildAt(0) instanceof ImageView) {
            ImageView icon = (ImageView) tile.getChildAt(0);
            icon.setImageResource(iconRes);
            icon.setImageTintList(android.content.res.ColorStateList.valueOf(tintColor));
        }
        if (tile.getChildAt(1) instanceof TextView) {
            ((TextView) tile.getChildAt(1)).setText(labelText);
        }
        tile.setContentDescription(labelText);
    }

    private LinearLayout.LayoutParams tileParams() {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(-1, -2);
        p.bottomMargin = dp(5);
        return p;
    }

    private LinearLayout.LayoutParams railParams(int width, float weight) {
        LinearLayout.LayoutParams p = new LinearLayout.LayoutParams(width, -2);
        p.weight = weight;
        p.setMargins(dp(3), 0, dp(3), 0);
        return p;
    }

    private TextView label(String text, float size, int color) {
        TextView v = new TextView(this);
        v.setText(text);
        v.setTextColor(color);
        v.setTextSize(size);
        return v;
    }

    private GradientDrawable roundBackground(int color, float radiusPx, int strokeColor) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(color);
        d.setCornerRadius(radiusPx);
        d.setStroke(dp(1), strokeColor);
        return d;
    }

    private int dp(int value) {
        return Math.round(value * getResources().getDisplayMetrics().density);
    }

    private static float clamp(float v, float min, float max) {
        return Math.max(min, Math.min(max, v));
    }

    @Override protected void onDestroy() {
        if (service != null && rtcListener != null) {
            try { service.rtc().clearListener(rtcListener); } catch (Exception ignored) {}
        }
        if (isFinishing()) {
            stopRemoteStreamAsync();
        }
        synchronized (renderLock) {
            released = true;
            if (activeTrack != null && activeSink != null) {
                try { activeTrack.removeSink(activeSink); } catch (Exception ignored) {}
            }
            activeTrack = null;
            activeSink = null;
            if (renderer != null) {
                try { renderer.release(); } catch (Exception ignored) {}
                renderer = null;
            }
            if (eglBase != null) {
                try { eglBase.release(); } catch (Exception ignored) {}
                eglBase = null;
            }
        }
        if (serviceBound && connection != null) {
            try { unbindService(connection); } catch (Exception ignored) {}
            serviceBound = false;
        }
        service = null;
        peers = null;
        super.onDestroy();
    }
}
