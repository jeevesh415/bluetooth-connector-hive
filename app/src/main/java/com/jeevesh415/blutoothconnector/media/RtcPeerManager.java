package com.jeevesh415.blutoothconnector.media;

import android.content.Context;
import android.content.Intent;

import com.jeevesh415.blutoothconnector.control.RemoteControlAuthorization;
import com.jeevesh415.blutoothconnector.control.RemoteInputAccessibilityService;
import com.jeevesh415.blutoothconnector.protocol.ControlReplayGuard;
import com.jeevesh415.blutoothconnector.protocol.Frame;
import com.jeevesh415.blutoothconnector.protocol.Protocol;
import com.jeevesh415.blutoothconnector.transport.DeviceSession;

import org.json.JSONObject;
import org.webrtc.IceCandidate;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;

/**
 * Couples Bluetooth RFCOMM / TCP signaling to WebRTC real-time media.
 *
 * Remote input is an explicitly authorized capability. Pairing alone does
 * not grant Accessibility-backed control.
 */
public final class RtcPeerManager implements AutoCloseable {
    private static final int CONTROL_VERSION = 3;
    private static final int MAX_CONTROL_BYTES = 8192;

    public interface Listener {
        void onRemoteVideo(String peerAddress, org.webrtc.VideoTrack track);
        void onState(String peerAddress, String state);
        void onError(String peerAddress, Exception error);
    }

    private static final class PeerState {
        final String peer;
        final String sessionId;
        final LowLatencyRtcEngine engine;
        // Separate replay guards per transport channel because RFCOMM/TCP and DataChannel lack cross-order guarantees.
        final ControlReplayGuard inboundSignalingControl = new ControlReplayGuard();
        final ControlReplayGuard inboundDataChannelControl = new ControlReplayGuard();
        final AtomicLong outboundControl = new AtomicLong();
        final Object sendLock = new Object();
        volatile org.webrtc.VideoTrack lastRemoteVideo;

        PeerState(String peer, String sessionId, LowLatencyRtcEngine engine) {
            this.peer = peer;
            this.sessionId = sessionId;
            this.engine = engine;
        }
    }

    private final Context context;
    private final CopyOnWriteArrayList<Listener> listeners = new CopyOnWriteArrayList<>();
    private final AtomicBoolean closed = new AtomicBoolean();
    private final Object lifecycleLock = new Object();
    private final Map<String, PeerState> peers = new ConcurrentHashMap<>();

    public RtcPeerManager(Context context, Listener listener) {
        this.context = context.getApplicationContext();
        if (listener != null) {
            this.listeners.add(listener);
        }
        LowLatencyRtcEngine.initialize(this.context);
    }

    public void addListener(Listener listener) {
        if (listener == null) return;
        listeners.addIfAbsent(listener);
        for (PeerState state : peers.values()) {
            org.webrtc.VideoTrack track = state.lastRemoteVideo;
            if (track == null) continue;
            try {
                listener.onRemoteVideo(state.peer, track);
            } catch (Exception ignored) {}
        }
    }

    public void removeListener(Listener listener) {
        if (listener != null) {
            listeners.remove(listener);
        }
    }

    /** Kept for backward compatibility; adds rather than overwriting service listeners. */
    public void setListener(Listener listener) {
        addListener(listener);
    }

    /** Kept for backward compatibility; removes only the specified listener. */
    public void clearListener(Listener expected) {
        removeListener(expected);
    }

    private void notifyRemoteVideo(String peer, org.webrtc.VideoTrack track) {
        for (Listener l : listeners) {
            try { l.onRemoteVideo(peer, track); } catch (Exception ignored) {}
        }
    }

    private void notifyState(String peer, String state) {
        for (Listener l : listeners) {
            try { l.onState(peer, state); } catch (Exception ignored) {}
        }
    }

    private void notifyError(String peer, Exception error) {
        for (Listener l : listeners) {
            try { l.onError(peer, error); } catch (Exception ignored) {}
        }
    }

    public void sendControl(String peerAddress, JSONObject command) {
        if (closed.get()) throw new IllegalStateException("RTC manager closed");
        if (command == null) throw new IllegalArgumentException("command");
        PeerState state = peers.get(peerAddress);
        if (state == null) throw new IllegalStateException("RTC session not found");

        synchronized (state.sendLock) {
            long seq = state.outboundControl.incrementAndGet();
            final String text;
            try {
                JSONObject envelope = new JSONObject()
                        .put("v", CONTROL_VERSION)
                        .put("sid", state.sessionId)
                        .put("seq", seq)
                        .put("command", command);
                text = envelope.toString();
            } catch (org.json.JSONException error) {
                throw new IllegalStateException("Could not encode control message", error);
            }
            if (text.length() > MAX_CONTROL_BYTES
                    || text.getBytes(StandardCharsets.UTF_8).length > MAX_CONTROL_BYTES) {
                throw new IllegalArgumentException("Control message too large");
            }
            state.engine.sendControl(text);
        }
    }

    public void startPublisher(DeviceSession session,
                               Intent projectionData,
                               int width,
                               int height,
                               int fps) {
        if (session == null) throw new IllegalArgumentException("session");
        final String peer = session.address();
        PeerState state = replacePeerSession(session, UUID.randomUUID().toString());
        try {
            state.engine.addMicrophone();
            state.engine.startScreen(projectionData, width, height, fps);
            state.engine.createControlChannel();
            state.engine.createOffer();
        } catch (Exception error) {
            cleanupFailedSession(state);
            notifyError(peer, error);
            throw asRuntime(error, "Could not start screen publisher");
        }
    }

    public void startCameraPublisher(DeviceSession session,
                                     boolean preferBack,
                                     boolean includeMic,
                                     int width,
                                     int height,
                                     int fps) {
        if (session == null) throw new IllegalArgumentException("session");
        final String peer = session.address();
        PeerState state = replacePeerSession(session, UUID.randomUUID().toString());
        try {
            if (includeMic) {
                state.engine.addMicrophone();
            }
            state.engine.startCamera(preferBack, width, height, fps);
            state.engine.createControlChannel();
            state.engine.createOffer();
            notifyState(peer, preferBack ? "camera:back" : "camera:front");
        } catch (Exception error) {
            cleanupFailedSession(state);
            notifyError(peer, error);
            throw asRuntime(error, "Could not start camera publisher");
        }
    }

    public void requestRemoteCamera(DeviceSession session,
                                    boolean preferBack,
                                    int width,
                                    int height,
                                    int fps) {
        if (closed.get()) throw new IllegalStateException("RTC manager closed");
        if (session == null) throw new IllegalArgumentException("session");
        stopAndNotifyPeer(session, false);
        try {
            send(session, Protocol.RTC_CAMERA_START,
                    new JSONObject()
                            .put("facing", preferBack ? "back" : "front")
                            .put("width", width)
                            .put("height", height)
                            .put("fps", fps));
        } catch (org.json.JSONException error) {
            throw new IllegalStateException("Could not encode camera start request", error);
        }
    }

    public void requestSwitchCamera(DeviceSession session) {
        if (closed.get()) throw new IllegalStateException("RTC manager closed");
        if (session == null) throw new IllegalArgumentException("session");
        PeerState state = peers.get(session.address());
        try {
            JSONObject payload = new JSONObject();
            if (state != null) payload.put("sid", state.sessionId);
            send(session, Protocol.RTC_CAMERA_SWITCH, payload);
        } catch (org.json.JSONException error) {
            throw new IllegalStateException("Could not encode camera switch request", error);
        }
    }

    public void switchCamera(String peerAddress) {
        if (closed.get() || peerAddress == null) return;
        PeerState state = peers.get(peerAddress);
        if (state != null) {
            state.engine.switchCamera();
        }
    }

    /**
     * Starts a transparent, explicitly authorized microphone-only WebRTC stream.
     * Callers MUST verify {@code RECORD_AUDIO} permission, peer authorization, and
     * display a visible microphone foreground-service notification.
     */
    public void startAudioPublisher(DeviceSession session) {
        if (session == null) throw new IllegalArgumentException("session");
        final String peer = session.address();
        PeerState state = replacePeerSession(session, UUID.randomUUID().toString());
        try {
            state.engine.addMicrophone();
            state.engine.createControlChannel();
            state.engine.createOffer();
            notifyState(peer, "audio:live");
        } catch (Exception error) {
            cleanupFailedSession(state);
            notifyError(peer, error);
            throw asRuntime(error, "Could not start audio publisher");
        }
    }

    public void requestRemoteAudio(DeviceSession session) {
        if (closed.get()) throw new IllegalStateException("RTC manager closed");
        if (session == null) throw new IllegalArgumentException("session");
        stopAndNotifyPeer(session, false);
        send(session, Protocol.RTC_AUDIO_START, new JSONObject());
    }

    public void requestPause(DeviceSession session, boolean paused) {
        if (closed.get()) throw new IllegalStateException("RTC manager closed");
        if (session == null) throw new IllegalArgumentException("session");
        PeerState state = peers.get(session.address());
        try {
            JSONObject payload = new JSONObject().put("paused", paused);
            if (state != null) payload.put("sid", state.sessionId);
            send(session, Protocol.RTC_PAUSE, payload);
        } catch (org.json.JSONException error) {
            throw new IllegalStateException("Could not encode pause request", error);
        }
    }

    public void requestQuality(DeviceSession session, int width, int height, int fps) {
        if (closed.get()) throw new IllegalStateException("RTC manager closed");
        if (session == null) throw new IllegalArgumentException("session");
        PeerState state = peers.get(session.address());
        try {
            JSONObject payload = new JSONObject()
                    .put("width", width)
                    .put("height", height)
                    .put("fps", fps);
            if (state != null) payload.put("sid", state.sessionId);
            send(session, Protocol.RTC_QUALITY, payload);
        } catch (org.json.JSONException error) {
            throw new IllegalStateException("Could not encode quality request", error);
        }
    }

    public void setRemoteAudioEnabled(String peerAddress, boolean enabled) {
        if (closed.get() || peerAddress == null) return;
        PeerState state = peers.get(peerAddress);
        if (state != null) {
            state.engine.setRemoteAudioEnabled(enabled);
        }
    }

    public void setOutgoingPaused(String peerAddress, boolean paused) {
        if (closed.get() || peerAddress == null) return;
        PeerState state = peers.get(peerAddress);
        if (state != null) {
            state.engine.setOutgoingPaused(paused);
        }
    }

    public void handle(DeviceSession session, Frame frame) {
        if (session == null || frame == null) return;
        final String peer = session.address();
        try {
            switch (frame.type) {
                case Protocol.RTC_OFFER: {
                    String offerSessionId = requireSessionId(frame);
                    PeerState receiver = getOrCreateOfferSession(session, offerSessionId);
                    receiver.engine.acceptOffer(frame.payload.getString("sdp"));
                    break;
                }
                case Protocol.RTC_ANSWER: {
                    PeerState publisher = requireSessionMatch(peer, frame);
                    publisher.engine.acceptAnswer(frame.payload.getString("sdp"));
                    break;
                }
                case Protocol.RTC_ICE: {
                    PeerState state = requireSessionMatch(peer, frame);
                    state.engine.addIce(
                            frame.payload.optString("sdpMid", null),
                            frame.payload.optInt("sdpMLineIndex", 0),
                            frame.payload.getString("candidate"));
                    break;
                }
                case Protocol.RTC_CONTROL: {
                    PeerState state = peers.get(peer);
                    if (state == null) {
                        throw new IllegalStateException("RTC session not found");
                    }
                    handleControlEnvelope(state, frame.payload.toString(), true);
                    break;
                }
                case Protocol.RTC_CAMERA_SWITCH: {
                    if (!RemoteControlAuthorization.isAuthorized(context, peer)) {
                        throw new SecurityException("Remote camera control is not authorized for this peer");
                    }
                    PeerState state = requireSessionMatch(peer, frame);
                    state.engine.switchCamera();
                    break;
                }
                case Protocol.RTC_PAUSE: {
                    if (!RemoteControlAuthorization.isAuthorized(context, peer)) {
                        throw new SecurityException("Remote pause control is not authorized for this peer");
                    }
                    PeerState state = requireSessionMatch(peer, frame);
                    boolean paused = frame.payload.optBoolean("paused", true);
                    state.engine.setRemotePaused(paused);
                    break;
                }
                case Protocol.RTC_QUALITY: {
                    if (!RemoteControlAuthorization.isAuthorized(context, peer)) {
                        throw new SecurityException("Stream quality change is not authorized for this peer");
                    }
                    PeerState state = requireSessionMatch(peer, frame);
                    state.engine.applyCaptureQuality(
                            frame.payload.optInt("width", 1280),
                            frame.payload.optInt("height", 720),
                            frame.payload.optInt("fps", 30));
                    break;
                }
                case Protocol.RTC_STOP: {
                    PeerState state = requireSessionMatch(peer, frame);
                    stop(peer, state.sessionId);
                    break;
                }
                default:
                    break;
            }
        } catch (Exception error) {
            notifyError(peer, error);
        }
    }

    private void handleControlEnvelope(PeerState state, String text, boolean viaSignaling) throws Exception {
        String peer = state.peer;
        if (text == null
                || text.getBytes(StandardCharsets.UTF_8).length > MAX_CONTROL_BYTES) {
            throw new SecurityException("Control message rejected");
        }
        if (!isRemoteControlAuthorized(peer)) {
            throw new SecurityException("Remote control is not authorized for this peer");
        }

        JSONObject envelope = new JSONObject(text);
        if (envelope.optInt("v", -1) != CONTROL_VERSION) {
            throw new SecurityException("Unsupported control envelope version");
        }

        String sid = envelope.optString("sid", "");
        if (!state.sessionId.equals(sid) || !isCurrentSession(state)) {
            throw new SecurityException("RTC session identifier mismatch");
        }

        long sequence = envelope.optLong("seq", 0);
        ControlReplayGuard guard = viaSignaling
                ? state.inboundSignalingControl
                : state.inboundDataChannelControl;
        if (!guard.accept(sequence)) {
            throw new SecurityException("Replay or out-of-order control message rejected");
        }

        JSONObject command = envelope.optJSONObject("command");
        if (command == null) {
            throw new SecurityException("Missing control command");
        }

        RemoteInputAccessibilityService accessibility =
                RemoteInputAccessibilityService.instance();
        if (accessibility == null) {
            throw new SecurityException(
                    "Remote input service is not enabled by the user");
        }
        if (!accessibility.execute(command)) {
            throw new SecurityException("Remote input command was rejected");
        }
    }

    private String requireSessionId(Frame frame) throws Exception {
        String sid = frame.payload.optString("sid", "");
        if (sid.length() < 8 || sid.length() > 64) {
            throw new SecurityException("Missing or invalid RTC session identifier");
        }
        return sid;
    }

    private PeerState requireSessionMatch(String peer, Frame frame) throws Exception {
        String sid = requireSessionId(frame);
        PeerState state = peers.get(peer);
        if (state == null || !sid.equals(state.sessionId)) {
            throw new SecurityException("RTC session identifier mismatch");
        }
        return state;
    }

    private boolean isRemoteControlAuthorized(String peerAddress) {
        return RemoteInputAccessibilityService.instance() != null
                && RemoteControlAuthorization.isAuthorized(context, peerAddress);
    }

    private PeerState replacePeerSession(DeviceSession session, String sessionId) {
        final String peer = session.address();
        PeerState created;
        PeerState replaced;
        synchronized (lifecycleLock) {
            if (closed.get()) {
                throw new IllegalStateException("RTC manager closed");
            }
            created = createState(session, sessionId);
            replaced = peers.put(peer, created);
        }
        if (replaced != null) {
            try { replaced.engine.close(); } catch (Exception ignored) {}
        }
        return created;
    }

    private PeerState getOrCreateOfferSession(DeviceSession session, String offerSessionId) {
        final String peer = session.address();
        synchronized (lifecycleLock) {
            if (closed.get()) {
                throw new IllegalStateException("RTC manager closed");
            }
            PeerState existing = peers.get(peer);
            if (existing != null) {
                if (!offerSessionId.equals(existing.sessionId)) {
                    throw new SecurityException("RTC session identifier mismatch");
                }
                return existing;
            }
            PeerState created = createState(session, offerSessionId);
            peers.put(peer, created);
            return created;
        }
    }

    private PeerState createState(DeviceSession session, String sessionId) {
        final String peer = session.address();
        final PeerState[] holder = new PeerState[1];
        final LowLatencyRtcEngine engine = new LowLatencyRtcEngine(
                context,
                new LowLatencyRtcEngine.Listener() {
                    @Override public void onLocalOffer(String sdp) {
                        PeerState self = holder[0];
                        if (!isCurrentSession(self)) return;
                        try {
                            send(session, Protocol.RTC_OFFER,
                                    new JSONObject()
                                            .put("sid", sessionId)
                                            .put("sdp", sdp));
                        } catch (Exception error) {
                            notifyError(peer, error);
                        }
                    }

                    @Override public void onLocalAnswer(String sdp) {
                        PeerState self = holder[0];
                        if (!isCurrentSession(self)) return;
                        try {
                            send(session, Protocol.RTC_ANSWER,
                                    new JSONObject()
                                            .put("sid", sessionId)
                                            .put("sdp", sdp));
                        } catch (Exception error) {
                            notifyError(peer, error);
                        }
                    }

                    @Override public void onIceCandidate(IceCandidate candidate) {
                        PeerState self = holder[0];
                        if (!isCurrentSession(self)) return;
                        try {
                            send(session, Protocol.RTC_ICE,
                                    new JSONObject()
                                            .put("sid", sessionId)
                                            .put("sdpMid", candidate.sdpMid)
                                            .put("sdpMLineIndex", candidate.sdpMLineIndex)
                                            .put("candidate", candidate.sdp));
                        } catch (Exception error) {
                            notifyError(peer, error);
                        }
                    }

                    @Override public void onRemoteVideo(org.webrtc.VideoTrack track) {
                        PeerState self = holder[0];
                        if (!isCurrentSession(self)) return;
                        self.lastRemoteVideo = track;
                        notifyRemoteVideo(peer, track);
                    }

                    @Override public void onDataMessage(String text) {
                        PeerState self = holder[0];
                        if (!isCurrentSession(self)) return;
                        try {
                            handleControlEnvelope(self, text, false);
                        } catch (Exception error) {
                            notifyError(peer, error);
                        }
                    }

                    @Override public void onState(String state) {
                        PeerState self = holder[0];
                        if (!isCurrentSession(self)) return;
                        notifyState(peer, state);
                        if ("mediaProjection:stopped".equals(state)) {
                            try {
                                send(session, Protocol.RTC_STOP,
                                        new JSONObject().put("sid", sessionId));
                            } catch (Exception error) {
                                notifyError(peer, error);
                            }
                            stop(peer, sessionId);
                        } else if ("peer:FAILED".equals(state)
                                || "peer:CLOSED".equals(state)
                                || "ice:FAILED".equals(state)
                                || "ice:CLOSED".equals(state)) {
                            stop(peer, sessionId);
                        }
                    }

                    @Override public void onError(Exception error) {
                        PeerState self = holder[0];
                        if (!isCurrentSession(self)) return;
                        notifyError(peer, error);
                    }
                });
        PeerState state = new PeerState(peer, sessionId, engine);
        holder[0] = state;
        return state;
    }

    private boolean isCurrentSession(PeerState state) {
        return !closed.get() && state != null && peers.get(state.peer) == state;
    }

    private void cleanupFailedSession(PeerState state) {
        boolean removed;
        synchronized (lifecycleLock) {
            removed = peers.remove(state.peer, state);
        }
        try {
            state.engine.close();
        } catch (Exception ignored) {}
        if (removed) {
            notifyState(state.peer, "stopped");
        }
    }

    private void send(DeviceSession session, String type, JSONObject payload) {
        try {
            session.sendSequenced(Protocol.VERSION, type, System.currentTimeMillis(), payload);
        } catch (Exception error) {
            notifyError(session.address(), error);
            throw asRuntime(error, "RTC signaling send failed: " + type);
        }
    }

    private static RuntimeException asRuntime(Exception error, String fallback) {
        if (error instanceof RuntimeException) {
            return (RuntimeException) error;
        }
        return new IllegalStateException(
                error.getMessage() == null || error.getMessage().isEmpty()
                        ? fallback
                        : error.getMessage(),
                error);
    }

    public void requestStop(DeviceSession session) {
        if (session == null) return;
        String peer = session.address();
        PeerState state = peers.get(peer);
        String sid = state == null ? null : state.sessionId;
        if (sid != null) {
            try {
                send(session, Protocol.RTC_STOP, new JSONObject().put("sid", sid));
            } catch (Exception ignored) {
                // notifyError already dispatched inside send(); still tear down locally.
            }
        }
        stop(peer, sid);
        notifyState(peer, "stopped");
    }

    private void stopAndNotifyPeer(DeviceSession session, boolean emitStopped) {
        if (session == null) return;
        String peer = session.address();
        PeerState state = peers.get(peer);
        String sid = state == null ? null : state.sessionId;
        if (sid != null) {
            try {
                send(session, Protocol.RTC_STOP, new JSONObject().put("sid", sid));
            } catch (Exception error) {
                notifyError(peer, error);
            }
        }
        stop(peer);
        if (emitStopped) {
            notifyState(peer, "stopped");
        }
    }

    public void stop(String peerAddress) {
        stop(peerAddress, null);
    }

    public void stop(String peerAddress, String expectedSessionId) {
        if (peerAddress == null) return;
        PeerState removed = null;
        synchronized (lifecycleLock) {
            PeerState current = peers.get(peerAddress);
            if (current != null
                    && (expectedSessionId == null || expectedSessionId.equals(current.sessionId))) {
                if (peers.remove(peerAddress, current)) {
                    removed = current;
                }
            }
        }
        if (removed != null) {
            try { removed.engine.close(); } catch (Exception ignored) {}
            notifyState(peerAddress, "stopped");
        }
    }

    public void stopAll() {
        ArrayList<PeerState> active;
        synchronized (lifecycleLock) {
            active = new ArrayList<>(peers.values());
            peers.clear();
        }
        for (PeerState state : active) {
            try { state.engine.close(); } catch (Exception ignored) {}
            notifyState(state.peer, "stopped");
        }
    }

    @Override public void close() {
        ArrayList<PeerState> active;
        synchronized (lifecycleLock) {
            if (!closed.compareAndSet(false, true)) return;
            active = new ArrayList<>(peers.values());
            peers.clear();
        }
        for (PeerState state : active) {
            try { state.engine.close(); } catch (Exception ignored) {}
        }
    }
}
