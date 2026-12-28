package com.jeevesh415.blutoothconnector.media;

import android.content.Context;
import android.content.Intent;
import android.view.Surface;

import org.webrtc.AudioSource;
import org.webrtc.AudioTrack;
import org.webrtc.Camera2Enumerator;
import org.webrtc.CameraVideoCapturer;
import org.webrtc.DataChannel;
import org.webrtc.EglBase;
import org.webrtc.IceCandidate;
import org.webrtc.MediaConstraints;
import org.webrtc.MediaStream;
import org.webrtc.PeerConnection;
import org.webrtc.PeerConnectionFactory;
import org.webrtc.RtpReceiver;
import org.webrtc.RtpTransceiver;
import org.webrtc.SessionDescription;
import org.webrtc.SurfaceTextureHelper;
import org.webrtc.VideoSource;
import org.webrtc.VideoTrack;

import java.util.ArrayDeque;
import java.util.Collections;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * Low-latency media core.
 *
 * Transport choice:
 * - WebRTC SRTP for real-time audio/video.
 * - DataChannel for interactive control and telemetry.
 * - Existing Bluetooth control plane can be used as the signaling channel.
 *
 * This class deliberately does not hide MediaProjection consent behind an API.
 * Android requires explicit user consent for each projection session.
 */
public final class LowLatencyRtcEngine implements AutoCloseable {
    public interface Listener {
        void onLocalOffer(String sdp);
        void onLocalAnswer(String sdp);
        void onIceCandidate(IceCandidate candidate);
        void onRemoteVideo(VideoTrack track);
        void onDataMessage(String text);
        void onState(String state);
        void onError(Exception error);
    }

    private final Context context;
    private final Listener listener;
    private final EglBase eglBase;
    private final PeerConnectionFactory factory;
    private final PeerConnection peer;
    private static final AtomicBoolean INITIALIZED = new AtomicBoolean();
    private final AtomicBoolean closed = new AtomicBoolean();

    private AudioSource audioSource;
    private AudioTrack audioTrack;
    private AudioTrack remoteAudioTrack;
    private VideoSource videoSource;
    private VideoTrack videoTrack;
    private SurfaceTextureHelper surfaceTextureHelper;
    private org.webrtc.VideoCapturer screenCapturer;
    private CameraVideoCapturer cameraCapturer;
    private DataChannel controlChannel;
    private final ArrayDeque<String> pendingControl = new ArrayDeque<>();
    private static final int MAX_PENDING_CONTROL = 32;
    private final RtcIceCandidateBuffer pendingLocalIce = new RtcIceCandidateBuffer();
    private final RtcIceCandidateBuffer pendingRemoteIce = new RtcIceCandidateBuffer();
    private boolean localDescriptionSignaled;
    private boolean remoteDescriptionApplied;
    private static final int MAX_SDP_BYTES = 256 * 1024;
    private static final int MAX_ICE_CANDIDATE_BYTES = 8192;

    public static synchronized void initialize(Context context) {
        if (INITIALIZED.get()) return;
        PeerConnectionFactory.initialize(
                PeerConnectionFactory.InitializationOptions.builder(context)
                        .setEnableInternalTracer(false)
                        .createInitializationOptions());
        // Publish success only after the native initialization call returns.
        // Otherwise one transient initialization failure permanently blocks retry.
        INITIALIZED.set(true);
    }

    public LowLatencyRtcEngine(Context context, Listener listener) {
        this.context = context.getApplicationContext();
        this.listener = listener;
        initialize(this.context);

        eglBase = EglBase.create();
        PeerConnectionFactory.Options options = new PeerConnectionFactory.Options();

        factory = PeerConnectionFactory.builder()
                .setOptions(options)
                .setVideoEncoderFactory(
                        new org.webrtc.DefaultVideoEncoderFactory(
                                eglBase.getEglBaseContext(), true, true))
                .setVideoDecoderFactory(
                        new org.webrtc.DefaultVideoDecoderFactory(
                                eglBase.getEglBaseContext()))
                .createPeerConnectionFactory();

        List<PeerConnection.IceServer> iceServers =
                Collections.singletonList(
                        PeerConnection.IceServer.builder(
                                "stun:stun.l.google.com:19302").createIceServer());

        PeerConnection.RTCConfiguration configuration =
                new PeerConnection.RTCConfiguration(iceServers);
        configuration.sdpSemantics =
                PeerConnection.SdpSemantics.UNIFIED_PLAN;
        configuration.continualGatheringPolicy =
                PeerConnection.ContinualGatheringPolicy.GATHER_CONTINUALLY;

        peer = factory.createPeerConnection(
                configuration,
                new PeerConnection.Observer() {
                    @Override public void onIceCandidate(IceCandidate candidate) {
                        synchronized (LowLatencyRtcEngine.this) {
                            if (closed.get()) return;
                            if (!localDescriptionSignaled) {
                                try {
                                    pendingLocalIce.offer(candidate);
                                } catch (RuntimeException overflow) {
                                    listener.onError(new IllegalStateException(
                                            "Local ICE candidate buffer overflow", overflow));
                                }
                                return;
                            }
                        }
                        emitLocalIceCandidate(candidate);
                    }

                    @Override public void onAddStream(MediaStream stream) {}

                    @Override public void onRemoveStream(MediaStream stream) {}

                    @Override public void onDataChannel(DataChannel channel) {
                        if (channel == null || !"control".equals(channel.label())) {
                            if (channel != null) {
                                try { channel.close(); channel.dispose(); } catch (Exception ignored) {}
                            }
                            return;
                        }
                        DataChannel previous;
                        synchronized (LowLatencyRtcEngine.this) {
                            if (closed.get()) {
                                try { channel.close(); channel.dispose(); } catch (Exception ignored) {}
                                return;
                            }
                            previous = controlChannel;
                            controlChannel = channel;
                        }
                        if (previous != null && previous != channel) {
                            try { previous.unregisterObserver(); previous.close(); previous.dispose(); } catch (Exception ignored) {}
                        }
                        channel.registerObserver(controlObserver());
                        listener.onState("control-channel:" + channel.state());
                    }

                    @Override public void onSignalingChange(
                            PeerConnection.SignalingState state) {}

                    @Override public void onIceConnectionChange(
                            PeerConnection.IceConnectionState state) {
                        listener.onState("ice:" + state);
                    }

                    @Override public void onIceConnectionReceivingChange(
                            boolean receiving) {}

                    @Override public void onIceGatheringChange(
                            PeerConnection.IceGatheringState state) {}

                    @Override public void onConnectionChange(
                            PeerConnection.PeerConnectionState state) {
                        listener.onState("peer:" + state);
                    }

                    @Override public void onStandardizedIceConnectionChange(
                            PeerConnection.IceConnectionState state) {}

                    @Override public void onRenegotiationNeeded() {}

                    @Override public void onTrack(RtpTransceiver transceiver) {
                        RtpReceiver receiver = transceiver.getReceiver();
                        if (receiver == null) return;
                        org.webrtc.MediaStreamTrack track = receiver.track();
                        if (track instanceof VideoTrack) {
                            listener.onRemoteVideo((VideoTrack) track);
                        } else if (track instanceof AudioTrack) {
                            remoteAudioTrack = (AudioTrack) track;
                            listener.onState("audio:connected");
                        }
                    }

                    @Override public void onIceCandidatesRemoved(
                            IceCandidate[] candidates) {}
                });

        if (peer == null) {
            factory.dispose();
            eglBase.release();
            throw new IllegalStateException("Unable to create WebRTC peer connection");
        }
    }

    private DataChannel.Observer controlObserver() {
        return new DataChannel.Observer() {
            @Override public void onBufferedAmountChange(long amount) {
                flushPendingControl();
            }

            @Override public void onStateChange() {
                flushPendingControl();
            }

            @Override public void onMessage(DataChannel.Buffer buffer) {
                try {
                    if (buffer == null || buffer.binary || buffer.data == null) return;
                    if (buffer.data.remaining() > 8192) {
                        listener.onError(new IllegalArgumentException("Incoming control message too large"));
                        return;
                    }
                    java.nio.ByteBuffer data = buffer.data;
                    byte[] bytes = new byte[data.remaining()];
                    data.get(bytes);
                    listener.onDataMessage(
                            new String(bytes, java.nio.charset.StandardCharsets.UTF_8));
                } catch (Exception e) {
                    listener.onError(e);
                }
            }
        };
    }

    public EglBase.Context eglContext() {
        return eglBase.getEglBaseContext();
    }

    public synchronized void addMicrophone() {
        if (closed.get() || audioTrack != null) return;
        MediaConstraints constraints = new MediaConstraints();
        audioSource = factory.createAudioSource(constraints);
        audioTrack = factory.createAudioTrack("mic", audioSource);
        peer.addTrack(audioTrack);
    }

    public synchronized void startScreen(Intent projectionData,
                                          int width,
                                          int height,
                                          int fps) {
        if (closed.get() || screenCapturer != null || cameraCapturer != null) return;
        if (projectionData == null) throw new IllegalArgumentException("projectionData");

        videoSource = factory.createVideoSource(true);
        surfaceTextureHelper = SurfaceTextureHelper.create(
                "BCL-screen-capture",
                eglBase.getEglBaseContext());

        screenCapturer = new org.webrtc.ScreenCapturerAndroid(
                projectionData,
                new android.media.projection.MediaProjection.Callback() {
                    @Override public void onStop() {
                        releaseScreenCaptureAfterProjectionStop();
                        listener.onState("mediaProjection:stopped");
                    }
                });

        screenCapturer.initialize(
                surfaceTextureHelper,
                context,
                videoSource.getCapturerObserver());
        screenCapturer.startCapture(width, height, fps);

        videoTrack = factory.createVideoTrack("screen", videoSource);
        peer.addTrack(videoTrack);
    }

    /**
     * Start WebRTC camera capture (rear or front) after runtime CAMERA permission is granted.
     * Mutually exclusive with screen capture on the single outgoing video track.
     */
    public synchronized void startCamera(boolean preferBack, int width, int height, int fps) {
        if (closed.get() || cameraCapturer != null || screenCapturer != null) return;
        Camera2Enumerator enumerator = new Camera2Enumerator(context);
        String chosen = null;
        for (String name : enumerator.getDeviceNames()) {
            if (preferBack && enumerator.isBackFacing(name)) {
                chosen = name;
                break;
            }
            if (!preferBack && enumerator.isFrontFacing(name)) {
                chosen = name;
                break;
            }
        }
        if (chosen == null && enumerator.getDeviceNames().length > 0) {
            chosen = enumerator.getDeviceNames()[0];
        }
        if (chosen == null) {
            throw new IllegalStateException("No compatible Camera2 device found");
        }
        CameraVideoCapturer capturer = enumerator.createCapturer(chosen, null);
        if (capturer == null) {
            throw new IllegalStateException("Could not create camera capturer");
        }

        videoSource = factory.createVideoSource(false);
        surfaceTextureHelper = SurfaceTextureHelper.create(
                "BCL-camera-capture",
                eglBase.getEglBaseContext());
        capturer.initialize(surfaceTextureHelper, context, videoSource.getCapturerObserver());
        capturer.startCapture(width, height, fps);
        cameraCapturer = capturer;

        videoTrack = factory.createVideoTrack("camera", videoSource);
        peer.addTrack(videoTrack);
    }

    public synchronized void switchCamera() {
        if (!closed.get() && cameraCapturer != null) {
            cameraCapturer.switchCamera(null);
        }
    }

    /** Privacy pause: immediately disables/enables outgoing video and microphone tracks. */
    public synchronized void setOutgoingPaused(boolean paused) {
        if (closed.get()) return;
        if (videoTrack != null) videoTrack.setEnabled(!paused);
        if (audioTrack != null) audioTrack.setEnabled(!paused);
        listener.onState(paused ? "stream:paused" : "stream:resumed");
    }

    /** Local viewer Ear/Mute toggle for incoming remote microphone audio. */
    public synchronized void setRemoteAudioEnabled(boolean enabled) {
        if (closed.get() || remoteAudioTrack == null) return;
        remoteAudioTrack.setEnabled(enabled);
        listener.onState(enabled ? "audio:unmuted" : "audio:muted");
    }

    /** Adjust outgoing capture resolution/fps when supported by the active capturer. */
    public synchronized void applyCaptureQuality(int width, int height, int fps) {
        if (closed.get()) return;
        int w = Math.max(320, Math.min(1920, width));
        int h = Math.max(240, Math.min(1080, height));
        int f = Math.max(10, Math.min(30, fps));
        try {
            if (cameraCapturer != null) cameraCapturer.changeCaptureFormat(w, h, f);
            else if (screenCapturer != null) screenCapturer.changeCaptureFormat(w, h, f);
            listener.onState("quality:" + w + "x" + h + "@" + f);
        } catch (Exception error) {
            listener.onError(error);
        }
    }

    public synchronized void createControlChannel() {
        if (closed.get() || controlChannel != null) return;
        DataChannel.Init init = new DataChannel.Init();
        init.ordered = true;
        controlChannel = peer.createDataChannel("control", init);
        controlChannel.registerObserver(controlObserver());
        listener.onState("control-channel:" + controlChannel.state());
    }

    public synchronized void sendControl(String message) {
        if (closed.get() || message == null) return;
        if (message.length() > 8192) {
            throw new IllegalArgumentException("Control message too large");
        }
        byte[] bytes = message.getBytes(java.nio.charset.StandardCharsets.UTF_8);
        if (bytes.length > 8192) {
            throw new IllegalArgumentException("Control message too large");
        }

        if (controlChannel == null
                || controlChannel.state() != DataChannel.State.OPEN
                || !pendingControl.isEmpty()) {
            enqueuePendingControl(message);
            flushPendingControl();
            return;
        }

        if (!controlChannel.send(
                new DataChannel.Buffer(
                        java.nio.ByteBuffer.wrap(bytes), false))) {
            enqueuePendingControl(message);
        }
    }

    private void enqueuePendingControl(String message) {
        if (pendingControl.size() >= MAX_PENDING_CONTROL) {
            throw new IllegalStateException(
                    "RTC control queue is full; command was not queued");
        }
        pendingControl.addLast(message);
    }

    private synchronized void flushPendingControl() {
        if (closed.get()
                || controlChannel == null
                || controlChannel.state() != DataChannel.State.OPEN) return;

        while (!pendingControl.isEmpty()) {
            String message = pendingControl.peekFirst();
            byte[] bytes = message.getBytes(java.nio.charset.StandardCharsets.UTF_8);
            if (!controlChannel.send(
                    new DataChannel.Buffer(
                            java.nio.ByteBuffer.wrap(bytes), false))) {
                return;
            }
            pendingControl.removeFirst();
        }
    }

    public synchronized void createOffer() {
        if (closed.get()) return;
        peer.createOffer(new SdpObserverAdapter() {
            @Override public void onCreateSuccess(SessionDescription description) {
                if (closed.get()) return;
                peer.setLocalDescription(new SdpObserverAdapter() {
                    @Override public void onSetSuccess() {
                        signalLocalDescription(
                                () -> listener.onLocalOffer(description.description));
                    }
                    @Override public void onSetFailure(String error) {
                        if (!closed.get()) listener.onError(new IllegalStateException(error));
                    }
                }, description);
            }
            @Override public void onCreateFailure(String error) {
                if (!closed.get()) listener.onError(new IllegalStateException(error));
            }
        }, new MediaConstraints());
    }

    public synchronized void acceptOffer(String sdp) {
        validateSdp(sdp);
        if (closed.get()) return;
        peer.setRemoteDescription(new SdpObserverAdapter() {
            @Override public void onSetSuccess() {
                if (closed.get()) return;
                markRemoteDescriptionApplied();
                peer.createAnswer(new SdpObserverAdapter() {
                    @Override public void onCreateSuccess(SessionDescription description) {
                        if (closed.get()) return;
                        peer.setLocalDescription(new SdpObserverAdapter() {
                            @Override public void onSetSuccess() {
                                signalLocalDescription(
                                        () -> listener.onLocalAnswer(description.description));
                            }
                            @Override public void onSetFailure(String error) {
                                if (!closed.get()) listener.onError(new IllegalStateException(error));
                            }
                        }, description);
                    }
                    @Override public void onCreateFailure(String error) {
                        if (!closed.get()) listener.onError(new IllegalStateException(error));
                    }
                }, new MediaConstraints());
            }
            @Override public void onSetFailure(String error) {
                if (!closed.get()) listener.onError(new IllegalStateException(error));
            }
        }, new SessionDescription(SessionDescription.Type.OFFER, sdp));
    }

    public synchronized void acceptAnswer(String sdp) {
        validateSdp(sdp);
        if (closed.get()) return;
        peer.setRemoteDescription(new SdpObserverAdapter() {
            @Override public void onSetSuccess() {
                if (closed.get()) return;
                markRemoteDescriptionApplied();
                listener.onState("remote-answer-applied");
            }
            @Override public void onSetFailure(String error) {
                if (!closed.get()) listener.onError(new IllegalStateException(error));
            }
        }, new SessionDescription(SessionDescription.Type.ANSWER, sdp));
    }

    public synchronized void addIce(String sdpMid, int sdpMLineIndex, String candidate) {
        if (closed.get()) return;
        if (sdpMid == null || sdpMid.isEmpty() || sdpMLineIndex < 0) {
            throw new IllegalArgumentException("Invalid ICE candidate media line");
        }
        if (candidate == null
                || candidate.length() > MAX_ICE_CANDIDATE_BYTES
                || candidate.getBytes(java.nio.charset.StandardCharsets.UTF_8).length
                        > MAX_ICE_CANDIDATE_BYTES) {
            throw new IllegalArgumentException("Invalid or oversized ICE candidate");
        }
        IceCandidate value = new IceCandidate(sdpMid, sdpMLineIndex, candidate);
        if (!remoteDescriptionApplied) {
            pendingRemoteIce.offer(value);
            return;
        }
        if (!peer.addIceCandidate(value)) {
            listener.onError(new IllegalStateException("WebRTC rejected ICE candidate"));
        }
    }

    private void signalLocalDescription(Runnable signalDescription) {
        synchronized (this) {
            if (closed.get()) return;
            signalDescription.run();
            localDescriptionSignaled = true;
            for (IceCandidate candidate : pendingLocalIce.drain()) {
                emitLocalIceCandidate(candidate);
            }
        }
    }

    private void emitLocalIceCandidate(IceCandidate candidate) {
        String value = candidate == null ? null : candidate.sdp;
        if (value == null
                || value.length() > MAX_ICE_CANDIDATE_BYTES
                || value.getBytes(java.nio.charset.StandardCharsets.UTF_8).length
                        > MAX_ICE_CANDIDATE_BYTES) {
            listener.onError(new IllegalArgumentException("Invalid local ICE candidate"));
            return;
        }
        listener.onIceCandidate(candidate);
    }

    private void markRemoteDescriptionApplied() {
        synchronized (this) {
            if (closed.get()) return;
            remoteDescriptionApplied = true;
            for (IceCandidate candidate : pendingRemoteIce.drain()) {
                if (!peer.addIceCandidate(candidate)) {
                    listener.onError(new IllegalStateException(
                            "WebRTC rejected queued ICE candidate"));
                }
            }
        }
    }

    private static void validateSdp(String sdp) {
        if (sdp == null
                || !sdp.startsWith("v=0")
                || sdp.length() > MAX_SDP_BYTES
                || sdp.getBytes(java.nio.charset.StandardCharsets.UTF_8).length > MAX_SDP_BYTES) {
            throw new IllegalArgumentException("Invalid or oversized SDP");
        }
    }

    private synchronized void releaseScreenCaptureAfterProjectionStop() {
        if (closed.get()) return;
        if (screenCapturer != null) {
            try { screenCapturer.stopCapture(); } catch (Exception ignored) {}
            try { screenCapturer.dispose(); } catch (Exception ignored) {}
            screenCapturer = null;
        }
        if (videoTrack != null) {
            try { videoTrack.dispose(); } catch (Exception ignored) {}
            videoTrack = null;
        }
        if (videoSource != null) {
            try { videoSource.dispose(); } catch (Exception ignored) {}
            videoSource = null;
        }
        if (surfaceTextureHelper != null) {
            try { surfaceTextureHelper.dispose(); } catch (Exception ignored) {}
            surfaceTextureHelper = null;
        }
    }

    @Override public synchronized void close() {
        if (!closed.compareAndSet(false, true)) return;
        if (screenCapturer != null) {
            try { screenCapturer.stopCapture(); } catch (Exception ignored) {}
            try { screenCapturer.dispose(); } catch (Exception ignored) {}
            screenCapturer = null;
        }
        if (cameraCapturer != null) {
            try { cameraCapturer.stopCapture(); } catch (Exception ignored) {}
            try { cameraCapturer.dispose(); } catch (Exception ignored) {}
            cameraCapturer = null;
        }
        pendingControl.clear();
        pendingLocalIce.clear();
        pendingRemoteIce.clear();
        if (controlChannel != null) {
            try { controlChannel.unregisterObserver(); } catch (Exception ignored) {}
            try { controlChannel.close(); } catch (Exception ignored) {}
            try { controlChannel.dispose(); } catch (Exception ignored) {}
            controlChannel = null;
        }
        remoteAudioTrack = null;
        if (peer != null) {
            try { peer.close(); } catch (Exception ignored) {}
            try { peer.dispose(); } catch (Exception ignored) {}
        }
        if (videoTrack != null) {
            try { videoTrack.dispose(); } catch (Exception ignored) {}
            videoTrack = null;
        }
        if (audioTrack != null) {
            try { audioTrack.dispose(); } catch (Exception ignored) {}
            audioTrack = null;
        }
        if (videoSource != null) {
            try { videoSource.dispose(); } catch (Exception ignored) {}
            videoSource = null;
        }
        if (audioSource != null) {
            try { audioSource.dispose(); } catch (Exception ignored) {}
            audioSource = null;
        }
        if (surfaceTextureHelper != null) {
            try { surfaceTextureHelper.dispose(); } catch (Exception ignored) {}
            surfaceTextureHelper = null;
        }
        if (factory != null) {
            try { factory.dispose(); } catch (Exception ignored) {}
        }
        try { eglBase.release(); } catch (Exception ignored) {}
    }

    private abstract static class SdpObserverAdapter implements org.webrtc.SdpObserver {
        @Override public void onCreateSuccess(SessionDescription sdp) {}
        @Override public void onSetSuccess() {}
        @Override public void onCreateFailure(String error) {}
        @Override public void onSetFailure(String error) {}
    }
}
