package com.jeevesh415.blutoothconnector.media;

import android.content.Context;
import android.content.Intent;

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

import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayDeque;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.locks.ReentrantReadWriteLock;

/**
 * Low-latency media core.
 *
 * Transport choice:
 * - WebRTC SRTP for real-time audio/video.
 * - DataChannel for interactive control and telemetry.
 * - Existing Bluetooth/TCP control plane as the signaling channel.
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

    // Lock hierarchy (never acquire in reverse order):
    //   peerLock -> controlSendLock -> stateLock
    //   signalEmitLock -> stateLock
    // Never invoke listener callbacks, socket I/O, stopCapture(), or dispose() while holding stateLock.
    private final ReentrantReadWriteLock peerLock = new ReentrantReadWriteLock();
    private final Object controlSendLock = new Object();
    private final Object signalEmitLock = new Object();
    private final Object stateLock = new Object();

    private AudioSource audioSource;
    private AudioTrack audioTrack;
    private volatile AudioTrack remoteAudioTrack;
    private VideoSource videoSource;
    private VideoTrack videoTrack;
    private SurfaceTextureHelper surfaceTextureHelper;
    private org.webrtc.VideoCapturer screenCapturer;
    private CameraVideoCapturer cameraCapturer;
    private DataChannel controlChannel;
    private boolean ownerPaused;
    private boolean remotePaused;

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
        // Publish success only after native initialization succeeds so transient failures can retry.
        INITIALIZED.set(true);
    }

    public LowLatencyRtcEngine(Context context, Listener listener) {
        this.context = context.getApplicationContext();
        this.listener = listener;
        initialize(this.context);

        EglBase createdEgl = null;
        PeerConnectionFactory createdFactory = null;
        try {
            createdEgl = EglBase.create();
            PeerConnectionFactory.Options options = new PeerConnectionFactory.Options();

            createdFactory = PeerConnectionFactory.builder()
                    .setOptions(options)
                    .setVideoEncoderFactory(
                            new org.webrtc.DefaultVideoEncoderFactory(
                                    createdEgl.getEglBaseContext(), true, true))
                    .setVideoDecoderFactory(
                            new org.webrtc.DefaultVideoDecoderFactory(
                                    createdEgl.getEglBaseContext()))
                    .createPeerConnectionFactory();

            List<PeerConnection.IceServer> iceServers = RtcIceConfig.iceServers(this.context);

            PeerConnection.RTCConfiguration configuration =
                    new PeerConnection.RTCConfiguration(iceServers);
            configuration.sdpSemantics =
                    PeerConnection.SdpSemantics.UNIFIED_PLAN;
            configuration.continualGatheringPolicy =
                    PeerConnection.ContinualGatheringPolicy.GATHER_CONTINUALLY;

            PeerConnection createdPeer = createdFactory.createPeerConnection(
                    configuration,
                    new PeerConnection.Observer() {
                        @Override public void onIceCandidate(IceCandidate candidate) {
                            if (candidate == null) return;
                            boolean emitNow;
                            RuntimeException overflowError = null;
                            synchronized (stateLock) {
                                if (closed.get()) return;
                                if (!localDescriptionSignaled) {
                                    try {
                                        pendingLocalIce.offer(candidate);
                                    } catch (RuntimeException overflow) {
                                        overflowError = overflow;
                                    }
                                    emitNow = false;
                                } else {
                                    emitNow = true;
                                }
                            }
                            if (overflowError != null) {
                                notifyError(new IllegalStateException(
                                        "Local ICE candidate buffer overflow", overflowError));
                                return;
                            }
                            if (emitNow) {
                                synchronized (signalEmitLock) {
                                    if (!closed.get()) {
                                        emitLocalIceCandidate(candidate);
                                    }
                                }
                            }
                        }

                        @Override public void onAddStream(MediaStream stream) {}

                        @Override public void onRemoveStream(MediaStream stream) {}

                        @Override public void onDataChannel(DataChannel channel) {
                            if (channel == null) return;
                            if (!"control".equals(channel.label())) {
                                disposeChannelQuietly(channel);
                                return;
                            }
                            boolean accepted = false;
                            DataChannel.State state = null;
                            peerLock.readLock().lock();
                            try {
                                if (!closed.get()) {
                                    synchronized (stateLock) {
                                        if (!closed.get() && controlChannel == null) {
                                            controlChannel = channel;
                                            accepted = true;
                                        }
                                    }
                                    if (accepted) {
                                        channel.registerObserver(controlObserver());
                                        state = channel.state();
                                    }
                                }
                            } catch (RuntimeException error) {
                                synchronized (stateLock) {
                                    if (controlChannel == channel) {
                                        controlChannel = null;
                                    }
                                }
                                accepted = false;
                                notifyError(error);
                            } finally {
                                peerLock.readLock().unlock();
                            }
                            if (!accepted) {
                                disposeChannelQuietly(channel);
                                return;
                            }
                            notifyState("control-channel:" + state);
                        }

                        @Override public void onSignalingChange(
                                PeerConnection.SignalingState state) {}

                        @Override public void onIceConnectionChange(
                                PeerConnection.IceConnectionState state) {
                            if (!closed.get()) {
                                notifyState("ice:" + state);
                            }
                        }

                        @Override public void onIceConnectionReceivingChange(
                                boolean receiving) {}

                        @Override public void onIceGatheringChange(
                                PeerConnection.IceGatheringState state) {}

                        @Override public void onConnectionChange(
                                PeerConnection.PeerConnectionState state) {
                            if (!closed.get()) {
                                notifyState("peer:" + state);
                            }
                        }

                        @Override public void onStandardizedIceConnectionChange(
                                PeerConnection.IceConnectionState state) {}

                        @Override public void onRenegotiationNeeded() {}

                        @Override public void onTrack(RtpTransceiver transceiver) {
                            if (closed.get() || transceiver == null) return;
                            RtpReceiver receiver = transceiver.getReceiver();
                            if (receiver == null) return;
                            org.webrtc.MediaStreamTrack track = receiver.track();
                            if (track instanceof VideoTrack) {
                                if (!closed.get()) {
                                    listener.onRemoteVideo((VideoTrack) track);
                                }
                            } else if (track instanceof AudioTrack) {
                                synchronized (stateLock) {
                                    if (closed.get()) return;
                                    remoteAudioTrack = (AudioTrack) track;
                                }
                                notifyState("audio:connected");
                            }
                        }

                        @Override public void onIceCandidatesRemoved(
                                IceCandidate[] candidates) {}
                    });

            if (createdPeer == null) {
                throw new IllegalStateException("Unable to create WebRTC peer connection");
            }
            this.eglBase = createdEgl;
            this.factory = createdFactory;
            this.peer = createdPeer;
        } catch (RuntimeException error) {
            if (createdFactory != null) {
                try { createdFactory.dispose(); } catch (Exception ignored) {}
            }
            if (createdEgl != null) {
                try { createdEgl.release(); } catch (Exception ignored) {}
            }
            throw error;
        }
    }

    private void notifyState(String state) {
        if (!closed.get()) {
            listener.onState(state);
        }
    }

    private void notifyError(Exception error) {
        if (!closed.get()) {
            listener.onError(error);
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
                if (closed.get()) return;
                try {
                    if (buffer == null || buffer.binary || buffer.data == null) return;
                    if (buffer.data.remaining() > 8192) {
                        notifyError(new IllegalArgumentException("Incoming control message too large"));
                        return;
                    }
                    ByteBuffer data = buffer.data;
                    byte[] bytes = new byte[data.remaining()];
                    data.get(bytes);
                    String text = StandardCharsets.UTF_8.newDecoder()
                            .onMalformedInput(CodingErrorAction.REPORT)
                            .onUnmappableCharacter(CodingErrorAction.REPORT)
                            .decode(ByteBuffer.wrap(bytes))
                            .toString();
                    if (!closed.get()) {
                        listener.onDataMessage(text);
                    }
                } catch (CharacterCodingException badUtf8) {
                    notifyError(new IllegalArgumentException("Invalid UTF-8 in control message", badUtf8));
                } catch (Exception e) {
                    notifyError(e);
                }
            }
        };
    }

    public EglBase.Context eglContext() {
        return eglBase.getEglBaseContext();
    }

    public void addMicrophone() {
        peerLock.readLock().lock();
        try {
            synchronized (stateLock) {
                if (closed.get() || audioTrack != null) return;
                MediaConstraints constraints = new MediaConstraints();
                AudioSource source = factory.createAudioSource(constraints);
                AudioTrack track = null;
                try {
                    track = factory.createAudioTrack("mic", source);
                    if (ownerPaused || remotePaused) {
                        track.setEnabled(false);
                    }
                    peer.addTrack(track);
                    audioSource = source;
                    audioTrack = track;
                } catch (RuntimeException error) {
                    if (track != null) {
                        try { track.dispose(); } catch (Exception ignored) {}
                    }
                    if (source != null) {
                        try { source.dispose(); } catch (Exception ignored) {}
                    }
                    throw error;
                }
            }
        } finally {
            peerLock.readLock().unlock();
        }
    }

    public void startScreen(Intent projectionData,
                            int width,
                            int height,
                            int fps) {
        if (projectionData == null) throw new IllegalArgumentException("projectionData");
        peerLock.readLock().lock();
        try {
            VideoSource source = null;
            SurfaceTextureHelper helper = null;
            org.webrtc.VideoCapturer capturer = null;
            VideoTrack track = null;
            synchronized (stateLock) {
                if (closed.get() || screenCapturer != null || cameraCapturer != null) return;
            }
            try {
                source = factory.createVideoSource(true);
                helper = SurfaceTextureHelper.create(
                        "BCL-screen-capture",
                        eglBase.getEglBaseContext());
                capturer = new org.webrtc.ScreenCapturerAndroid(
                        projectionData,
                        new android.media.projection.MediaProjection.Callback() {
                            @Override public void onStop() {
                                releaseScreenCaptureAfterProjectionStop();
                                notifyState("mediaProjection:stopped");
                            }
                        });
                capturer.initialize(helper, context, source.getCapturerObserver());
                capturer.startCapture(width, height, fps);

                synchronized (stateLock) {
                    if (closed.get() || screenCapturer != null || cameraCapturer != null) {
                        throw new IllegalStateException("RTC engine closed or capturer already active");
                    }
                    track = factory.createVideoTrack("screen", source);
                    if (ownerPaused || remotePaused) {
                        track.setEnabled(false);
                    }
                    peer.addTrack(track);
                    videoSource = source;
                    surfaceTextureHelper = helper;
                    screenCapturer = capturer;
                    videoTrack = track;
                }
            } catch (RuntimeException error) {
                if (capturer != null) {
                    try { capturer.stopCapture(); } catch (Exception ignored) {}
                    try { capturer.dispose(); } catch (Exception ignored) {}
                }
                if (track != null) {
                    try { track.dispose(); } catch (Exception ignored) {}
                }
                if (source != null) {
                    try { source.dispose(); } catch (Exception ignored) {}
                }
                if (helper != null) {
                    try { helper.dispose(); } catch (Exception ignored) {}
                }
                throw error;
            }
        } finally {
            peerLock.readLock().unlock();
        }
    }

    /**
     * Start WebRTC camera capture (rear or front) after runtime CAMERA permission is granted.
     * Mutually exclusive with screen capture on the single outgoing video track.
     */
    public void startCamera(boolean preferBack, int width, int height, int fps) {
        peerLock.readLock().lock();
        try {
            synchronized (stateLock) {
                if (closed.get() || cameraCapturer != null || screenCapturer != null) return;
            }
            Camera2Enumerator enumerator = new Camera2Enumerator(context);
            String chosen = null;
            String[] devices = enumerator.getDeviceNames();
            for (String name : devices) {
                if (preferBack && enumerator.isBackFacing(name)) {
                    chosen = name;
                    break;
                }
                if (!preferBack && enumerator.isFrontFacing(name)) {
                    chosen = name;
                    break;
                }
            }
            if (chosen == null && devices.length > 0) {
                chosen = devices[0];
            }
            if (chosen == null) {
                throw new IllegalStateException("No compatible Camera2 device found");
            }
            CameraVideoCapturer capturer = enumerator.createCapturer(chosen, null);
            if (capturer == null) {
                throw new IllegalStateException("Could not create camera capturer");
            }

            VideoSource source = null;
            SurfaceTextureHelper helper = null;
            VideoTrack track = null;
            try {
                source = factory.createVideoSource(false);
                helper = SurfaceTextureHelper.create(
                        "BCL-camera-capture",
                        eglBase.getEglBaseContext());
                capturer.initialize(helper, context, source.getCapturerObserver());
                capturer.startCapture(width, height, fps);

                synchronized (stateLock) {
                    if (closed.get() || cameraCapturer != null || screenCapturer != null) {
                        throw new IllegalStateException("RTC engine closed or capturer already active");
                    }
                    track = factory.createVideoTrack("camera", source);
                    if (ownerPaused || remotePaused) {
                        track.setEnabled(false);
                    }
                    peer.addTrack(track);
                    videoSource = source;
                    surfaceTextureHelper = helper;
                    cameraCapturer = capturer;
                    videoTrack = track;
                }
            } catch (RuntimeException error) {
                try { capturer.stopCapture(); } catch (Exception ignored) {}
                try { capturer.dispose(); } catch (Exception ignored) {}
                if (track != null) {
                    try { track.dispose(); } catch (Exception ignored) {}
                }
                if (source != null) {
                    try { source.dispose(); } catch (Exception ignored) {}
                }
                if (helper != null) {
                    try { helper.dispose(); } catch (Exception ignored) {}
                }
                throw error;
            }
        } finally {
            peerLock.readLock().unlock();
        }
    }

    public void switchCamera() {
        CameraVideoCapturer capturer;
        synchronized (stateLock) {
            if (closed.get()) return;
            capturer = cameraCapturer;
        }
        if (capturer != null) {
            capturer.switchCamera(null);
        }
    }

    /** Local owner privacy pause: immediately disables/enables outgoing video and microphone tracks. */
    public void setOutgoingPaused(boolean paused) {
        applyPauseState(paused, true);
    }

    /** Remote pause request: cannot clear an active local owner pause. */
    public void setRemotePaused(boolean paused) {
        applyPauseState(paused, false);
    }

    private void applyPauseState(boolean paused, boolean byOwner) {
        boolean effective;
        synchronized (stateLock) {
            if (closed.get()) return;
            if (byOwner) {
                ownerPaused = paused;
                if (!paused) {
                    remotePaused = false;
                }
            } else {
                remotePaused = paused;
            }
            effective = ownerPaused || remotePaused;
            if (videoTrack != null) videoTrack.setEnabled(!effective);
            if (audioTrack != null) audioTrack.setEnabled(!effective);
        }
        notifyState(effective ? "stream:paused" : "stream:resumed");
    }

    /** Local viewer Ear/Mute toggle for incoming remote microphone audio. */
    public void setRemoteAudioEnabled(boolean enabled) {
        AudioTrack track;
        synchronized (stateLock) {
            if (closed.get() || remoteAudioTrack == null) return;
            track = remoteAudioTrack;
            track.setEnabled(enabled);
        }
        notifyState(enabled ? "audio:unmuted" : "audio:muted");
    }

    /** Adjust outgoing capture resolution/fps when supported by the active capturer. */
    public void applyCaptureQuality(int width, int height, int fps) {
        org.webrtc.VideoCapturer active;
        synchronized (stateLock) {
            if (closed.get()) return;
            active = cameraCapturer != null ? cameraCapturer : screenCapturer;
        }
        if (active == null) return;
        int w = Math.max(320, Math.min(1920, width));
        int h = Math.max(240, Math.min(1080, height));
        int f = Math.max(10, Math.min(30, fps));
        try {
            active.changeCaptureFormat(w, h, f);
            notifyState("quality:" + w + "x" + h + "@" + f);
        } catch (Exception error) {
            notifyError(error);
        }
    }

    public void createControlChannel() {
        DataChannel.State state = null;
        peerLock.readLock().lock();
        try {
            if (closed.get()) return;
            synchronized (stateLock) {
                if (closed.get() || controlChannel != null) return;
            }
            DataChannel.Init init = new DataChannel.Init();
            init.ordered = true;
            DataChannel created = peer.createDataChannel("control", init);
            if (created == null) {
                throw new IllegalStateException("WebRTC returned null control DataChannel");
            }
            synchronized (stateLock) {
                if (closed.get() || controlChannel != null) {
                    disposeChannelQuietly(created);
                    return;
                }
                controlChannel = created;
            }
            created.registerObserver(controlObserver());
            state = created.state();
        } finally {
            peerLock.readLock().unlock();
        }
        notifyState("control-channel:" + state);
    }

    public void sendControl(String message) {
        if (closed.get() || message == null) return;
        if (message.length() > 8192) {
            throw new IllegalArgumentException("Control message too large");
        }
        byte[] bytes = message.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > 8192) {
            throw new IllegalArgumentException("Control message too large");
        }

        peerLock.readLock().lock();
        try {
            if (closed.get()) return;
            synchronized (controlSendLock) {
                DataChannel ch;
                boolean queueInstead;
                synchronized (stateLock) {
                    if (closed.get()) return;
                    ch = controlChannel;
                    queueInstead = ch == null
                            || ch.state() != DataChannel.State.OPEN
                            || !pendingControl.isEmpty();
                    if (queueInstead) {
                        enqueuePendingControlLocked(message);
                    }
                }
                if (queueInstead) {
                    flushPendingControlLocked();
                    return;
                }
                if (!ch.send(new DataChannel.Buffer(ByteBuffer.wrap(bytes), false))) {
                    synchronized (stateLock) {
                        if (!closed.get()) {
                            enqueuePendingControlLocked(message);
                        }
                    }
                }
            }
        } finally {
            peerLock.readLock().unlock();
        }
    }

    private void enqueuePendingControlLocked(String message) {
        if (pendingControl.size() >= MAX_PENDING_CONTROL) {
            throw new IllegalStateException(
                    "RTC control queue is full; command was not queued");
        }
        pendingControl.addLast(message);
    }

    private void flushPendingControl() {
        peerLock.readLock().lock();
        try {
            if (closed.get()) return;
            synchronized (controlSendLock) {
                flushPendingControlLocked();
            }
        } finally {
            peerLock.readLock().unlock();
        }
    }

    private void flushPendingControlLocked() {
        while (true) {
            DataChannel ch;
            String message;
            synchronized (stateLock) {
                if (closed.get()
                        || controlChannel == null
                        || controlChannel.state() != DataChannel.State.OPEN
                        || pendingControl.isEmpty()) {
                    return;
                }
                ch = controlChannel;
                message = pendingControl.peekFirst();
            }
            byte[] bytes = message.getBytes(StandardCharsets.UTF_8);
            if (!ch.send(new DataChannel.Buffer(ByteBuffer.wrap(bytes), false))) {
                return;
            }
            synchronized (stateLock) {
                if (!pendingControl.isEmpty() && message.equals(pendingControl.peekFirst())) {
                    pendingControl.removeFirst();
                }
            }
        }
    }

    public void createOffer() {
        synchronized (stateLock) {
            if (closed.get()) return;
            localDescriptionSignaled = false;
        }
        withPeerReadLock(() -> peer.createOffer(new SdpObserverAdapter() {
            @Override public void onCreateSuccess(SessionDescription description) {
                withPeerReadLock(() -> peer.setLocalDescription(new SdpObserverAdapter() {
                    @Override public void onSetSuccess() {
                        signalLocalDescription(
                                () -> listener.onLocalOffer(description.description));
                    }
                    @Override public void onSetFailure(String error) {
                        notifyError(new IllegalStateException(error));
                    }
                }, description));
            }
            @Override public void onCreateFailure(String error) {
                notifyError(new IllegalStateException(error));
            }
        }, new MediaConstraints()));
    }

    public void acceptOffer(String sdp) {
        validateSdp(sdp);
        synchronized (stateLock) {
            if (closed.get()) return;
            localDescriptionSignaled = false;
        }
        withPeerReadLock(() -> peer.setRemoteDescription(new SdpObserverAdapter() {
            @Override public void onSetSuccess() {
                if (closed.get()) return;
                markRemoteDescriptionApplied();
                withPeerReadLock(() -> peer.createAnswer(new SdpObserverAdapter() {
                    @Override public void onCreateSuccess(SessionDescription description) {
                        withPeerReadLock(() -> peer.setLocalDescription(new SdpObserverAdapter() {
                            @Override public void onSetSuccess() {
                                signalLocalDescription(
                                        () -> listener.onLocalAnswer(description.description));
                            }
                            @Override public void onSetFailure(String error) {
                                notifyError(new IllegalStateException(error));
                            }
                        }, description));
                    }
                    @Override public void onCreateFailure(String error) {
                        notifyError(new IllegalStateException(error));
                    }
                }, new MediaConstraints()));
            }
            @Override public void onSetFailure(String error) {
                notifyError(new IllegalStateException(error));
            }
        }, new SessionDescription(SessionDescription.Type.OFFER, sdp)));
    }

    public void acceptAnswer(String sdp) {
        validateSdp(sdp);
        withPeerReadLock(() -> peer.setRemoteDescription(new SdpObserverAdapter() {
            @Override public void onSetSuccess() {
                if (closed.get()) return;
                markRemoteDescriptionApplied();
                notifyState("remote-answer-applied");
            }
            @Override public void onSetFailure(String error) {
                notifyError(new IllegalStateException(error));
            }
        }, new SessionDescription(SessionDescription.Type.ANSWER, sdp)));
    }

    public void addIce(String sdpMid, int sdpMLineIndex, String candidate) {
        if (closed.get()) return;
        if (sdpMid == null || sdpMid.isEmpty() || sdpMLineIndex < 0) {
            throw new IllegalArgumentException("Invalid ICE candidate media line");
        }
        if (candidate == null
                || candidate.length() > MAX_ICE_CANDIDATE_BYTES
                || candidate.getBytes(StandardCharsets.UTF_8).length
                        > MAX_ICE_CANDIDATE_BYTES) {
            throw new IllegalArgumentException("Invalid or oversized ICE candidate");
        }
        IceCandidate value = new IceCandidate(sdpMid, sdpMLineIndex, candidate);
        synchronized (stateLock) {
            if (closed.get()) return;
            if (!remoteDescriptionApplied) {
                pendingRemoteIce.offer(value);
                return;
            }
        }
        withPeerReadLock(() -> {
            if (!peer.addIceCandidate(value)) {
                notifyError(new IllegalStateException("WebRTC rejected ICE candidate"));
            }
        });
    }

    private void withPeerReadLock(Runnable action) {
        peerLock.readLock().lock();
        try {
            if (closed.get()) return;
            action.run();
        } catch (IllegalStateException disposed) {
            if (!closed.get()) {
                notifyError(disposed);
            }
        } finally {
            peerLock.readLock().unlock();
        }
    }

    private void signalLocalDescription(Runnable signalDescription) {
        List<IceCandidate> drained;
        synchronized (signalEmitLock) {
            if (closed.get()) return;
            signalDescription.run();
            synchronized (stateLock) {
                if (closed.get()) return;
                localDescriptionSignaled = true;
                drained = pendingLocalIce.drain();
            }
            for (IceCandidate candidate : drained) {
                if (closed.get()) return;
                emitLocalIceCandidate(candidate);
            }
        }
    }

    private void emitLocalIceCandidate(IceCandidate candidate) {
        String value = candidate == null ? null : candidate.sdp;
        if (value == null
                || value.length() > MAX_ICE_CANDIDATE_BYTES
                || value.getBytes(StandardCharsets.UTF_8).length
                        > MAX_ICE_CANDIDATE_BYTES) {
            notifyError(new IllegalArgumentException("Invalid local ICE candidate"));
            return;
        }
        if (!closed.get()) {
            listener.onIceCandidate(candidate);
        }
    }

    private void markRemoteDescriptionApplied() {
        List<IceCandidate> drained;
        synchronized (stateLock) {
            if (closed.get()) return;
            remoteDescriptionApplied = true;
            drained = pendingRemoteIce.drain();
        }
        withPeerReadLock(() -> {
            for (IceCandidate candidate : drained) {
                if (closed.get()) return;
                if (!peer.addIceCandidate(candidate)) {
                    notifyError(new IllegalStateException(
                            "WebRTC rejected queued ICE candidate"));
                }
            }
        });
    }

    private static void validateSdp(String sdp) {
        if (sdp == null
                || !sdp.startsWith("v=0")
                || sdp.length() > MAX_SDP_BYTES
                || sdp.getBytes(StandardCharsets.UTF_8).length > MAX_SDP_BYTES) {
            throw new IllegalArgumentException("Invalid or oversized SDP");
        }
    }

    private static void disposeChannelQuietly(DataChannel channel) {
        if (channel == null) return;
        try { channel.unregisterObserver(); } catch (Exception ignored) {}
        try { channel.close(); } catch (Exception ignored) {}
        try { channel.dispose(); } catch (Exception ignored) {}
    }

    private void releaseScreenCaptureAfterProjectionStop() {
        org.webrtc.VideoCapturer capturerToStop;
        SurfaceTextureHelper helperToDispose;
        synchronized (stateLock) {
            if (closed.get()) return;
            // Only release the capturer and texture helper here; keep videoTrack/videoSource alive
            // until close() disposes peer so active RtpSender never references a disposed track.
            capturerToStop = screenCapturer;
            screenCapturer = null;
            helperToDispose = surfaceTextureHelper;
            surfaceTextureHelper = null;
        }
        if (capturerToStop != null) {
            try { capturerToStop.stopCapture(); } catch (Exception ignored) {}
            try { capturerToStop.dispose(); } catch (Exception ignored) {}
        }
        if (helperToDispose != null) {
            try { helperToDispose.dispose(); } catch (Exception ignored) {}
        }
    }

    @Override public void close() {
        org.webrtc.VideoCapturer localScreen;
        CameraVideoCapturer localCamera;
        DataChannel localControl;
        VideoTrack localVideoTrack;
        AudioTrack localAudioTrack;
        VideoSource localVideoSource;
        AudioSource localAudioSource;
        SurfaceTextureHelper localHelper;

        // Flip closed under writeLock so no peer.*/controlChannel.* call is active when we snapshot & dispose.
        peerLock.writeLock().lock();
        try {
            if (!closed.compareAndSet(false, true)) return;
            synchronized (stateLock) {
                localScreen = screenCapturer;
                screenCapturer = null;
                localCamera = cameraCapturer;
                cameraCapturer = null;
                localControl = controlChannel;
                controlChannel = null;
                remoteAudioTrack = null;
                localVideoTrack = videoTrack;
                videoTrack = null;
                localAudioTrack = audioTrack;
                audioTrack = null;
                localVideoSource = videoSource;
                videoSource = null;
                localAudioSource = audioSource;
                audioSource = null;
                localHelper = surfaceTextureHelper;
                surfaceTextureHelper = null;
                pendingControl.clear();
                pendingLocalIce.clear();
                pendingRemoteIce.clear();
            }
        } finally {
            peerLock.writeLock().unlock();
        }

        // Perform all blocking native stop/dispose operations outside every Java monitor.
        if (localScreen != null) {
            try { localScreen.stopCapture(); } catch (Exception ignored) {}
            try { localScreen.dispose(); } catch (Exception ignored) {}
        }
        if (localCamera != null) {
            try { localCamera.stopCapture(); } catch (Exception ignored) {}
            try { localCamera.dispose(); } catch (Exception ignored) {}
        }
        disposeChannelQuietly(localControl);
        if (peer != null) {
            try { peer.close(); } catch (Exception ignored) {}
            try { peer.dispose(); } catch (Exception ignored) {}
        }
        if (localVideoTrack != null) {
            try { localVideoTrack.dispose(); } catch (Exception ignored) {}
        }
        if (localAudioTrack != null) {
            try { localAudioTrack.dispose(); } catch (Exception ignored) {}
        }
        if (localVideoSource != null) {
            try { localVideoSource.dispose(); } catch (Exception ignored) {}
        }
        if (localAudioSource != null) {
            try { localAudioSource.dispose(); } catch (Exception ignored) {}
        }
        if (localHelper != null) {
            try { localHelper.dispose(); } catch (Exception ignored) {}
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
