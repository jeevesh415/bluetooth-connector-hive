package com.jeevesh415.blutoothconnector.transport;

import com.jeevesh415.blutoothconnector.protocol.Frame;
import com.jeevesh415.blutoothconnector.protocol.Protocol;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.util.Arrays;

import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;

/**
 * Length-prefixed JSON framing with optional post-handshake AES-256-GCM transport encryption.
 *
 * Plaintext wire format (handshake only): [int32 len > 0][UTF-8 JSON]
 * Encrypted wire format: [int32 -ctLen][uint64 nonceSeq][ciphertext || 16-byte GCM tag]
 */
public final class FramedConnection implements AutoCloseable {
    public interface Listener {
        void onFrame(Frame frame);
        void onClosed(Exception error);
    }

    private static final int GCM_TAG_BITS = 128;
    private static final int GCM_TAG_BYTES = 16;
    private static final byte[] AAD_PREFIX = "BCL-GCM-1".getBytes(StandardCharsets.US_ASCII);

    private final DataInputStream input;
    private final DataOutputStream output;
    private final Listener listener;
    private final Object txLock = new Object();
    private volatile boolean running;
    private volatile boolean closed;

    private volatile SecretKeySpec txKey;
    private volatile SecretKeySpec rxKey;
    private volatile boolean requireEncryptedRx;
    private long txNonceCounter;
    private long rxHighestNonce = -1L;

    public FramedConnection(InputStream input, OutputStream output, Listener listener) {
        if (input == null || output == null || listener == null) {
            throw new IllegalArgumentException("Streams and listener are required");
        }
        this.input = new DataInputStream(input);
        this.output = new DataOutputStream(new java.io.BufferedOutputStream(output, 16 * 1024));
        this.listener = listener;
    }

    public void enableTxEncryption(byte[] keyBytes) {
        if (keyBytes == null || keyBytes.length != 32) {
            throw new IllegalArgumentException("AES-256 key must be 32 bytes");
        }
        synchronized (txLock) {
            this.txKey = new SecretKeySpec(keyBytes.clone(), "AES");
            this.txNonceCounter = 0L;
        }
    }

    /** Installs the RX key so encrypted frames are accepted immediately while plaintext AUTH_OK finishes. */
    public void setPendingRxKey(byte[] keyBytes) {
        if (keyBytes == null || keyBytes.length != 32) {
            throw new IllegalArgumentException("AES-256 key must be 32 bytes");
        }
        this.rxKey = new SecretKeySpec(keyBytes.clone(), "AES");
    }

    /** Enforces that no unencrypted frames may be received for the remainder of the session. */
    public void requireEncryptedRx() {
        if (this.rxKey == null) {
            throw new IllegalStateException("RX key must be installed before requiring encryption");
        }
        this.requireEncryptedRx = true;
    }

    public boolean isEncrypted() {
        return txKey != null && rxKey != null && requireEncryptedRx;
    }

    public synchronized void startReader() {
        if (running || closed) return;
        running = true;
        Thread reader = new Thread(() -> {
            Exception failure = null;
            try {
                while (running && !closed) {
                    int marker = input.readInt();
                    byte[] bytes;
                    if (marker > 0) {
                        if (requireEncryptedRx) {
                            throw new SecurityException("Unencrypted frame rejected after authentication");
                        }
                        if (marker > Protocol.MAX_FRAME_BYTES) {
                            throw new IOException("Invalid frame length: " + marker);
                        }
                        bytes = new byte[marker];
                        input.readFully(bytes);
                    } else if (marker < 0 && marker != Integer.MIN_VALUE) {
                        int ctLen = -marker;
                        SecretKeySpec key = rxKey;
                        if (key == null) {
                            throw new SecurityException("Encrypted frame received before session key established");
                        }
                        int maxCtLen = Protocol.MAX_FRAME_BYTES + GCM_TAG_BYTES;
                        if (ctLen <= GCM_TAG_BYTES || ctLen > maxCtLen) {
                            throw new IOException("Invalid encrypted frame length: " + ctLen);
                        }
                        long nonceSeq = input.readLong();
                        if (nonceSeq <= rxHighestNonce || nonceSeq < 0L) {
                            throw new SecurityException("Replayed or out-of-order encrypted frame nonce");
                        }
                        byte[] ciphertext = new byte[ctLen];
                        input.readFully(ciphertext);
                        bytes = decrypt(key, nonceSeq, ciphertext);
                        rxHighestNonce = nonceSeq;
                        if (bytes.length <= 0 || bytes.length > Protocol.MAX_FRAME_BYTES) {
                            throw new IOException("Decrypted frame exceeds max allowed size");
                        }
                    } else {
                        throw new IOException("Invalid frame length marker: " + marker);
                    }

                    Frame frame = Frame.fromBytes(bytes);
                    if (frame.version != Protocol.VERSION) {
                        throw new IOException("Unsupported protocol version: " + frame.version);
                    }
                    if (frame.type.length() > 32) {
                        throw new IOException("Frame type too long");
                    }
                    listener.onFrame(frame);
                }
            } catch (EOFException e) {
                failure = e;
            } catch (Exception e) {
                failure = e;
            } finally {
                running = false;
                try {
                    close();
                } catch (IOException ignored) {}
                listener.onClosed(failure);
            }
        }, "bluetooth-frame-reader");
        reader.setDaemon(true);
        reader.start();
    }

    public void send(Frame frame) throws Exception {
        if (frame == null) throw new IllegalArgumentException("frame");
        if (closed) throw new IOException("Connection closed");
        if (frame.version != Protocol.VERSION) {
            throw new IOException("Unsupported protocol version: " + frame.version);
        }
        byte[] bytes = frame.toBytes();
        if (bytes.length <= 0 || bytes.length > Protocol.MAX_FRAME_BYTES) {
            throw new IOException("Frame too large");
        }
        synchronized (txLock) {
            if (closed) throw new IOException("Connection closed");
            SecretKeySpec key = txKey;
            if (key == null) {
                output.writeInt(bytes.length);
                output.write(bytes);
            } else {
                if (txNonceCounter == Long.MAX_VALUE) {
                    throw new IOException("Session nonce counter exhausted");
                }
                long seq = txNonceCounter++;
                byte[] ciphertext = encrypt(key, seq, bytes);
                output.writeInt(-ciphertext.length);
                output.writeLong(seq);
                output.write(ciphertext);
            }
            output.flush();
        }
    }

    private static byte[] encrypt(SecretKeySpec key, long seq, byte[] plaintext)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, nonceFor(seq)));
        cipher.updateAAD(aadFor(seq));
        return cipher.doFinal(plaintext);
    }

    private static byte[] decrypt(SecretKeySpec key, long seq, byte[] ciphertext)
            throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.DECRYPT_MODE, key, new GCMParameterSpec(GCM_TAG_BITS, nonceFor(seq)));
        cipher.updateAAD(aadFor(seq));
        return cipher.doFinal(ciphertext);
    }

    private static byte[] nonceFor(long seq) {
        ByteBuffer buf = ByteBuffer.allocate(12);
        buf.putInt(0);
        buf.putLong(seq);
        return buf.array();
    }

    private static byte[] aadFor(long seq) {
        ByteBuffer buf = ByteBuffer.allocate(AAD_PREFIX.length + 8);
        buf.put(AAD_PREFIX);
        buf.putLong(seq);
        return buf.array();
    }

    public boolean isRunning() {
        return running && !closed;
    }

    @Override
    public void close() throws IOException {
        if (closed) return;
        closed = true;
        running = false;
        txKey = null;
        rxKey = null;
        IOException first = null;
        try {
            input.close();
        } catch (IOException e) {
            first = e;
        }
        try {
            output.close();
        } catch (IOException e) {
            if (first == null) first = e;
        }
        if (first != null) throw first;
    }
}
