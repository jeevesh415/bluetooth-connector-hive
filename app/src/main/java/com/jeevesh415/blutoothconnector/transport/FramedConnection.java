package com.jeevesh415.blutoothconnector.transport;

import com.jeevesh415.blutoothconnector.protocol.Frame;
import com.jeevesh415.blutoothconnector.protocol.Protocol;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.EOFException;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

public final class FramedConnection implements AutoCloseable {
    public interface Listener {
        void onFrame(Frame frame);
        void onClosed(Exception error);
    }

    private final DataInputStream input;
    private final DataOutputStream output;
    private final Listener listener;
    private final Object txLock = new Object();
    private volatile boolean running;
    private volatile boolean closed;

    public FramedConnection(InputStream input, OutputStream output, Listener listener) {
        if (input == null || output == null || listener == null) {
            throw new IllegalArgumentException("Streams and listener are required");
        }
        this.input = new DataInputStream(input);
        this.output = new DataOutputStream(new java.io.BufferedOutputStream(output, 16 * 1024));
        this.listener = listener;
    }

    public synchronized void startReader() {
        if (running || closed) return;
        running = true;
        Thread reader = new Thread(() -> {
            Exception failure = null;
            try {
                while (running && !closed) {
                    int length = input.readInt();
                    if (length <= 0 || length > Protocol.MAX_FRAME_BYTES) {
                        throw new IOException("Invalid frame length: " + length);
                    }
                    byte[] bytes = new byte[length];
                    input.readFully(bytes);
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
            output.writeInt(bytes.length);
            output.write(bytes);
            output.flush();
        }
    }

    public boolean isRunning() {
        return running && !closed;
    }

    @Override
    public void close() throws IOException {
        if (closed) return;
        closed = true;
        running = false;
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
