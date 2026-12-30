package com.jeevesh415.blutoothconnector.internet;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;

/** Blocking streams over one persistent iroh control session. */
public final class IrohSessionStream {
    private final long sessionId;
    private final InputStream input;
    private final OutputStream output;

    public IrohSessionStream(long sessionId) {
        if (sessionId <= 0L) throw new IllegalArgumentException("sessionId");
        this.sessionId = sessionId;
        this.input = new SessionInputStream(sessionId);
        this.output = new SessionOutputStream(sessionId);
    }

    public InputStream input() { return input; }
    public OutputStream output() { return output; }
    public long sessionId() { return sessionId; }

    public void close() {
        try { input.close(); } catch (IOException ignored) {}
        try { output.close(); } catch (IOException ignored) {}
        HiveNetBridge.sessionClose(sessionId);
    }

    private static final class SessionInputStream extends InputStream {
        private final long sessionId;
        private byte[] pending = new byte[0];
        private int offset;
        private volatile boolean closed;

        SessionInputStream(long sessionId) { this.sessionId = sessionId; }

        @Override public int read() throws IOException {
            byte[] one = new byte[1];
            int n = read(one, 0, 1);
            return n < 0 ? -1 : (one[0] & 0xff);
        }

        @Override public int read(byte[] b, int off, int len) throws IOException {
            if (closed) return -1;
            if (b == null) throw new NullPointerException();
            if (off < 0 || len < 0 || off + len > b.length) throw new IndexOutOfBoundsException();
            if (len == 0) return 0;
            while (offset >= pending.length) {
                if (closed) return -1;
                byte[] chunk = HiveNetBridge.sessionRead(sessionId, Math.max(len, 16 * 1024));
                if (chunk == null) throw new IOException("iroh session read failed");
                if (chunk.length == 0) continue;
                pending = chunk;
                offset = 0;
            }
            int n = Math.min(len, pending.length - offset);
            System.arraycopy(pending, offset, b, off, n);
            offset += n;
            return n;
        }

        @Override public void close() { closed = true; }
    }

    private static final class SessionOutputStream extends OutputStream {
        private final long sessionId;
        private volatile boolean closed;

        SessionOutputStream(long sessionId) { this.sessionId = sessionId; }

        @Override public void write(int b) throws IOException {
            write(new byte[] {(byte) b}, 0, 1);
        }

        @Override public void write(byte[] b, int off, int len) throws IOException {
            if (closed) throw new IOException("iroh session closed");
            if (b == null) throw new NullPointerException();
            if (off < 0 || len < 0 || off + len > b.length) throw new IndexOutOfBoundsException();
            if (len == 0) return;
            byte[] slice = new byte[len];
            System.arraycopy(b, off, slice, 0, len);
            if (!HiveNetBridge.sessionWrite(sessionId, slice)) {
                throw new IOException("iroh session write failed");
            }
        }

        @Override public void close() { closed = true; }
    }
}
