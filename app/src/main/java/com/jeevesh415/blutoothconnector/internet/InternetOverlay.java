package com.jeevesh415.blutoothconnector.internet;

import org.json.JSONObject;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * End-to-end encrypted overlay on top of a TCP or relay socket.
 * Only a peer that knows the pairing secret can finish the handshake.
 */
public final class InternetOverlay {
    public interface SecretLookup {
        byte[] secretFor(String remoteId);
    }

    public final InputStream input;
    public final OutputStream output;
    public final String remoteId;

    private InternetOverlay(InputStream input, OutputStream output, String remoteId) {
        this.input = input;
        this.output = output;
        this.remoteId = remoteId;
    }

    public static InternetOverlay handshake(Socket socket, byte[] pairSecret, String localId)
            throws Exception {
        return handshake(socket, localId, remoteId -> pairSecret);
    }

    public static InternetOverlay handshake(Socket socket, String localId, SecretLookup lookup)
            throws Exception {
        if (socket == null || lookup == null) {
            throw new IOException("Internet overlay requires a pairing lookup");
        }
        socket.setTcpNoDelay(true);
        InputStream rawIn = socket.getInputStream();
        OutputStream rawOut = socket.getOutputStream();
        rawOut.write(InternetCrypto.OVERLAY_MAGIC);
        rawOut.flush();
        byte[] magic = new byte[InternetCrypto.OVERLAY_MAGIC.length];
        new DataInputStream(rawIn).readFully(magic);
        if (!java.util.Arrays.equals(magic, InternetCrypto.OVERLAY_MAGIC)) {
            throw new IOException("Peer is not a Hive internet overlay");
        }

        byte[] localNonce = InternetCrypto.randomBytes(InternetCrypto.NONCE_BYTES);
        JSONObject hello = new JSONObject()
                .put("t", "hello")
                .put("id", localId)
                .put("nonce", Base64.getEncoder().encodeToString(localNonce));
        writePlain(rawOut, hello.toString().getBytes(StandardCharsets.UTF_8));

        JSONObject peer = new JSONObject(new String(readPlain(rawIn), StandardCharsets.UTF_8));
        String remoteId = peer.optString("id", "");
        byte[] remoteNonce = Base64.getDecoder().decode(peer.optString("nonce", ""));
        if (remoteId.isEmpty() || remoteNonce.length != InternetCrypto.NONCE_BYTES) {
            throw new IOException("Invalid overlay hello");
        }
        byte[] pairSecret = lookup.secretFor(remoteId);
        if (pairSecret == null || pairSecret.length != InternetCrypto.SECRET_BYTES) {
            throw new IOException("No pairing secret for " + remoteId);
        }

        JSONObject macMsg = new JSONObject()
                .put("t", "mac")
                .put("mac", Base64.getEncoder().encodeToString(
                        InternetCrypto.overlayHelloMac(pairSecret, localId, localNonce)));
        writePlain(rawOut, macMsg.toString().getBytes(StandardCharsets.UTF_8));
        JSONObject peerMac = new JSONObject(new String(readPlain(rawIn), StandardCharsets.UTF_8));
        byte[] remoteMac = Base64.getDecoder().decode(peerMac.optString("mac", ""));
        byte[] expected = InternetCrypto.overlayHelloMac(pairSecret, remoteId, remoteNonce);
        if (!InternetCrypto.macEquals(expected, remoteMac)) {
            throw new IOException("Overlay pairing secret mismatch");
        }
        byte[] key = InternetCrypto.overlaySessionKey(pairSecret, localNonce, remoteNonce);
        return new InternetOverlay(
                new DecryptingInputStream(rawIn, key),
                new EncryptingOutputStream(rawOut, key),
                remoteId);
    }

    private static void writePlain(OutputStream out, byte[] payload) throws IOException {
        DataOutputStream data = new DataOutputStream(out);
        data.writeInt(payload.length);
        data.write(payload);
        data.flush();
    }

    private static byte[] readPlain(InputStream in) throws IOException {
        DataInputStream data = new DataInputStream(in);
        int len = data.readInt();
        if (len <= 0 || len > 4096) throw new IOException("Invalid overlay hello length");
        byte[] buf = new byte[len];
        data.readFully(buf);
        return buf;
    }

    private static final class EncryptingOutputStream extends OutputStream {
        private final OutputStream out;
        private final byte[] key;

        EncryptingOutputStream(OutputStream out, byte[] key) {
            this.out = out;
            this.key = key;
        }

        @Override public void write(int b) throws IOException {
            write(new byte[] {(byte) b}, 0, 1);
        }

        @Override public void write(byte[] b, int off, int len) throws IOException {
            try {
                byte[] plain = new byte[len];
                System.arraycopy(b, off, plain, 0, len);
                byte[] record = InternetCrypto.encrypt(key, plain);
                DataOutputStream data = new DataOutputStream(out);
                data.writeInt(record.length);
                data.write(record);
                data.flush();
            } catch (IOException error) {
                throw error;
            } catch (Exception error) {
                throw new IOException("overlay encrypt failed", error);
            }
        }

        @Override public void flush() throws IOException { out.flush(); }
        @Override public void close() throws IOException { out.close(); }
    }

    private static final class DecryptingInputStream extends InputStream {
        private final InputStream in;
        private final byte[] key;
        private byte[] buf = new byte[0];
        private int pos;

        DecryptingInputStream(InputStream in, byte[] key) {
            this.in = in;
            this.key = key;
        }

        @Override public int read() throws IOException {
            byte[] one = new byte[1];
            int n = read(one, 0, 1);
            return n < 0 ? -1 : (one[0] & 0xff);
        }

        @Override public int read(byte[] b, int off, int len) throws IOException {
            if (pos >= buf.length) {
                fill();
                if (buf.length == 0) return -1;
            }
            int n = Math.min(len, buf.length - pos);
            System.arraycopy(buf, pos, b, off, n);
            pos += n;
            return n;
        }

        private void fill() throws IOException {
            DataInputStream data = new DataInputStream(in);
            int recLen;
            try {
                recLen = data.readInt();
            } catch (IOException eof) {
                buf = new byte[0];
                pos = 0;
                return;
            }
            if (recLen <= 0 || recLen > 128 * 1024) throw new IOException("Invalid overlay record");
            byte[] record = new byte[recLen];
            data.readFully(record);
            try {
                buf = InternetCrypto.decrypt(key, record);
                pos = 0;
            } catch (Exception error) {
                throw new IOException("overlay decrypt failed", error);
            }
        }
    }
}
