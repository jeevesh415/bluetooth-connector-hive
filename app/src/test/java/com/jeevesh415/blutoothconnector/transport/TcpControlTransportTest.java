package com.jeevesh415.blutoothconnector.transport;

import org.junit.Test;

import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class TcpControlTransportTest {
    @Test
    public void hostValidationAndPeerKeyFormatting() {
        assertTrue(TcpControlTransport.isValidHost("100.64.1.2"));
        assertTrue(TcpControlTransport.isValidHost("phone-b.tailnet.ts.net"));
        assertTrue(TcpControlTransport.isValidHost("::1"));
        assertFalse(TcpControlTransport.isValidHost(""));
        assertFalse(TcpControlTransport.isValidHost("   "));
        assertFalse(TcpControlTransport.isValidHost("bad host"));
        assertFalse(TcpControlTransport.isValidHost("https://example.com"));
        assertEquals("ip:100.64.1.2:47823",
                TcpControlTransport.formatPeerKey(" 100.64.1.2 ", 47823));
        assertEquals("ip:phone.ts.net:47823",
                TcpControlTransport.formatPeerKey("Phone.TS.NET", 47823));
        assertTrue(com.jeevesh415.blutoothconnector.security.SessionAuthenticator
                .isValidPeerAddress("AA:BB:CC:DD:EE:FF"));
        assertTrue(com.jeevesh415.blutoothconnector.security.SessionAuthenticator
                .isValidPeerAddress("ip:100.64.1.2"));
        assertTrue(com.jeevesh415.blutoothconnector.security.SessionAuthenticator
                .isValidPeerAddress("ip:100.64.1.2:47823"));
        assertFalse(com.jeevesh415.blutoothconnector.security.SessionAuthenticator
                .isValidPeerAddress("ip:"));
        assertFalse(com.jeevesh415.blutoothconnector.security.SessionAuthenticator
                .isValidPeerAddress("ip:bad/path"));
        assertFalse(com.jeevesh415.blutoothconnector.security.SessionAuthenticator
                .isValidPeerAddress("not-a-peer"));
    }

    @Test
    public void loopbackConnectAndAcceptExchangeData() throws Exception {
        CountDownLatch serverConnected = new CountDownLatch(1);
        CountDownLatch clientConnected = new CountDownLatch(1);
        AtomicReference<Socket> serverSock = new AtomicReference<>();
        AtomicReference<Socket> clientSock = new AtomicReference<>();
        AtomicReference<Exception> errorRef = new AtomicReference<>();

        try (TcpControlTransport server = new TcpControlTransport(new TcpControlTransport.Listener() {
            @Override public void onConnected(String peerKey, String displayName,
                                              Socket socket, boolean incoming) {
                assertTrue(incoming);
                assertTrue(peerKey.startsWith("ip:"));
                serverSock.set(socket);
                serverConnected.countDown();
            }

            @Override public void onError(String peerKey, Exception error) {
                errorRef.compareAndSet(null, error);
            }
        }); TcpControlTransport client = new TcpControlTransport(new TcpControlTransport.Listener() {
            @Override public void onConnected(String peerKey, String displayName,
                                              Socket socket, boolean incoming) {
                assertFalse(incoming);
                assertTrue(peerKey.startsWith("ip:127.0.0.1:"));
                clientSock.set(socket);
                clientConnected.countDown();
            }

            @Override public void onError(String peerKey, Exception error) {
                errorRef.compareAndSet(null, error);
            }
        })) {
            // Bind ephemeral port (wait: startServer(0) falls back to DEFAULT_PORT by design,
            // so pick a free port via ServerSocket first).
            int port;
            try (java.net.ServerSocket probe = new java.net.ServerSocket(0)) {
                port = probe.getLocalPort();
            }
            server.startServer(port);
            assertTrue(server.isListening());
            assertEquals(port, server.listeningPort());

            client.connect("127.0.0.1", port);
            assertTrue("server accept timed out: " + errorRef.get(),
                    serverConnected.await(5, TimeUnit.SECONDS));
            assertTrue("client connect timed out: " + errorRef.get(),
                    clientConnected.await(5, TimeUnit.SECONDS));

            byte[] msg = "hive-ping".getBytes(StandardCharsets.UTF_8);
            clientSock.get().getOutputStream().write(msg);
            clientSock.get().getOutputStream().flush();

            byte[] buf = new byte[msg.length];
            int read = serverSock.get().getInputStream().read(buf);
            assertEquals(msg.length, read);
            assertEquals("hive-ping", new String(buf, StandardCharsets.UTF_8));
        } finally {
            Socket s = serverSock.get();
            if (s != null) s.close();
            Socket c = clientSock.get();
            if (c != null) c.close();
        }
    }
}
