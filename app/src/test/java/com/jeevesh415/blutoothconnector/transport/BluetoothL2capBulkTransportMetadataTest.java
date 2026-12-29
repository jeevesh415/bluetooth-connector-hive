package com.jeevesh415.blutoothconnector.transport;

import org.junit.Test;

import java.io.IOException;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public final class BluetoothL2capBulkTransportMetadataTest {
    @Test
    public void acceptsExactAndPartialFinalChunks() throws Exception {
        BluetoothL2capBulkTransport.validateTransferMetadata(
                512L * 1024L, 512 * 1024, 1);
        BluetoothL2capBulkTransport.validateTransferMetadata(
                512L * 1024L + 1L, 512 * 1024, 2);
        BluetoothL2capBulkTransport.validateTransferMetadata(
                16L * 1024L, 16 * 1024, 1);
        BluetoothL2capBulkTransport.validateTransferMetadata(
                8L * 1024L * 1024L * 1024L, 512 * 1024, 16384);
    }

    @Test(expected = IOException.class)
    public void rejectsChunkCountThatCannotCoverDeclaredFile() throws Exception {
        BluetoothL2capBulkTransport.validateTransferMetadata(
                512L * 1024L + 1L, 512 * 1024, 1);
    }

    @Test(expected = IOException.class)
    public void rejectsChunkCountThatClaimsExtraChunks() throws Exception {
        BluetoothL2capBulkTransport.validateTransferMetadata(
                512L * 1024L, 512 * 1024, 2);
    }

    @Test(expected = IOException.class)
    public void rejectsChunkSizeOutsideProtocolBounds() throws Exception {
        BluetoothL2capBulkTransport.validateTransferMetadata(
                1024, 1024, 1);
    }

    @Test(expected = IOException.class)
    public void rejectsZeroOrOversizedFileSize() throws Exception {
        BluetoothL2capBulkTransport.validateTransferMetadata(
                0L, 512 * 1024, 1);
    }

    @Test(expected = IOException.class)
    public void rejectsFileSizeAboveMaximumLimit() throws Exception {
        BluetoothL2capBulkTransport.validateTransferMetadata(
                8L * 1024L * 1024L * 1024L + 1L, 512 * 1024, 16385);
    }

    @Test
    public void validatesPsmBounds() {
        assertFalse(BluetoothL2capBulkTransport.isValidPsm(-1));
        assertFalse(BluetoothL2capBulkTransport.isValidPsm(0));
        assertFalse(BluetoothL2capBulkTransport.isValidPsm(65536));
        assertFalse(BluetoothL2capBulkTransport.isValidPsm(Integer.MAX_VALUE));
        assertTrue(BluetoothL2capBulkTransport.isValidPsm(1));
        assertTrue(BluetoothL2capBulkTransport.isValidPsm(128));
        assertTrue(BluetoothL2capBulkTransport.isValidPsm(65535));
    }

    @Test
    public void validatesChunkHeadersIncludingFinalPartialChunk() throws Exception {
        int chunkSize = 512 * 1024;
        long fileSize = chunkSize + 1234L;
        BluetoothL2capBulkTransport.validateChunkHeader(
                0, 0, chunkSize, chunkSize + MultipathCrypto.GCM_TAG_BYTES, chunkSize, fileSize);
        BluetoothL2capBulkTransport.validateChunkHeader(
                1, 1, 1234, 1234 + MultipathCrypto.GCM_TAG_BYTES, chunkSize, fileSize);
    }

    @Test(expected = IOException.class)
    public void rejectsOutOfOrderChunkIndex() throws Exception {
        int chunkSize = 512 * 1024;
        BluetoothL2capBulkTransport.validateChunkHeader(
                1, 0, chunkSize, chunkSize + MultipathCrypto.GCM_TAG_BYTES, chunkSize, chunkSize * 2L);
    }

    @Test(expected = IOException.class)
    public void rejectsMismatchedCiphertextTagLength() throws Exception {
        int chunkSize = 512 * 1024;
        BluetoothL2capBulkTransport.validateChunkHeader(
                0, 0, chunkSize, chunkSize + MultipathCrypto.GCM_TAG_BYTES - 1, chunkSize, chunkSize);
    }

    @Test(expected = IOException.class)
    public void rejectsWrongFinalChunkPlaintextLength() throws Exception {
        int chunkSize = 512 * 1024;
        long fileSize = chunkSize + 1234L;
        BluetoothL2capBulkTransport.validateChunkHeader(
                1, 1, 1235, 1235 + MultipathCrypto.GCM_TAG_BYTES, chunkSize, fileSize);
    }

    @Test(expected = IOException.class)
    public void rejectsChunkCountAboveCap() throws Exception {
        BluetoothL2capBulkTransport.validateChunkCount(1_000_001L);
    }
}
