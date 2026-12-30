package com.jeevesh415.blutoothconnector.transport;

import org.junit.Test;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class FileStagingTest {
    @Test
    public void keepsOriginalDisplayNameAndStripsPathSeparators() {
        assertEquals("holiday.jpg", FileStaging.sanitizeDisplayName("holiday.jpg"));
        assertEquals("notes_final.pdf", FileStaging.sanitizeDisplayName("notes final.pdf"));
        assertEquals("passwd", FileStaging.sanitizeDisplayName("../../passwd"));
        assertEquals("file.bin", FileStaging.sanitizeDisplayName(""));
        assertEquals("file.bin", FileStaging.sanitizeDisplayName(".."));
        String longName = "a".repeat(200) + ".mp4";
        String cleaned = FileStaging.sanitizeDisplayName(longName);
        assertTrue(cleaned.endsWith(".mp4"));
        assertTrue(cleaned.length() <= 180);
        assertFalse(cleaned.contains("/"));
    }
}
