package com.jeevesh415.blutoothconnector.media;

import org.junit.Test;

import static org.junit.Assert.assertFalse;
import static org.junit.Assert.assertTrue;

public class MediaShareStateTest {
    @Test
    public void recognizesEngineTerminalStates() {
        assertTrue(MediaShareState.isTerminal("closed"));
        assertTrue(MediaShareState.isTerminal("peer:CLOSED"));
        assertTrue(MediaShareState.isTerminal("peer:FAILED"));
        assertTrue(MediaShareState.isTerminal("ice:FAILED"));
        assertTrue(MediaShareState.isTerminal("mediaProjection:stopped"));
        assertTrue(MediaShareState.isTerminal("stopped"));
        assertFalse(MediaShareState.isTerminal("camera:back"));
        assertFalse(MediaShareState.isTerminal("audio:live"));
        assertFalse(MediaShareState.isTerminal("peer:CONNECTED"));
        assertFalse(MediaShareState.isTerminal("control:closed"));
        assertFalse(MediaShareState.isTerminal("channel:stopped"));
        assertFalse(MediaShareState.isTerminal(null));
    }
}
