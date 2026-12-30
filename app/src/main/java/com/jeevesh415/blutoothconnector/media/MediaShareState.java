package com.jeevesh415.blutoothconnector.media;

import java.util.Locale;

/** Matches WebRTC engine state strings that mean a share has ended. */
public final class MediaShareState {
    private MediaShareState() {}

    public static boolean isTerminal(String state) {
        if (state == null || state.isEmpty()) return false;
        String normalized = state.trim().toLowerCase(Locale.US);
        if ("closed".equals(normalized)
                || "failed".equals(normalized)
                || "stopped".equals(normalized)) {
            return true;
        }
        return normalized.endsWith(":closed")
                || normalized.endsWith(":failed")
                || normalized.endsWith(":stopped")
                || "peer:closed".equals(normalized)
                || "peer:failed".equals(normalized)
                || "ice:failed".equals(normalized)
                || "mediaprojection:stopped".equals(normalized);
    }
}
