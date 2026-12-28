package com.jeevesh415.blutoothconnector.coordinator;

/**
 * Pluggable decision interface for Hive link coordination.
 *
 * The default production implementation is {@link HeuristicCoordinatorPolicy}.
 * Once a Colab/Kaggle-trained model passes the Stage 3 closed-loop gate, it drops
 * in behind this exact same interface with zero transport or UI changes.
 */
public interface CoordinatorPolicy {
    String name();

    default int abiVersion() {
        return CoordinatorTypes.ABI_VERSION;
    }

    CoordinatorTypes.CoordinatorAction decide(CoordinatorTypes.TelemetrySnapshot snapshot);

    default void onFeedback(
            CoordinatorTypes.TelemetrySnapshot after,
            boolean stalled,
            double deliveredBps) {}

    default void reset() {}
}
