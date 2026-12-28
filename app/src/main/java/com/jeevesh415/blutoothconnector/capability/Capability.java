package com.jeevesh415.blutoothconnector.capability;

import com.jeevesh415.blutoothconnector.protocol.Frame;

public interface Capability {
    String id();
    String version();
    boolean canHandle(Frame command);
    Frame handle(Frame command) throws Exception;

    /**
     * Capabilities that can mutate or expose sensitive device state must require
     * a separate user-granted peer authorization in addition to transport auth.
     */
    default boolean requiresExplicitAuthorization() {
        return false;
    }

    /**
     * Capabilities that inspect or mutate transferred files must additionally
     * require explicit bulk-transfer authorization from the peer owner.
     */
    default boolean requiresBulkAuthorization() {
        return false;
    }

    /** Release any registered OS listeners, callbacks, or worker threads. */
    default void close() {}
}
