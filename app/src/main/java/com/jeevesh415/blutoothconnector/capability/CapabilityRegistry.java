package com.jeevesh415.blutoothconnector.capability;

import com.jeevesh415.blutoothconnector.protocol.Frame;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public final class CapabilityRegistry {
    private final List<Capability> capabilities = new ArrayList<>();

    public synchronized void register(Capability capability) {
        if (capability == null || capability.id() == null || capability.id().isEmpty()) {
            throw new IllegalArgumentException("capability");
        }
        List<Capability> replaced = new ArrayList<>();
        for (Capability existing : capabilities) {
            if (existing.id().equals(capability.id())) {
                replaced.add(existing);
            }
        }
        capabilities.removeAll(replaced);
        for (Capability old : replaced) {
            try { old.close(); } catch (Exception ignored) {}
        }
        capabilities.add(capability);
    }

    public synchronized List<Capability> all() {
        return Collections.unmodifiableList(new ArrayList<>(capabilities));
    }

    public synchronized Capability resolve(Frame command) {
        if (command == null) return null;
        for (Capability capability : capabilities) {
            if (capability.canHandle(command)) return capability;
        }
        return null;
    }

    public synchronized void closeAll() {
        for (Capability capability : capabilities) {
            try {
                capability.close();
            } catch (Exception ignored) {}
        }
        capabilities.clear();
    }
}
