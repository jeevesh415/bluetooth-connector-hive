package com.jeevesh415.blutoothconnector.protocol;

import android.content.Context;

import com.jeevesh415.blutoothconnector.capability.Capability;
import com.jeevesh415.blutoothconnector.capability.CapabilityRegistry;
import com.jeevesh415.blutoothconnector.control.RemoteControlAuthorization;

import org.json.JSONObject;

public final class CommandRouter {
    private static final int MAX_REQUEST_ID = 128;
    private static final int MAX_CAPABILITY_ID = 128;
    private static final int MAX_OPERATION = 128;

    private final CapabilityRegistry registry;
    private final CommandDeduplicator deduplicator = new CommandDeduplicator();

    public CommandRouter(CapabilityRegistry registry) {
        if (registry == null) throw new IllegalArgumentException("registry");
        this.registry = registry;
    }

    public Frame route(Frame command) throws Exception {
        return route(command, "default", null);
    }

    public Frame route(Frame command, String namespace) throws Exception {
        return route(command, namespace, null);
    }

    public Frame route(
            Frame command,
            String namespace,
            Context context) throws Exception {
        if (command == null || !Protocol.COMMAND.equals(command.type)) {
            return error(command, "NOT_COMMAND", "Frame is not a command");
        }
        if (command.version != Protocol.VERSION) {
            return error(command, "UNSUPPORTED_VERSION", "Unsupported protocol version");
        }

        String requestId = strictString(command.payload, "requestId");
        String scope = (namespace == null || namespace.isEmpty()) ? "default" : namespace;

        if (requestId == null || requestId.isEmpty()) {
            return error(command, "MISSING_REQUEST_ID", "requestId is required");
        }
        if (requestId.length() > MAX_REQUEST_ID) {
            return error(command, "REQUEST_ID_TOO_LONG", "requestId is too long");
        }

        String capabilityId = strictString(command.payload, "capability");
        String operation = strictString(command.payload, "operation");
        if (capabilityId == null || capabilityId.isEmpty()) {
            return error(command, "MISSING_CAPABILITY", "capability must be a non-empty string");
        }
        if (operation == null || operation.isEmpty()) {
            return error(command, "MISSING_OPERATION", "operation must be a non-empty string");
        }
        if (capabilityId.length() > MAX_CAPABILITY_ID
                || operation.length() > MAX_OPERATION) {
            return error(command, "FIELD_TOO_LONG", "capability or operation is too long");
        }

        Capability capability = null;
        for (Capability candidate : registry.all()) {
            if (candidate.id().equals(capabilityId)) {
                capability = candidate;
                break;
            }
        }
        if (capability == null) {
            return error(command, "CAPABILITY_NOT_FOUND", capabilityId);
        }

        // Check authorization BEFORE consulting the dedup cache so revoking access
        // immediately blocks replay of previously cached sensitive results.
        if (capability.requiresExplicitAuthorization()
                && (context == null
                    || !RemoteControlAuthorization.isAuthorized(context, scope))) {
            return error(command, "AUTHORIZATION_REQUIRED",
                    "Peer is not explicitly authorized for this capability");
        }
        if (capability.requiresBulkAuthorization()
                && (context == null
                    || !com.jeevesh415.blutoothconnector.control.BulkTransferAuthorization
                        .isAuthorized(context, scope))) {
            return error(command, "BULK_AUTHORIZATION_REQUIRED",
                    "Peer is not explicitly authorized for file transfer management");
        }

        // Partition per scope and include capability/operation so reusing requestId cannot return a different command's result.
        String cacheKey = requestId.length() + ":" + requestId
                + ":" + capabilityId.length() + ":" + capabilityId
                + ":" + operation.length() + ":" + operation;
        Frame previous = deduplicator.get(scope, cacheKey);
        if (previous != null) return previous;

        if (!capability.canHandle(command)) {
            return error(command, "OPERATION_NOT_SUPPORTED", operation);
        }

        try {
            Frame result = capability.handle(command);
            Frame normalized = new Frame(
                    Protocol.VERSION,
                    Protocol.RESULT,
                    command.sequence,
                    System.currentTimeMillis(),
                    new JSONObject()
                            .put("requestId", requestId)
                            .put("status", "ok")
                            .put("result", result.payload)
                            .put("type", result.type));
            // Cache only terminal successful results (never auth rejections or transient errors).
            deduplicator.put(scope, cacheKey, normalized);
            return normalized;
        } catch (Exception error) {
            return error(command, "CAPABILITY_ERROR", error.getClass().getSimpleName());
        }
    }

    private static String strictString(JSONObject payload, String key) {
        if (payload == null || !payload.has(key) || payload.isNull(key)) {
            return null;
        }
        Object val = payload.opt(key);
        return val instanceof String ? (String) val : null;
    }

    private Frame error(Frame command, String code, String message)
            throws Exception {
        String requestId = "";
        if (command != null && command.payload != null) {
            Object raw = command.payload.opt("requestId");
            if (raw instanceof String && ((String) raw).length() <= MAX_REQUEST_ID) {
                requestId = (String) raw;
            }
        }
        long sequence = command == null ? 0 : command.sequence;

        return new Frame(
                Protocol.VERSION,
                Protocol.ERROR,
                sequence,
                System.currentTimeMillis(),
                new JSONObject()
                        .put("requestId", requestId)
                        .put("status", "error")
                        .put("code", code)
                        .put("message", message));
    }
}
