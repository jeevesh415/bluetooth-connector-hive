package com.jeevesh415.blutoothconnector.capability;

import com.jeevesh415.blutoothconnector.control.RemoteInputAccessibilityService;
import com.jeevesh415.blutoothconnector.protocol.Frame;
import com.jeevesh415.blutoothconnector.protocol.Protocol;

import org.json.JSONObject;

public final class RemoteControlCapability implements Capability {
    public RemoteControlCapability() {}

    @Override public String id() { return "remote.control"; }
    @Override public String version() { return "2.1"; }
    @Override public boolean requiresExplicitAuthorization() { return true; }

    @Override public boolean canHandle(Frame command) {
        if (command == null
                || !Protocol.COMMAND.equals(command.type)
                || !id().equals(command.payload.optString("capability", ""))) {
            return false;
        }
        String operation = command.payload.optString("operation", "");
        return "input".equals(operation) || "node".equals(operation);
    }

    @Override public Frame handle(Frame command) throws Exception {
        RemoteInputAccessibilityService service =
                RemoteInputAccessibilityService.instance();
        if (service == null) {
            throw new IllegalStateException("Accessibility control service is not enabled");
        }

        String operation = command.payload.optString("operation", "");
        JSONObject args = command.payload.optJSONObject("arguments");
        if (args == null) args = command.payload;

        boolean ok;
        if ("input".equals(operation)) {
            JSONObject input = args.optJSONObject("input");
            if (input == null) input = args;
            ok = service.execute(input);
        } else if ("node".equals(operation)) {
            JSONObject node = args.optJSONObject("node");
            if (node == null) node = args;
            ok = service.executeNode(node);
        } else {
            throw new IllegalArgumentException("Unsupported operation: " + operation);
        }

        if (!ok) {
            throw new IllegalStateException("Remote action rejected by accessibility service");
        }

        return new Frame(
                Protocol.VERSION,
                Protocol.RESULT,
                command.sequence,
                System.currentTimeMillis(),
                new JSONObject().put("accepted", true));
    }
}