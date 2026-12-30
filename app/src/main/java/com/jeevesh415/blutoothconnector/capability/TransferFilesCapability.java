package com.jeevesh415.blutoothconnector.capability;

import android.content.Context;

import com.jeevesh415.blutoothconnector.protocol.Frame;
import com.jeevesh415.blutoothconnector.protocol.Protocol;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.File;

/**
 * Authorized remote file manager strictly jailed to app-private {@code transfers/}.
 * Uses canonical path checks to prevent directory traversal.
 */
public final class TransferFilesCapability implements Capability {
    public static final String ID = "files.manage";
    private static final int MAX_ENTRIES = 200;

    private final Context context;

    public TransferFilesCapability(Context context) {
        this.context = context.getApplicationContext();
    }

    @Override public String id() { return ID; }
    @Override public String version() { return "1.0"; }
    @Override public boolean requiresExplicitAuthorization() { return true; }
    @Override public boolean requiresBulkAuthorization() { return true; }

    @Override public boolean canHandle(Frame command) {
        if (command == null
                || !Protocol.COMMAND.equals(command.type)
                || !ID.equals(command.payload.optString("capability", ""))) {
            return false;
        }
        String op = command.payload.optString("operation", "");
        return "list".equals(op) || "delete".equals(op);
    }

    @Override public Frame handle(Frame command) throws Exception {
        String op = command.payload.optString("operation", "");
        JSONObject args = command.payload.optJSONObject("arguments");
        if (args == null) args = command.payload;

        File root = new File(context.getFilesDir(), "transfers");
        String rootCanonical = root.getCanonicalPath() + File.separator;

        if ("list".equals(op)) {
            JSONArray files = new JSONArray();
            File[] listed = root.listFiles();
            if (listed != null) {
                for (File f : listed) {
                    if (files.length() >= MAX_ENTRIES) break;
                    if (!f.isFile()) continue;
                    if (java.nio.file.Files.isSymbolicLink(f.toPath())) continue;
                    if (!f.getCanonicalPath().startsWith(rootCanonical)) continue;
                    files.put(new JSONObject()
                            .put("name", f.getName())
                            .put("size", f.length())
                            .put("modifiedMs", f.lastModified()));
                }
            }
            return new Frame(
                    Protocol.VERSION,
                    Protocol.RESULT,
                    command.sequence,
                    System.currentTimeMillis(),
                    new JSONObject().put("files", files));
        }

        if ("delete".equals(op)) {
            Object rawName = args.has("name") && !args.isNull("name") ? args.opt("name") : null;
            String name = rawName instanceof String ? (String) rawName : "";
            if (!isSafeSingleFilename(name)) {
                throw new SecurityException("Invalid filename");
            }
            File target = new File(root, name);
            if (!target.getCanonicalPath().startsWith(rootCanonical)) {
                throw new SecurityException("Path traversal blocked");
            }
            boolean deleted = target.isFile() && target.delete();
            return new Frame(
                    Protocol.VERSION,
                    Protocol.RESULT,
                    command.sequence,
                    System.currentTimeMillis(),
                    new JSONObject().put("deleted", deleted).put("name", name));
        }

        throw new IllegalArgumentException("Unsupported files.manage operation: " + op);
    }

    static boolean isSafeSingleFilename(String name) {
        if (name == null || name.isEmpty() || ".".equals(name) || "..".equals(name)) {
            return false;
        }
        for (int i = 0; i < name.length(); i++) {
            char c = name.charAt(i);
            if (c == '\0' || c == '/' || c == '\\') {
                return false;
            }
        }
        return true;
    }
}
