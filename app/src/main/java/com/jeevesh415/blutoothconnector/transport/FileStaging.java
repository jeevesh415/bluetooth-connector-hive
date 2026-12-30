package com.jeevesh415.blutoothconnector.transport;

import android.content.ContentResolver;
import android.database.Cursor;
import android.net.Uri;

import java.io.BufferedOutputStream;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.Locale;
import java.util.UUID;

/**
 * Copies a user-picked content URI into app cache while preserving a cleaned
 * original display name for the wire transfer.
 */
public final class FileStaging {
    private static final int BUFFER_BYTES = 1024 * 1024;
    private static final int MAX_NAME = 180;

    private FileStaging() {}

    public static String sanitizeDisplayName(String display) {
        if (display == null) return "file.bin";
        String trimmed = display.trim().replace('\\', '/');
        int slash = trimmed.lastIndexOf('/');
        if (slash >= 0 && slash < trimmed.length() - 1) {
            trimmed = trimmed.substring(slash + 1);
        }
        if (trimmed.isEmpty()) return "file.bin";
        String cleaned = trimmed.replaceAll("[^a-zA-Z0-9._-]", "_");
        while (cleaned.startsWith(".")) {
            cleaned = cleaned.substring(1);
        }
        if (cleaned.isEmpty() || ".".equals(cleaned) || "..".equals(cleaned)) {
            return "file.bin";
        }
        if (cleaned.length() > MAX_NAME) {
            String ext = "";
            int dot = cleaned.lastIndexOf('.');
            if (dot > 0 && cleaned.length() - dot <= 16) {
                ext = cleaned.substring(dot);
            }
            int keep = Math.max(1, MAX_NAME - ext.length());
            cleaned = cleaned.substring(0, keep) + ext;
        }
        return cleaned;
    }

    public static String displayNameOf(ContentResolver resolver, Uri uri) {
        if (resolver == null || uri == null) return "file.bin";
        Cursor cursor = resolver.query(uri, new String[] {"_display_name"}, null, null, null);
        if (cursor != null) {
            try {
                if (cursor.moveToFirst()) {
                    String display = cursor.getString(0);
                    if (display != null && !display.isEmpty()) {
                        return sanitizeDisplayName(display);
                    }
                }
            } finally {
                cursor.close();
            }
        }
        String last = uri.getLastPathSegment();
        return sanitizeDisplayName(last);
    }

    public static File stage(ContentResolver resolver, Uri uri, File cacheDir) throws IOException {
        if (resolver == null || uri == null || cacheDir == null) {
            throw new IOException("Missing file staging inputs");
        }
        String name = displayNameOf(resolver, uri);
        File dir = new File(cacheDir, "hive-send-" + UUID.randomUUID().toString().toLowerCase(Locale.US));
        if (!dir.mkdirs() && !dir.isDirectory()) {
            throw new IOException("Unable to create staging directory");
        }
        File target = new File(dir, name);
        try (InputStream in = resolver.openInputStream(uri);
             OutputStream out = new BufferedOutputStream(new FileOutputStream(target), BUFFER_BYTES)) {
            if (in == null) throw new IOException("Cannot open selected file");
            byte[] buffer = new byte[BUFFER_BYTES];
            int n;
            while ((n = in.read(buffer)) != -1) {
                out.write(buffer, 0, n);
            }
        } catch (IOException error) {
            deleteStaged(target);
            throw error;
        }
        return target;
    }

    public static void deleteStaged(File file) {
        if (file == null) return;
        File parent = file.getParentFile();
        try { file.delete(); } catch (Exception ignored) {}
        if (parent != null && parent.getName().startsWith("hive-send-")) {
            try { parent.delete(); } catch (Exception ignored) {}
        }
    }
}
