package com.jeevesh415.blutoothconnector.capability;

import android.content.ClipData;
import android.content.ClipboardManager;
import android.content.Context;
import android.os.Handler;
import android.os.Looper;

import com.jeevesh415.blutoothconnector.protocol.Frame;
import com.jeevesh415.blutoothconnector.protocol.Protocol;

import org.json.JSONObject;

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Explicitly authorized clipboard sync capability ({@code device.clipboard}).
 * Respects Android 10+ background clipboard restrictions honestly without bypasses.
 */
public final class ClipboardCapability implements Capability {
    public static final String ID = "device.clipboard";
    private static final int MAX_CLIP_CHARS = 8192;

    private final Context context;

    public ClipboardCapability(Context context) {
        this.context = context.getApplicationContext();
    }

    @Override public String id() { return ID; }
    @Override public String version() { return "1.0"; }
    @Override public boolean requiresExplicitAuthorization() { return true; }

    @Override public boolean canHandle(Frame command) {
        if (command == null
                || !Protocol.COMMAND.equals(command.type)
                || !ID.equals(command.payload.optString("capability", ""))) {
            return false;
        }
        String op = command.payload.optString("operation", "");
        return "get".equals(op) || "set".equals(op);
    }

    @Override public Frame handle(Frame command) throws Exception {
        String op = command.payload.optString("operation", "");
        JSONObject args = command.payload.optJSONObject("arguments");
        if (args == null) args = command.payload;

        ClipboardManager cm = (ClipboardManager) context.getSystemService(Context.CLIPBOARD_SERVICE);
        if (cm == null) {
            throw new IllegalStateException("ClipboardManager unavailable");
        }

        if ("set".equals(op)) {
            String text = args.optString("text", "");
            if (text.length() > MAX_CLIP_CHARS) {
                throw new IllegalArgumentException("Clipboard text exceeds 8192 characters");
            }
            runOnMain(() -> cm.setPrimaryClip(ClipData.newPlainText("Hive", text)));
            return new Frame(
                    Protocol.VERSION,
                    Protocol.RESULT,
                    command.sequence,
                    System.currentTimeMillis(),
                    new JSONObject().put("written", true).put("length", text.length()));
        }

        if ("get".equals(op)) {
            AtomicReference<String> value = new AtomicReference<>("");
            runOnMain(() -> {
                ClipData clip = cm.getPrimaryClip();
                if (clip != null && clip.getItemCount() > 0) {
                    CharSequence cs = clip.getItemAt(0).coerceToText(context);
                    if (cs != null) {
                        String s = cs.toString();
                        value.set(s.length() > MAX_CLIP_CHARS ? s.substring(0, MAX_CLIP_CHARS) : s);
                    }
                }
            });
            String text = value.get();
            return new Frame(
                    Protocol.VERSION,
                    Protocol.RESULT,
                    command.sequence,
                    System.currentTimeMillis(),
                    new JSONObject()
                            .put("text", text)
                            .put("note", text.isEmpty()
                                    ? "Empty or blocked by Android background clipboard policy"
                                    : ""));
        }

        throw new IllegalArgumentException("Unsupported clipboard operation: " + op);
    }

    private static void runOnMain(Runnable action) throws Exception {
        if (Looper.myLooper() == Looper.getMainLooper()) {
            action.run();
            return;
        }
        CountDownLatch latch = new CountDownLatch(1);
        AtomicReference<Throwable> err = new AtomicReference<>();
        new Handler(Looper.getMainLooper()).post(() -> {
            try {
                action.run();
            } catch (Throwable t) {
                err.set(t);
            } finally {
                latch.countDown();
            }
        });
        if (!latch.await(3, TimeUnit.SECONDS)) {
            throw new IllegalStateException("Clipboard access timed out");
        }
        if (err.get() != null) {
            throw new IllegalStateException("Clipboard error: " + err.get().getMessage(), err.get());
        }
    }
}
