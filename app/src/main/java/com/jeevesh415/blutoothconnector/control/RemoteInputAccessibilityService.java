package com.jeevesh415.blutoothconnector.control;

import android.accessibilityservice.AccessibilityService;
import android.accessibilityservice.GestureDescription;
import android.content.Intent;
import android.graphics.Path;
import android.graphics.Point;
import android.graphics.Rect;
import android.hardware.display.DisplayManager;
import android.os.Build;
import android.os.Bundle;
import android.text.InputType;
import android.view.Display;
import android.view.accessibility.AccessibilityEvent;
import android.view.accessibility.AccessibilityNodeInfo;

import org.json.JSONArray;
import org.json.JSONObject;

public final class RemoteInputAccessibilityService extends AccessibilityService {
    private static final int MAX_DEPTH = 32;
    private static final int MAX_VISITED = 1000;
    private static final int MAX_NODE_TEXT_CHARS = 256;
    private static final int MAX_TREE_TEXT_CHARS = 32_768;
    private static final long TAP_DURATION_MS = 50L;

    private static volatile RemoteInputAccessibilityService instance;

    public static RemoteInputAccessibilityService instance() {
        return instance;
    }

    @Override protected void onServiceConnected() {
        instance = this;
    }

    @Override public void onAccessibilityEvent(AccessibilityEvent event) {}

    @Override public void onInterrupt() {}

    @Override public boolean onUnbind(Intent intent) {
        if (instance == this) instance = null;
        return super.onUnbind(intent);
    }

    @Override public void onDestroy() {
        if (instance == this) instance = null;
        super.onDestroy();
    }

    public boolean execute(JSONObject command) {
        if (command == null) return false;
        String type = strictString(command, "type");
        if ("tap".equals(type)) {
            return tap((float) command.optDouble("x", -1),
                    (float) command.optDouble("y", -1));
        }
        if ("swipe".equals(type)) {
            return swipe(
                    (float) command.optDouble("x1", -1),
                    (float) command.optDouble("y1", -1),
                    (float) command.optDouble("x2", -1),
                    (float) command.optDouble("y2", -1),
                    Math.max(10L, Math.min(2000L, command.optLong("durationMs", 250))));
        }
        if ("back".equals(type)) return performGlobalAction(GLOBAL_ACTION_BACK);
        if ("home".equals(type)) return performGlobalAction(GLOBAL_ACTION_HOME);
        if ("recents".equals(type)) return performGlobalAction(GLOBAL_ACTION_RECENTS);
        if ("lock".equals(type)) return performGlobalAction(GLOBAL_ACTION_LOCK_SCREEN);
        if ("text".equals(type)) return setFocusedText(strictString(command, "text"));
        return false;
    }

    public boolean executeNode(JSONObject command) {
        if (command == null) return false;
        AccessibilityNodeInfo root = getRootInActiveWindow();
        if (root == null) return false;
        AccessibilityNodeInfo node = null;
        try {
            node = findNode(root, command);
            if (node == null) return false;

            String action = strictString(command, "action");
            if ("click".equals(action)) return node.performAction(
                    AccessibilityNodeInfo.ACTION_CLICK);
            if ("longClick".equals(action)) return node.performAction(
                    AccessibilityNodeInfo.ACTION_LONG_CLICK);
            if ("focus".equals(action)) return node.performAction(
                    AccessibilityNodeInfo.ACTION_FOCUS);
            if ("clearFocus".equals(action)) return node.performAction(
                    AccessibilityNodeInfo.ACTION_CLEAR_FOCUS);
            if ("scrollForward".equals(action)) return node.performAction(
                    AccessibilityNodeInfo.ACTION_SCROLL_FORWARD);
            if ("scrollBackward".equals(action)) return node.performAction(
                    AccessibilityNodeInfo.ACTION_SCROLL_BACKWARD);
            if ("setText".equals(action)) {
                if (!node.isEnabled() || isSensitiveInput(node)) return false;
                if (!hasString(command, "text")) return false;
                String text = strictString(command, "text");
                if (text.length() > 4096) return false;
                Bundle args = new Bundle();
                args.putCharSequence(
                        AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,
                        text);
                return node.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args);
            }
            return false;
        } finally {
            recycleSafely(node != root ? node : null);
            recycleSafely(root);
        }
    }

    public JSONObject inspectTree(int maxNodes) {
        JSONObject result = new JSONObject();
        AccessibilityNodeInfo root = getRootInActiveWindow();
        try {
            result.put("windowPackage",
                    root == null || root.getPackageName() == null
                            ? JSONObject.NULL : root.getPackageName());
            JSONArray nodes = new JSONArray();
            if (root != null) {
                int limit = Math.max(1, Math.min(200, maxNodes));
                int[] state = {0, 0}; // [visited, accumulatedChars]
                collect(root, nodes, limit, 0, state);
            }
            result.put("nodes", nodes);
            return result;
        } catch (Exception error) {
            throw new IllegalStateException("Unable to inspect accessibility tree", error);
        } finally {
            recycleSafely(root);
        }
    }

    private void collect(
            AccessibilityNodeInfo node,
            JSONArray nodes,
            int limit,
            int depth,
            int[] state) throws Exception {
        if (node == null || nodes.length() >= limit || depth > MAX_DEPTH
                || state[0] >= MAX_VISITED || state[1] >= MAX_TREE_TEXT_CHARS) {
            return;
        }
        state[0]++;

        Rect bounds = new Rect();
        node.getBoundsInScreen(bounds);

        boolean sensitive = isSensitiveInput(node);
        String className = truncate(node.getClassName(), MAX_NODE_TEXT_CHARS);
        String viewId = truncate(node.getViewIdResourceName(), MAX_NODE_TEXT_CHARS);
        String text = sensitive ? "" : truncate(node.getText(), MAX_NODE_TEXT_CHARS);
        String desc = sensitive ? "" : truncate(node.getContentDescription(), MAX_NODE_TEXT_CHARS);
        state[1] += className.length() + viewId.length() + text.length() + desc.length() + 96;

        JSONObject item = new JSONObject()
                .put("className", className)
                .put("viewId", viewId)
                .put("text", text)
                .put("contentDescription", desc)
                .put("left", bounds.left)
                .put("top", bounds.top)
                .put("right", bounds.right)
                .put("bottom", bounds.bottom)
                .put("clickable", node.isClickable())
                .put("enabled", node.isEnabled())
                .put("focused", node.isFocused());

        nodes.put(item);
        int childCount = node.getChildCount();
        for (int i = 0; i < childCount && nodes.length() < limit
                && state[0] < MAX_VISITED && state[1] < MAX_TREE_TEXT_CHARS; i++) {
            AccessibilityNodeInfo child = node.getChild(i);
            try {
                collect(child, nodes, limit, depth + 1, state);
            } finally {
                recycleSafely(child);
            }
        }
    }

    private AccessibilityNodeInfo findNode(AccessibilityNodeInfo root, JSONObject command) {
        String viewId = strictString(command, "viewId");
        String text = strictString(command, "textMatch");
        String description = strictString(command, "contentDescriptionMatch");
        if (viewId.isEmpty() && text.isEmpty() && description.isEmpty()) {
            return null;
        }
        int[] visited = {0};
        return findMatching(root, viewId, text, description, 0, visited);
    }

    private AccessibilityNodeInfo findMatching(
            AccessibilityNodeInfo node,
            String viewId,
            String text,
            String description,
            int depth,
            int[] visited) {
        if (node == null || depth > MAX_DEPTH || visited[0] >= MAX_VISITED) {
            return null;
        }
        visited[0]++;

        boolean sensitive = isSensitiveInput(node);
        boolean matches = true;
        if (!viewId.isEmpty()) {
            String actualId = node.getViewIdResourceName();
            matches = viewId.equals(actualId);
        }
        // Block exact-match text/description oracle probes against password/PIN nodes.
        if (matches && !text.isEmpty()) {
            if (sensitive) {
                matches = false;
            } else {
                CharSequence actualText = node.getText();
                matches = actualText != null && text.contentEquals(actualText);
            }
        }
        if (matches && !description.isEmpty()) {
            if (sensitive) {
                matches = false;
            } else {
                CharSequence actualDesc = node.getContentDescription();
                matches = actualDesc != null && description.contentEquals(actualDesc);
            }
        }
        if (matches) {
            return node;
        }

        int childCount = node.getChildCount();
        for (int i = 0; i < childCount && visited[0] < MAX_VISITED; i++) {
            AccessibilityNodeInfo child = node.getChild(i);
            if (child == null) continue;
            AccessibilityNodeInfo found = null;
            try {
                found = findMatching(child, viewId, text, description, depth + 1, visited);
                if (found != null) {
                    return found;
                }
            } finally {
                if (found != child) {
                    recycleSafely(child);
                }
            }
        }
        return null;
    }

    private boolean isSensitiveInput(AccessibilityNodeInfo node) {
        if (node.isPassword()) return true;
        int inputType = node.getInputType();
        int cls = inputType & InputType.TYPE_MASK_CLASS;
        int var = inputType & InputType.TYPE_MASK_VARIATION;
        if (cls == InputType.TYPE_CLASS_TEXT) {
            return var == InputType.TYPE_TEXT_VARIATION_PASSWORD
                    || var == InputType.TYPE_TEXT_VARIATION_VISIBLE_PASSWORD
                    || var == InputType.TYPE_TEXT_VARIATION_WEB_PASSWORD;
        }
        if (cls == InputType.TYPE_CLASS_NUMBER) {
            return var == InputType.TYPE_NUMBER_VARIATION_PASSWORD;
        }
        return false;
    }

    private boolean tap(float x, float y) {
        float[] px = toPixels(x, y);
        x = px[0];
        y = px[1];
        if (!validCoordinate(x, y)) return false;
        Path path = new Path();
        path.moveTo(x, y);
        return dispatchGesture(
                new GestureDescription.Builder()
                        .addStroke(new GestureDescription.StrokeDescription(path, 0, TAP_DURATION_MS))
                        .build(),
                null,
                null);
    }

    private boolean swipe(float x1, float y1, float x2, float y2, long durationMs) {
        float[] a = toPixels(x1, y1);
        float[] b = toPixels(x2, y2);
        x1 = a[0]; y1 = a[1]; x2 = b[0]; y2 = b[1];
        if (!validCoordinate(x1, y1) || !validCoordinate(x2, y2)) return false;
        Path path = new Path();
        path.moveTo(x1, y1);
        path.lineTo(x2, y2);
        return dispatchGesture(
                new GestureDescription.Builder()
                        .addStroke(new GestureDescription.StrokeDescription(path, 0, durationMs))
                        .build(),
                null,
                null);
    }

    @SuppressWarnings("deprecation")
    private float[] toPixels(float x, float y) {
        if (x < 0f || y < 0f || x > 1f || y > 1f) return new float[] {x, y};
        DisplayManager dm = getSystemService(DisplayManager.class);
        android.view.Display display = dm == null ? null : dm.getDisplay(android.view.Display.DEFAULT_DISPLAY);
        android.util.DisplayMetrics metrics = new android.util.DisplayMetrics();
        if (display != null) {
            display.getRealMetrics(metrics);
        } else {
            metrics = getResources().getDisplayMetrics();
        }
        return new float[] {x * metrics.widthPixels, y * metrics.heightPixels};
    }

    private boolean validCoordinate(float x, float y) {
        if (!Float.isFinite(x) || !Float.isFinite(y) || x < 0f || y < 0f) return false;
        DisplayManager dm = getSystemService(DisplayManager.class);
        if (dm != null) {
            Display display = dm.getDisplay(Display.DEFAULT_DISPLAY);
            if (display != null) {
                Point size = new Point();
                display.getRealSize(size);
                if (size.x > 0 && size.y > 0) {
                    return x < size.x && y < size.y;
                }
            }
        }
        android.util.DisplayMetrics metrics = getResources().getDisplayMetrics();
        return x < metrics.widthPixels && y < metrics.heightPixels;
    }

    private boolean setFocusedText(String text) {
        if (text == null || text.length() > 4096) return false;
        AccessibilityNodeInfo root = getRootInActiveWindow();
        if (root == null) return false;
        AccessibilityNodeInfo focused = null;
        try {
            focused = root.findFocus(AccessibilityNodeInfo.FOCUS_INPUT);
            if (focused == null || !focused.isEnabled() || isSensitiveInput(focused)) {
                return false;
            }
            Bundle args = new Bundle();
            args.putCharSequence(
                    AccessibilityNodeInfo.ACTION_ARGUMENT_SET_TEXT_CHARSEQUENCE,
                    text);
            return focused.performAction(AccessibilityNodeInfo.ACTION_SET_TEXT, args);
        } finally {
            recycleSafely(focused != root ? focused : null);
            recycleSafely(root);
        }
    }

    private static boolean hasString(JSONObject obj, String key) {
        return obj != null && obj.has(key) && !obj.isNull(key) && obj.opt(key) instanceof String;
    }

    private static String strictString(JSONObject obj, String key) {
        if (!hasString(obj, key)) return "";
        return (String) obj.opt(key);
    }

    private static String truncate(CharSequence cs, int maxChars) {
        if (cs == null) return "";
        if (cs.length() <= maxChars) return cs.toString();
        return cs.subSequence(0, maxChars).toString();
    }

    @SuppressWarnings("deprecation")
    private static void recycleSafely(AccessibilityNodeInfo node) {
        if (node != null && Build.VERSION.SDK_INT < 33) {
            try {
                node.recycle();
            } catch (Exception ignored) {}
        }
    }
}
