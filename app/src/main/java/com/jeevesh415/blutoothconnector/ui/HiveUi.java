package com.jeevesh415.blutoothconnector.ui;

import android.content.Context;
import android.content.res.ColorStateList;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.Drawable;
import android.graphics.drawable.GradientDrawable;
import android.graphics.drawable.RippleDrawable;
import android.view.Gravity;
import android.view.View;
import android.widget.FrameLayout;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.jeevesh415.blutoothconnector.R;

/**
 * Shared AirMirror-inspired graphical UI components using crisp VectorDrawables,
 * color-coded circular icon badges, and native ripple touch feedback.
 * Zero external library dependencies; supports Android 10 (API 29) through Android 17.
 */
public final class HiveUi {
    public static final int BG = Color.parseColor("#0A101D");
    public static final int CARD = Color.parseColor("#131C2E");
    public static final int CARD_ELEVATED = Color.parseColor("#18243A");
    public static final int BORDER = Color.parseColor("#23324D");
    public static final int TEXT = Color.parseColor("#F5F8FF");
    public static final int MUTED = Color.parseColor("#91A4C2");
    public static final int RIPPLE = Color.parseColor("#3355D6FF");

    // Color-coded AirMirror icon accents
    public static final int BLUE = Color.parseColor("#3B82F6");
    public static final int CYAN = Color.parseColor("#06B6D4");
    public static final int GREEN = Color.parseColor("#10B981");
    public static final int AMBER = Color.parseColor("#F59E0B");
    public static final int ROSE = Color.parseColor("#F43F5E");
    public static final int VIOLET = Color.parseColor("#8B5CF6");
    public static final int INDIGO = Color.parseColor("#6366F1");
    public static final int TEAL = Color.parseColor("#14B8A6");
    public static final int SLATE = Color.parseColor("#64748B");

    private HiveUi() {}

    public static int dp(Context ctx, int value) {
        return Math.round(value * ctx.getResources().getDisplayMetrics().density);
    }

    public static int withAlpha(int color, int alpha) {
        return Color.argb(alpha, Color.red(color), Color.green(color), Color.blue(color));
    }

    public static GradientDrawable rounded(int fill, float radiusPx, int strokeColor, int strokePx) {
        GradientDrawable d = new GradientDrawable();
        d.setColor(fill);
        d.setCornerRadius(radiusPx);
        if (strokePx > 0) d.setStroke(strokePx, strokeColor);
        return d;
    }

    public static Drawable rippleCard(int fill, float radiusPx, int strokeColor, int strokePx) {
        GradientDrawable base = rounded(fill, radiusPx, strokeColor, strokePx);
        GradientDrawable mask = rounded(Color.WHITE, radiusPx, 0, 0);
        return new RippleDrawable(ColorStateList.valueOf(RIPPLE), base, mask);
    }

    public static ImageView iconView(Context ctx, int resId, int sizeDp, int tintColor) {
        ImageView iv = new ImageView(ctx);
        iv.setImageResource(resId);
        iv.setImageTintList(ColorStateList.valueOf(tintColor));
        iv.setScaleType(ImageView.ScaleType.FIT_CENTER);
        int px = dp(ctx, sizeDp);
        iv.setLayoutParams(new FrameLayout.LayoutParams(px, px, Gravity.CENTER));
        return iv;
    }

    public static FrameLayout iconBadge(
            Context ctx, int resId, int badgeDp, int iconDp, int accentColor) {
        return iconBadgeCustom(
                ctx,
                resId,
                badgeDp,
                iconDp,
                withAlpha(accentColor, 46),
                withAlpha(accentColor, 110),
                lighten(accentColor, 0.25f));
    }

    public static FrameLayout iconBadgeSolid(
            Context ctx, int resId, int badgeDp, int iconDp, int fillColor, int iconColor) {
        return iconBadgeCustom(ctx, resId, badgeDp, iconDp, fillColor, withAlpha(iconColor, 60), iconColor);
    }

    public static FrameLayout iconBadgeCustom(
            Context ctx, int resId, int badgeDp, int iconDp,
            int fillColor, int strokeColor, int iconTint) {
        FrameLayout badge = new FrameLayout(ctx);
        int px = dp(ctx, badgeDp);
        GradientDrawable circle = new GradientDrawable();
        circle.setShape(GradientDrawable.OVAL);
        circle.setColor(fillColor);
        circle.setStroke(dp(ctx, 1), strokeColor);
        badge.setBackground(circle);
        badge.setLayoutParams(new LinearLayout.LayoutParams(px, px));
        badge.addView(iconView(ctx, resId, iconDp, iconTint));
        return badge;
    }

    public static FrameLayout circleIconButton(
            Context ctx, int resId, int sizeDp, int iconDp,
            int bgColor, int strokeColor, int iconTint,
            String contentDescription, View.OnClickListener listener) {
        FrameLayout btn = new FrameLayout(ctx);
        GradientDrawable shape = new GradientDrawable();
        shape.setShape(GradientDrawable.OVAL);
        shape.setColor(bgColor);
        shape.setStroke(dp(ctx, 1), strokeColor);
        GradientDrawable mask = new GradientDrawable();
        mask.setShape(GradientDrawable.OVAL);
        mask.setColor(Color.WHITE);
        btn.setBackground(new RippleDrawable(ColorStateList.valueOf(RIPPLE), shape, mask));
        btn.setElevation(dp(ctx, 2));
        btn.setClickable(true);
        btn.setFocusable(true);
        btn.setContentDescription(contentDescription);
        btn.setOnClickListener(listener);
        btn.addView(iconView(ctx, resId, iconDp, iconTint));
        int px = dp(ctx, sizeDp);
        btn.setLayoutParams(new LinearLayout.LayoutParams(px, px));
        return btn;
    }

    /** Large graphical hero tile with circular vector badge + short label (2x2 main launcher). */
    public static LinearLayout heroTile(
            Context ctx, int iconRes, String title, String subtitle,
            int accentColor, boolean primary, View.OnClickListener listener) {
        LinearLayout tile = new LinearLayout(ctx);
        tile.setOrientation(LinearLayout.VERTICAL);
        tile.setGravity(Gravity.CENTER);
        tile.setPadding(dp(ctx, 12), dp(ctx, 16), dp(ctx, 12), dp(ctx, 14));
        int fill = primary ? withAlpha(accentColor, 48) : CARD;
        int stroke = primary ? withAlpha(accentColor, 170) : BORDER;
        tile.setBackground(rippleCard(fill, dp(ctx, 22), stroke, dp(ctx, 1)));
        tile.setElevation(dp(ctx, primary ? 4 : 2));
        tile.setClickable(true);
        tile.setFocusable(true);
        tile.setContentDescription(title);
        tile.setOnClickListener(listener);

        FrameLayout badge = primary
                ? iconBadgeSolid(ctx, iconRes, 52, 26, accentColor, Color.WHITE)
                : iconBadge(ctx, iconRes, 52, 26, accentColor);
        tile.addView(badge);

        TextView t = new TextView(ctx);
        t.setText(title);
        t.setTextSize(14);
        t.setTypeface(null, Typeface.BOLD);
        t.setTextColor(TEXT);
        t.setGravity(Gravity.CENTER);
        t.setPadding(0, dp(ctx, 10), 0, 0);
        tile.addView(t);

        if (subtitle != null && !subtitle.isEmpty()) {
            TextView sub = new TextView(ctx);
            sub.setText(subtitle);
            sub.setTextSize(11);
            sub.setTextColor(primary ? lighten(accentColor, 0.35f) : MUTED);
            sub.setGravity(Gravity.CENTER);
            sub.setPadding(0, dp(ctx, 2), 0, 0);
            tile.addView(sub);
        }
        return tile;
    }

    /** AirMirror-style 3-column app icon tile with color-coded circular badge + 1-word label. */
    public static LinearLayout appIconTile(
            Context ctx, int iconRes, String label, int accentColor,
            boolean solidBadge, View.OnClickListener listener) {
        LinearLayout tile = new LinearLayout(ctx);
        tile.setOrientation(LinearLayout.VERTICAL);
        tile.setGravity(Gravity.CENTER);
        tile.setPadding(dp(ctx, 8), dp(ctx, 14), dp(ctx, 8), dp(ctx, 12));
        tile.setBackground(rippleCard(CARD, dp(ctx, 20),
                solidBadge ? withAlpha(accentColor, 150) : BORDER, dp(ctx, 1)));
        tile.setElevation(dp(ctx, 2));
        tile.setClickable(true);
        tile.setFocusable(true);
        tile.setContentDescription(label);
        tile.setOnClickListener(listener);

        FrameLayout badge = solidBadge
                ? iconBadgeSolid(ctx, iconRes, 48, 24, accentColor, Color.WHITE)
                : iconBadge(ctx, iconRes, 48, 24, accentColor);
        tile.addView(badge);

        TextView labelView = new TextView(ctx);
        labelView.setText(label);
        labelView.setTextSize(12);
        labelView.setTypeface(null, Typeface.BOLD);
        labelView.setTextColor(TEXT);
        labelView.setGravity(Gravity.CENTER);
        labelView.setMaxLines(1);
        labelView.setPadding(0, dp(ctx, 8), 0, 0);
        tile.addView(labelView);
        return tile;
    }

    /** Horizontal graphical chip with crisp circular mini-icon + concise label. */
    public static LinearLayout pillChip(
            Context ctx, int iconRes, String label, int accentColor,
            View.OnClickListener listener) {
        LinearLayout chip = new LinearLayout(ctx);
        chip.setOrientation(LinearLayout.HORIZONTAL);
        chip.setGravity(Gravity.CENTER);
        chip.setPadding(dp(ctx, 12), dp(ctx, 8), dp(ctx, 14), dp(ctx, 8));
        chip.setBackground(rippleCard(CARD, dp(ctx, 16), BORDER, dp(ctx, 1)));
        chip.setElevation(dp(ctx, 1));
        chip.setClickable(true);
        chip.setFocusable(true);
        chip.setContentDescription(label);
        chip.setOnClickListener(listener);

        FrameLayout mini = iconBadge(ctx, iconRes, 28, 16, accentColor);
        chip.addView(mini);

        TextView tv = new TextView(ctx);
        tv.setText(label);
        tv.setTextSize(12);
        tv.setTypeface(null, Typeface.BOLD);
        tv.setTextColor(TEXT);
        tv.setMaxLines(1);
        tv.setPadding(dp(ctx, 8), 0, 0, 0);
        chip.addView(tv);
        return chip;
    }

    /** Clean bottom quick-dock item: icon above 1-word label. */
    public static LinearLayout dockItem(
            Context ctx, int iconRes, String label, int accentColor,
            View.OnClickListener listener) {
        LinearLayout item = new LinearLayout(ctx);
        item.setOrientation(LinearLayout.VERTICAL);
        item.setGravity(Gravity.CENTER);
        item.setPadding(dp(ctx, 6), dp(ctx, 10), dp(ctx, 6), dp(ctx, 10));
        item.setBackground(rippleCard(CARD, dp(ctx, 18), BORDER, dp(ctx, 1)));
        item.setClickable(true);
        item.setFocusable(true);
        item.setContentDescription(label);
        item.setOnClickListener(listener);

        item.addView(iconBadge(ctx, iconRes, 36, 18, accentColor));

        TextView tv = new TextView(ctx);
        tv.setText(label);
        tv.setTextSize(11);
        tv.setTypeface(null, Typeface.BOLD);
        tv.setTextColor(MUTED);
        tv.setGravity(Gravity.CENTER);
        tv.setPadding(0, dp(ctx, 6), 0, 0);
        item.addView(tv);
        return item;
    }

    /** AirMirror-style connected/discovered device card with vector icon badge + chevron. */
    public static LinearLayout deviceCard(
            Context ctx, int iconRes, int accentColor, String title, String meta,
            int metaColor, View.OnClickListener listener) {
        LinearLayout row = new LinearLayout(ctx);
        row.setOrientation(LinearLayout.HORIZONTAL);
        row.setGravity(Gravity.CENTER_VERTICAL);
        row.setPadding(dp(ctx, 14), dp(ctx, 13), dp(ctx, 12), dp(ctx, 13));
        row.setBackground(rippleCard(CARD_ELEVATED, dp(ctx, 20), withAlpha(accentColor, 135), dp(ctx, 1)));
        row.setElevation(dp(ctx, 3));
        row.setClickable(true);
        row.setFocusable(true);
        row.setOnClickListener(listener);

        FrameLayout badge = iconBadge(ctx, iconRes, 46, 24, accentColor);
        LinearLayout.LayoutParams badgeLp = new LinearLayout.LayoutParams(dp(ctx, 46), dp(ctx, 46));
        badgeLp.rightMargin = dp(ctx, 13);
        row.addView(badge, badgeLp);

        LinearLayout info = new LinearLayout(ctx);
        info.setOrientation(LinearLayout.VERTICAL);
        info.setLayoutParams(new LinearLayout.LayoutParams(0, -2, 1f));

        TextView nameView = new TextView(ctx);
        nameView.setText(title);
        nameView.setTextSize(15);
        nameView.setTypeface(null, Typeface.BOLD);
        nameView.setTextColor(TEXT);
        nameView.setMaxLines(1);
        info.addView(nameView);

        TextView metaView = new TextView(ctx);
        metaView.setText(meta);
        metaView.setTextSize(12);
        metaView.setTextColor(metaColor);
        metaView.setMaxLines(1);
        metaView.setPadding(0, dp(ctx, 2), 0, 0);
        info.addView(metaView);
        row.addView(info);

        ImageView arrow = new ImageView(ctx);
        arrow.setImageResource(R.drawable.ic_chevron_right);
        arrow.setImageTintList(ColorStateList.valueOf(MUTED));
        int ap = dp(ctx, 22);
        row.addView(arrow, new LinearLayout.LayoutParams(ap, ap));
        return row;
    }

    /** Calm graphical empty state card with radar/device illustration. */
    public static LinearLayout emptyDevicesCard(
            Context ctx, String title, String subtitle, View.OnClickListener onTap) {
        LinearLayout box = new LinearLayout(ctx);
        box.setOrientation(LinearLayout.VERTICAL);
        box.setGravity(Gravity.CENTER);
        box.setPadding(dp(ctx, 20), dp(ctx, 22), dp(ctx, 20), dp(ctx, 22));
        box.setBackground(rippleCard(CARD, dp(ctx, 22), BORDER, dp(ctx, 1)));
        box.setClickable(true);
        box.setFocusable(true);
        box.setOnClickListener(onTap);

        box.addView(iconBadge(ctx, R.drawable.ic_radar, 58, 30, CYAN));

        TextView t = new TextView(ctx);
        t.setText(title);
        t.setTextSize(15);
        t.setTypeface(null, Typeface.BOLD);
        t.setTextColor(TEXT);
        t.setGravity(Gravity.CENTER);
        t.setPadding(0, dp(ctx, 10), 0, 0);
        box.addView(t);

        TextView s = new TextView(ctx);
        s.setText(subtitle);
        s.setTextSize(12);
        s.setTextColor(MUTED);
        s.setGravity(Gravity.CENTER);
        s.setPadding(0, dp(ctx, 3), 0, 0);
        box.addView(s);
        return box;
    }

    public static TextView sectionHeader(Context ctx, String label) {
        TextView hdr = new TextView(ctx);
        hdr.setText(label);
        hdr.setTextSize(11);
        hdr.setTypeface(null, Typeface.BOLD);
        hdr.setTextColor(MUTED);
        hdr.setLetterSpacing(0.11f);
        hdr.setPadding(dp(ctx, 4), dp(ctx, 14), dp(ctx, 4), dp(ctx, 8));
        return hdr;
    }

    public static LinearLayout tileRow3(Context ctx, View a, View b, View c, int heightDp) {
        LinearLayout row = new LinearLayout(ctx);
        row.setOrientation(LinearLayout.HORIZONTAL);
        int h = dp(ctx, heightDp);
        int gap = dp(ctx, 9);
        LinearLayout.LayoutParams lp1 = new LinearLayout.LayoutParams(0, h, 1f);
        lp1.rightMargin = gap;
        LinearLayout.LayoutParams lp2 = new LinearLayout.LayoutParams(0, h, 1f);
        lp2.rightMargin = gap;
        LinearLayout.LayoutParams lp3 = new LinearLayout.LayoutParams(0, h, 1f);
        row.addView(a, lp1);
        row.addView(b, lp2);
        row.addView(c, lp3);
        return row;
    }

    public static LinearLayout tileRow2(Context ctx, View a, View b, int heightDp) {
        LinearLayout row = new LinearLayout(ctx);
        row.setOrientation(LinearLayout.HORIZONTAL);
        int h = dp(ctx, heightDp);
        LinearLayout.LayoutParams lp1 = new LinearLayout.LayoutParams(0, h, 1f);
        lp1.rightMargin = dp(ctx, 9);
        LinearLayout.LayoutParams lp2 = new LinearLayout.LayoutParams(0, h, 1f);
        row.addView(a, lp1);
        row.addView(b, lp2);
        return row;
    }

    /**
     * Styles system bars for dark UI cleanly across Android 10–17+.
     * Must be called after setContentView() so the DecorView is already installed.
     */
    @SuppressWarnings("deprecation")
    public static void styleSystemBars(android.app.Activity activity, int bgColor) {
        if (activity == null) return;
        try {
            android.view.Window window = activity.getWindow();
            if (window == null) return;
            if (android.os.Build.VERSION.SDK_INT < 35) {
                window.setStatusBarColor(bgColor);
                window.setNavigationBarColor(bgColor);
            }
            if (android.os.Build.VERSION.SDK_INT >= 30) {
                Api30Insets.clearLightSystemBars(window);
            } else {
                View decor = window.peekDecorView();
                if (decor != null) {
                    decor.setSystemUiVisibility(0);
                }
            }
        } catch (RuntimeException ignored) {
            // Avoid crashing app launch over OEM-specific system-bar styling quirks.
        }
    }

    /**
     * Applies safe system-bar and display-cutout insets on top of base padding so UI never
     * overlaps the status bar, camera cutout, or gesture bar under forced edge-to-edge (API 35+).
     */
    @SuppressWarnings("deprecation")
    public static void applyEdgeToEdgeInsets(
            View target, int leftDp, int topDp, int rightDp, int bottomDp) {
        if (target == null) return;
        final int baseL = dp(target.getContext(), leftDp);
        final int baseT = dp(target.getContext(), topDp);
        final int baseR = dp(target.getContext(), rightDp);
        final int baseB = dp(target.getContext(), bottomDp);
        target.setPadding(baseL, baseT, baseR, baseB);
        target.setOnApplyWindowInsetsListener((v, insets) -> {
            if (insets == null) return null;
            int[] pad;
            if (android.os.Build.VERSION.SDK_INT >= 30) {
                pad = Api30Insets.systemBarAndCutoutInsets(insets);
            } else {
                pad = new int[] {
                    insets.getSystemWindowInsetLeft(),
                    insets.getSystemWindowInsetTop(),
                    insets.getSystemWindowInsetRight(),
                    insets.getSystemWindowInsetBottom()
                };
            }
            v.setPadding(baseL + pad[0], baseT + pad[1], baseR + pad[2], baseB + pad[3]);
            return insets;
        });
        if (target.isAttachedToWindow()) {
            target.requestApplyInsets();
        } else {
            target.post(target::requestApplyInsets);
        }
    }

    /**
     * Shows a copyable diagnostic screen instead of crashing silently back to the home screen
     * if an unexpected runtime error occurs during Activity startup.
     */
    public static void showStartupError(
            android.app.Activity activity, String screenName, Throwable error) {
        if (activity == null) return;
        try {
            java.io.StringWriter sw = new java.io.StringWriter();
            java.io.PrintWriter pw = new java.io.PrintWriter(sw);
            if (error != null) {
                error.printStackTrace(pw);
            } else {
                pw.println("Unknown startup error");
            }
            pw.flush();
            final String details = "Screen: " + screenName
                    + "\nDevice: " + android.os.Build.MANUFACTURER + " " + android.os.Build.MODEL
                    + "\nAndroid API: " + android.os.Build.VERSION.SDK_INT
                    + " (" + android.os.Build.VERSION.RELEASE + ")\n\n"
                    + sw.toString();

            android.widget.ScrollView scroll = new android.widget.ScrollView(activity);
            scroll.setBackgroundColor(BG);
            LinearLayout root = new LinearLayout(activity);
            root.setOrientation(LinearLayout.VERTICAL);
            root.setPadding(dp(activity, 18), dp(activity, 28), dp(activity, 18), dp(activity, 28));

            TextView title = new TextView(activity);
            title.setText("Hive Startup Error");
            title.setTextSize(20);
            title.setTypeface(null, Typeface.BOLD);
            title.setTextColor(ROSE);
            root.addView(title);

            TextView hint = new TextView(activity);
            hint.setText("Copy and share this exact error so it can be fixed:");
            hint.setTextSize(12);
            hint.setTextColor(MUTED);
            hint.setPadding(0, dp(activity, 6), 0, dp(activity, 12));
            root.addView(hint);

            TextView copyBtn = new TextView(activity);
            copyBtn.setText("Copy Error");
            copyBtn.setTextSize(14);
            copyBtn.setTypeface(null, Typeface.BOLD);
            copyBtn.setTextColor(Color.WHITE);
            copyBtn.setGravity(Gravity.CENTER);
            copyBtn.setPadding(dp(activity, 16), dp(activity, 12), dp(activity, 16), dp(activity, 12));
            copyBtn.setBackground(rippleCard(BLUE, dp(activity, 14), 0, 0));
            copyBtn.setOnClickListener(v -> {
                try {
                    android.content.ClipboardManager cm = (android.content.ClipboardManager)
                            activity.getSystemService(Context.CLIPBOARD_SERVICE);
                    if (cm != null) {
                        cm.setPrimaryClip(android.content.ClipData.newPlainText("Hive Error", details));
                        copyBtn.setText("Copied");
                    }
                } catch (RuntimeException ignored) {}
            });
            root.addView(copyBtn, new LinearLayout.LayoutParams(-1, -2));

            TextView trace = new TextView(activity);
            trace.setText(details);
            trace.setTextSize(11);
            trace.setTypeface(Typeface.MONOSPACE);
            trace.setTextColor(TEXT);
            trace.setTextIsSelectable(true);
            trace.setPadding(0, dp(activity, 14), 0, 0);
            root.addView(trace);

            scroll.addView(root, new android.widget.ScrollView.LayoutParams(-1, -2));
            activity.setContentView(scroll);
            applyEdgeToEdgeInsets(root, 18, 28, 18, 28);
            styleSystemBars(activity, BG);
        } catch (RuntimeException ignored) {}
    }

    /** Isolated API 30+ helper so API 29 ART never resolves WindowInsets.Type/Controller. */
    @android.annotation.TargetApi(30)
    private static final class Api30Insets {
        static void clearLightSystemBars(android.view.Window window) {
            if (window.peekDecorView() == null) return;
            android.view.WindowInsetsController ctrl = window.getInsetsController();
            if (ctrl != null) {
                ctrl.setSystemBarsAppearance(
                        0,
                        android.view.WindowInsetsController.APPEARANCE_LIGHT_STATUS_BARS
                                | android.view.WindowInsetsController.APPEARANCE_LIGHT_NAVIGATION_BARS);
            }
        }

        static int[] systemBarAndCutoutInsets(android.view.WindowInsets insets) {
            android.graphics.Insets sys = insets.getInsets(
                    android.view.WindowInsets.Type.systemBars()
                            | android.view.WindowInsets.Type.displayCutout());
            return new int[] { sys.left, sys.top, sys.right, sys.bottom };
        }
    }

    private static int lighten(int color, float amount) {
        int r = Math.min(255, Math.round(Color.red(color) + (255 - Color.red(color)) * amount));
        int g = Math.min(255, Math.round(Color.green(color) + (255 - Color.green(color)) * amount));
        int b = Math.min(255, Math.round(Color.blue(color) + (255 - Color.blue(color)) * amount));
        return Color.rgb(r, g, b);
    }
}
