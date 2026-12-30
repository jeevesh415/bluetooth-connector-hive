package com.jeevesh415.blutoothconnector.media;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.content.Context;
import android.content.Intent;
import android.graphics.Bitmap;
import android.graphics.PixelFormat;
import android.hardware.display.DisplayManager;
import android.hardware.display.VirtualDisplay;
import android.media.Image;
import android.media.ImageReader;
import android.media.projection.MediaProjection;
import android.media.projection.MediaProjectionManager;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.DisplayMetrics;
import android.view.WindowManager;

import com.jeevesh415.blutoothconnector.internet.HiveNetBridge;

import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;

/** Publishes JPEG frames to a proved hive controller after MediaProjection consent. */
public final class HiveScreenPublisher {
    private static final String CONSENT_CHANNEL_ID = "hive_screen_consent";
    private static final int CONSENT_NOTIFICATION_ID = 4789;

    private final Context context;
    private MediaProjection projection;
    private MediaProjection.Callback projectionCallback;
    private VirtualDisplay display;
    private ImageReader reader;
    private HandlerThread thread;
    private volatile boolean running;
    private volatile boolean promptShown;

    public HiveScreenPublisher(Context context) {
        this.context = context.getApplicationContext();
    }

    public synchronized boolean start(int resultCode, Intent data) {
        stopCapture();
        cancelConsentNotification();
        MediaProjectionManager manager =
                (MediaProjectionManager) context.getSystemService(Context.MEDIA_PROJECTION_SERVICE);
        if (manager == null || data == null) return false;
        projection = manager.getMediaProjection(resultCode, data);
        if (projection == null) return false;
        DisplayMetrics metrics = new DisplayMetrics();
        WindowManager wm = (WindowManager) context.getSystemService(Context.WINDOW_SERVICE);
        if (wm != null) wm.getDefaultDisplay().getRealMetrics(metrics);
        int width = Math.max(2, metrics.widthPixels / 2);
        int height = Math.max(2, metrics.heightPixels / 2);
        reader = ImageReader.newInstance(width, height, PixelFormat.RGBA_8888, 2);
        thread = new HandlerThread("hive-screen");
        thread.start();
        Handler handler = new Handler(thread.getLooper());
        // Android 14+ (targetSdk >= 34) requires registering a callback before createVirtualDisplay.
        projectionCallback = new MediaProjection.Callback() {
            @Override
            public void onStop() {
                stop();
            }
        };
        projection.registerCallback(projectionCallback, handler);
        display = projection.createVirtualDisplay(
                "hive-screen",
                width,
                height,
                metrics.densityDpi,
                DisplayManager.VIRTUAL_DISPLAY_FLAG_AUTO_MIRROR,
                reader.getSurface(),
                null,
                handler);
        running = true;
        promptShown = false;
        new Thread(this::loop, "hive-screen-push").start();
        return true;
    }

    public boolean active() {
        return running;
    }

    public void requestConsentIfNeeded() {
        String request = HiveNetBridge.pollScreenRequest();
        if (request == null || request.isEmpty()) {
            if (!running) promptShown = false;
            return;
        }
        if (running || promptShown) return;
        promptShown = true;
        Intent intent = new Intent(context, com.jeevesh415.blutoothconnector.ScreenShareConsentActivity.class);
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        postConsentNotification(intent);
        try {
            context.startActivity(intent);
        } catch (RuntimeException ignored) {
            // Android 10-17 may block background activity launches; notification lets user approve in one tap.
        }
    }

    public void clearPromptState() {
        promptShown = false;
        cancelConsentNotification();
    }

    public synchronized void stop() {
        running = false;
        promptShown = false;
        cancelConsentNotification();
        stopCapture();
    }

    private void postConsentNotification(Intent consentIntent) {
        try {
            NotificationManager nm = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm == null) return;
            NotificationChannel channel = new NotificationChannel(
                    CONSENT_CHANNEL_ID,
                    "Screen share request",
                    NotificationManager.IMPORTANCE_HIGH);
            nm.createNotificationChannel(channel);
            PendingIntent pending = PendingIntent.getActivity(
                    context,
                    CONSENT_NOTIFICATION_ID,
                    consentIntent,
                    PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE);
            Notification notification = new Notification.Builder(context, CONSENT_CHANNEL_ID)
                    .setSmallIcon(android.R.drawable.ic_dialog_info)
                    .setContentTitle("Screen share requested")
                    .setContentText("Tap to approve sharing this screen with your proved hive controller.")
                    .setContentIntent(pending)
                    .setAutoCancel(true)
                    .build();
            nm.notify(CONSENT_NOTIFICATION_ID, notification);
        } catch (RuntimeException ignored) {}
    }

    private void cancelConsentNotification() {
        try {
            NotificationManager nm = (NotificationManager) context.getSystemService(Context.NOTIFICATION_SERVICE);
            if (nm != null) nm.cancel(CONSENT_NOTIFICATION_ID);
        } catch (RuntimeException ignored) {}
    }

    private void loop() {
        while (running) {
            try {
                byte[] jpeg = captureJpeg();
                if (jpeg != null && jpeg.length > 0) HiveNetBridge.pushScreenFrame(jpeg);
                Thread.sleep(400);
            } catch (Exception ignored) {
                try { Thread.sleep(400); } catch (InterruptedException e) { return; }
            }
        }
    }

    private byte[] captureJpeg() {
        ImageReader local = reader;
        if (local == null) return null;
        Image image = local.acquireLatestImage();
        if (image == null) return null;
        try {
            Image.Plane plane = image.getPlanes()[0];
            ByteBuffer buffer = plane.getBuffer();
            int pixelStride = plane.getPixelStride();
            int rowStride = plane.getRowStride();
            int width = image.getWidth();
            int height = image.getHeight();
            int rowPadding = rowStride - pixelStride * width;
            Bitmap bitmap = Bitmap.createBitmap(
                    width + rowPadding / pixelStride, height, Bitmap.Config.ARGB_8888);
            bitmap.copyPixelsFromBuffer(buffer);
            Bitmap cropped = Bitmap.createBitmap(bitmap, 0, 0, width, height);
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            cropped.compress(Bitmap.CompressFormat.JPEG, 55, out);
            bitmap.recycle();
            cropped.recycle();
            return out.toByteArray();
        } finally {
            image.close();
        }
    }

    private void stopCapture() {
        if (display != null) display.release();
        if (reader != null) reader.close();
        if (projection != null) {
            if (projectionCallback != null) {
                try {
                    projection.unregisterCallback(projectionCallback);
                } catch (RuntimeException ignored) {}
            }
            projection.stop();
        }
        if (thread != null) thread.quitSafely();
        display = null;
        reader = null;
        projection = null;
        projectionCallback = null;
        thread = null;
    }
}
