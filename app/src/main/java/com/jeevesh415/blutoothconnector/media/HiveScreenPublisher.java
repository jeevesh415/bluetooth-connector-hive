package com.jeevesh415.blutoothconnector.media;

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
    private final Context context;
    private MediaProjection projection;
    private VirtualDisplay display;
    private ImageReader reader;
    private HandlerThread thread;
    private volatile boolean running;
    private volatile boolean promptShown;

    public HiveScreenPublisher(Context context) {
        this.context = context.getApplicationContext();
    }

    public synchronized void start(int resultCode, Intent data) {
        stopCapture();
        MediaProjectionManager manager =
                (MediaProjectionManager) context.getSystemService(Context.MEDIA_PROJECTION_SERVICE);
        if (manager == null || data == null) return;
        projection = manager.getMediaProjection(resultCode, data);
        if (projection == null) return;
        DisplayMetrics metrics = new DisplayMetrics();
        WindowManager wm = (WindowManager) context.getSystemService(Context.WINDOW_SERVICE);
        if (wm != null) wm.getDefaultDisplay().getRealMetrics(metrics);
        int width = Math.max(2, metrics.widthPixels / 2);
        int height = Math.max(2, metrics.heightPixels / 2);
        reader = ImageReader.newInstance(width, height, PixelFormat.RGBA_8888, 2);
        thread = new HandlerThread("hive-screen");
        thread.start();
        Handler handler = new Handler(thread.getLooper());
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
    }

    public boolean active() {
        return running;
    }

    public void requestConsentIfNeeded() {
        if (running || promptShown) return;
        String request = HiveNetBridge.pollScreenRequest();
        if (request == null || request.isEmpty()) return;
        promptShown = true;
        Intent intent = new Intent(context, com.jeevesh415.blutoothconnector.ScreenShareConsentActivity.class);
        intent.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK);
        context.startActivity(intent);
    }

    public synchronized void stop() {
        running = false;
        promptShown = false;
        stopCapture();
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
        if (projection != null) projection.stop();
        if (thread != null) thread.quitSafely();
        display = null;
        reader = null;
        projection = null;
        thread = null;
    }
}
