package com.jeevesh415.blutoothconnector;

import android.app.Activity;
import android.graphics.Bitmap;
import android.graphics.BitmapFactory;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.view.Gravity;
import android.view.MotionEvent;
import android.widget.EditText;
import android.widget.ImageView;
import android.widget.LinearLayout;
import android.widget.TextView;

import com.jeevesh415.blutoothconnector.internet.HiveNetBridge;
import com.jeevesh415.blutoothconnector.ui.HiveUi;

/** Live desktop screen with touch-to-click and keyboard input over iroh. */
public final class DesktopViewerActivity extends Activity {
    private final Handler handler = new Handler(Looper.getMainLooper());
    private ImageView screen;
    private String endpointId;
    private final Runnable refresh = new Runnable() {
        @Override public void run() {
            byte[] jpeg = HiveNetBridge.latestScreen();
            if (jpeg != null && jpeg.length > 0) {
                Bitmap bitmap = BitmapFactory.decodeByteArray(jpeg, 0, jpeg.length);
                if (bitmap != null) screen.setImageBitmap(bitmap);
            }
            handler.postDelayed(this, 250);
        }
    };

    @Override protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        endpointId = getIntent().getStringExtra("endpoint_id");
        LinearLayout root = new LinearLayout(this);
        root.setOrientation(LinearLayout.VERTICAL);
        root.setBackgroundColor(HiveUi.BG);
        TextView title = new TextView(this);
        title.setText("Desktop control • tap to click");
        title.setTextColor(HiveUi.TEXT);
        title.setGravity(Gravity.CENTER);
        title.setPadding(16, 24, 16, 12);
        root.addView(title);
        screen = new ImageView(this);
        screen.setAdjustViewBounds(true);
        screen.setOnTouchListener((v, event) -> {
            if (event.getAction() == MotionEvent.ACTION_UP && endpointId != null) {
                float x = event.getX() / Math.max(1, v.getWidth());
                float y = event.getY() / Math.max(1, v.getHeight());
                String json = "{\"capability\":\"remote.control\",\"operation\":\"input\",\"type\":\"tap\",\"x\":"
                        + x + ",\"y\":" + y + "}";
                new Thread(() -> HiveNetBridge.sendControl(endpointId, json.getBytes())).start();
            }
            return true;
        });
        root.addView(screen, new LinearLayout.LayoutParams(-1, 0, 1f));
        EditText keys = new EditText(this);
        keys.setHint("Type on the computer, then press done");
        keys.setOnEditorActionListener((v, actionId, event) -> {
            String text = keys.getText() == null ? "" : keys.getText().toString();
            if (!text.isEmpty() && endpointId != null) {
                String json = "{\"capability\":\"remote.control\",\"operation\":\"input\",\"type\":\"text\",\"text\":\""
                        + text.replace("\"", "") + "\"}";
                new Thread(() -> HiveNetBridge.sendControl(endpointId, json.getBytes())).start();
                keys.setText("");
            }
            return true;
        });
        root.addView(keys);
        setContentView(root);
        HiveUi.styleSystemBars(this, HiveUi.BG);
        handler.post(refresh);
    }

    @Override protected void onDestroy() {
        handler.removeCallbacks(refresh);
        super.onDestroy();
    }
}
