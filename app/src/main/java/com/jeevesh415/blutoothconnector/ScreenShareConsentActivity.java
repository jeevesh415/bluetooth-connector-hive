package com.jeevesh415.blutoothconnector;

import android.app.Activity;
import android.content.Intent;
import android.media.projection.MediaProjectionManager;
import android.os.Bundle;

/** Shows Android's own screen-capture prompt before a hive controller can view this device. */
public final class ScreenShareConsentActivity extends Activity {
    private static final int REQUEST = 71;

    @Override protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        MediaProjectionManager manager =
                (MediaProjectionManager) getSystemService(MEDIA_PROJECTION_SERVICE);
        if (manager == null) {
            finish();
            return;
        }
        startActivityForResult(manager.createScreenCaptureIntent(), REQUEST);
    }

    @Override protected void onActivityResult(int requestCode, int resultCode, Intent data) {
        super.onActivityResult(requestCode, resultCode, data);
        if (requestCode == REQUEST && resultCode == RESULT_OK && data != null) {
            Intent start = new Intent(this, ConnectionService.class)
                    .setAction(ConnectionService.ACTION_HIVE_SCREEN)
                    .putExtra("resultCode", resultCode)
                    .putExtra("projection", data);
            startForegroundService(start);
        }
        finish();
    }
}
