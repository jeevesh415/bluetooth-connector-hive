package com.jeevesh415.blutoothconnector.push;

import android.app.Service;
import android.content.Intent;
import android.os.Binder;
import android.os.IBinder;

/**
 * Required by UnifiedPush Spec AND_3.1.0 (org.unifiedpush.android.connector.RAISE_TO_FOREGROUND).
 * Distributors briefly bind to this service when delivering a wake knock so Hive receives
 * temporary foreground importance to start its bounded wake session without an always-on
 * background service or unrestricted battery exemption.
 */
public final class UnifiedPushRaiseService extends Service {
    private final IBinder binder = new Binder();

    @Override public IBinder onBind(Intent intent) {
        return binder;
    }
}
