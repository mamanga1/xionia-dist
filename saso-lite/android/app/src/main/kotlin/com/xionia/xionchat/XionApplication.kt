package com.xionia.xionchat

import android.app.Application
import android.content.Context
import android.os.PowerManager

/**
 * PARTIAL_WAKE_LOCK con TIMEOUT — su trabajo real es cubrir el arranque del
 * proceso hasta que XioniaService tome el relevo (~2 minutos).
 *
 * v8.9 · BATERÍA (04/10): antes era acquire() eterno — la curita de la época
 * de la siesta: mantenía despierto a un kernel cuya sesión moría a los 5 min
 * de silencio. Con la siesta curada (la sesión sobrevive el sueño + auto-cura
 * al despertar), dormir el proceso es seguro. La app vive minutos, no 24/7.
 */
class XionApplication : Application() {
    private var wakeLock: PowerManager.WakeLock? = null

    override fun onCreate() {
        super.onCreate()
        val pm = getSystemService(Context.POWER_SERVICE) as PowerManager
        wakeLock = pm.newWakeLock(
            PowerManager.PARTIAL_WAKE_LOCK,
            "xionia::process_wakelock"
        ).apply {
            setReferenceCounted(false)
            acquire(2 * 60 * 1000L) // v8.9: ventana de arranque — no vida eterna
        }
    }
}
