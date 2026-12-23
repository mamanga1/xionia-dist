package com.xionia.xionchat

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.os.Build
import java.io.File

/**
 * 0034-A · auto-arranque tras reboot: sin esto, apagar y prender el
 * teléfono deja el nodo y sus notificaciones muertos hasta que alguien
 * abra la app a mano. Las tres acciones son emisiones PROTEGIDAS:
 * solo el sistema puede enviarlas, nadie más puede falsificarlas.
 *
 * - BOOT_COMPLETED: reboot normal.
 * - MY_PACKAGE_REPLACED: tras cada actualización de APK (0034-F OTA)
 *   Android mata el proceso — acá se re-levanta solo.
 * - QUICKBOOT_POWERON: reboot rápido de MIUI/HTC.
 *
 * BOOT_COMPLETED exime del bloqueo de FGS en fondo (API 31+); las
 * otras dos van con try/catch porque según OEM pueden negar el arranque:
 * si falla, no pasa nada — el nodo se levanta la próxima vez que el
 * usuario abra la app.
 */
class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val a = intent.action ?: return
        if (a != Intent.ACTION_BOOT_COMPLETED &&
            a != Intent.ACTION_MY_PACKAGE_REPLACED &&
            a != "android.intent.action.QUICKBOOT_POWERON") return
        if (!File(XioniaNative.flutterDataDir(context), ".faro_consent").exists()) return
        val svc = Intent(context, XioniaService::class.java)
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                context.startForegroundService(svc)
            } else {
                context.startService(svc)
            }
        } catch (e: Exception) {
            // OEM restrictivo o FGS no permitido para esta acción:
            // silencio — sin crash de arranque.
        }
    }
}
