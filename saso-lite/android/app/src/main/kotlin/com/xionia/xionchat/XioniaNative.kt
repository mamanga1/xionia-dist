package com.xionia.xionchat

import android.content.Context
import io.flutter.util.PathUtils
import java.io.File

object XioniaNative {
    @Volatile
    var loaded = false
        private set

    fun ensureLoaded(): Boolean {
        if (loaded) return true
        return try {
            System.loadLibrary("xionia")
            loaded = true
            true
        } catch (_: Throwable) {
            false
        }
    }

    /** Mismo directorio app_flutter que usa path_provider en Dart. */
    fun flutterDataDir(ctx: Context): String {
        val d = try {
            PathUtils.getDataDirectory(ctx.applicationContext)
        } catch (_: Throwable) {
            null
        }
        return d ?: File(ctx.applicationInfo.dataDir, "app_flutter").absolutePath
    }

    external fun setDataDir(path: String)
    external fun connectFaro(addr: String): String
    external fun wake(): String
    external fun setUiForeground(fg: Boolean)
    external fun waitAlertsJSON(timeoutMs: Int): String
    external fun notifyWake()
}
