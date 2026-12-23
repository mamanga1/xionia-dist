package com.xionia.xionchat

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.os.Build
import android.os.IBinder
import android.os.PowerManager
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

class XioniaService : Service() {

    companion object {
        private const val FGS_NOTIF_ID = 1
        private const val CH_MESH = "xionia_mesh"
        private const val CH_MSG = "saso_msg_high_v2"
        private const val CH_MSG_QUIET = "saso_msg_silencioso_v1"
    }

    private var pulseLock: PowerManager.WakeLock? = null
    private val loopRunning = AtomicBoolean(false)
    private var alertThread: Thread? = null
    private val msgSeq = AtomicInteger(2000)

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onCreate() {
        super.onCreate()
        ensureChannels()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        startForegroundConnected()
        startAlertLoop()
        return START_STICKY
    }

    private fun ensureChannels() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return
        val nm = getSystemService(NotificationManager::class.java) ?: return
        nm.createNotificationChannel(NotificationChannel(
            CH_MESH, "XionIA Mesh", NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "Nodo mesh soberano activo"
            setShowBadge(false)
        })
        nm.createNotificationChannel(NotificationChannel(
            CH_MSG, "Mensajes Sãso Lite", NotificationManager.IMPORTANCE_HIGH
        ).apply {
            description = "Mensajes entrantes cifrados E2E"
            enableVibration(true)
        })
        nm.createNotificationChannel(NotificationChannel(
            CH_MSG_QUIET, "Mensajes Sãso Lite (silencioso)", NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "Mensajes en modo quieto (sin sonido)"
            setSound(null, null)
            enableVibration(false)
        })
    }

    private fun startAlertLoop() {
        if (!loopRunning.compareAndSet(false, true)) return
        alertThread = Thread({
            if (!XioniaNative.ensureLoaded()) {
                loopRunning.set(false)
                return@Thread
            }
            val dataDir = XioniaNative.flutterDataDir(this)
            if (File(dataDir, "node.key").exists() && File(dataDir, ".faro_consent").exists()) {
                try {
                    XioniaNative.setDataDir(dataDir)
                    XioniaNative.connectFaro("")
                } catch (_: Throwable) {}
            }

            while (loopRunning.get()) {
                val raw = try {
                    XioniaNative.waitAlertsJSON(25_000)
                } catch (_: Throwable) {
                    "[]"
                }
                if (!loopRunning.get()) break
                if (raw.isEmpty() || raw == "[]") continue

                doPulse()
                try {
                    val arr = JSONArray(raw)
                    val quieto = isQuietMode(dataDir)
                    for (i in 0 until arr.length()) {
                        val o = arr.optJSONObject(i) ?: continue
                        if (o.optString("kind") == "msg") {
                            handleNativeMsg(o, quieto)
                        }
                    }
                } catch (_: Throwable) {}
            }
        }, "xionia-lite-alerts").apply {
            isDaemon = true
            start()
        }
    }

    private fun isQuietMode(dataDir: String): Boolean {
        return try {
            val f = File(dataDir, "ajustes.json")
            if (!f.exists()) false
            else JSONObject(f.readText()).optBoolean("quieto", false)
        } catch (_: Throwable) {
            false
        }
    }

    private fun handleNativeMsg(o: JSONObject, quieto: Boolean) {
        val fromDid = o.optString("from_did", "")
        val from = o.optString("from", "").ifEmpty { fromDid }
        val group = o.optString("group", "")
        val preview = o.optString("preview", "")

        if (group.isNotEmpty()) {
            showMsgNotif("$from ($group)", preview, "group", group, group, quieto)
        } else if (fromDid.isNotEmpty()) {
            showMsgNotif(from, preview, "chat", fromDid, from, quieto)
        }
    }

    private fun buildNavIntent(navType: String, navId: String, navName: String): PendingIntent {
        val i = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
            putExtra("nav_type", navType)
            putExtra("nav_id", navId)
            putExtra("nav_name", navName)
        }
        val reqCode = ("$navType|$navId").hashCode()
        return PendingIntent.getActivity(
            this, reqCode, i,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )
    }

    private fun showMsgNotif(title: String, text: String, navType: String, navId: String, navName: String, quieto: Boolean) {
        val nm = getSystemService(NotificationManager::class.java) ?: return
        val ch = if (quieto) CH_MSG_QUIET else CH_MSG
        val pi = buildNavIntent(navType, navId, navName)
        val b = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, ch)
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
        }
        b.setContentTitle(title)
            .setContentText(text)
            .setSmallIcon(android.R.drawable.stat_notify_chat)
            .setCategory(Notification.CATEGORY_MESSAGE)
            .setContentIntent(pi)
            .setAutoCancel(true)
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            @Suppress("DEPRECATION")
            b.setPriority(if (quieto) Notification.PRIORITY_LOW else Notification.PRIORITY_HIGH)
        }
        nm.notify(msgSeq.incrementAndGet(), b.build())
    }

    private fun startForegroundConnected() {
        val n = createNotification()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            try {
                startForeground(FGS_NOTIF_ID, n, ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE)
                return
            } catch (_: Exception) {}
        }
        startForeground(FGS_NOTIF_ID, n)
    }

    private fun doPulse() {
        try {
            val pm = getSystemService(POWER_SERVICE) as PowerManager
            pulseLock?.let { if (it.isHeld) it.release() }
            pulseLock = pm.newWakeLock(
                PowerManager.PARTIAL_WAKE_LOCK, "xionia::pulse_lite"
            ).apply {
                setReferenceCounted(false)
                acquire(5_000L)
            }
        } catch (_: Exception) {}
    }

    private fun createNotification(): Notification {
        ensureChannels()
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            Notification.Builder(this, CH_MESH)
                .setContentTitle("Sãso Lite")
                .setContentText("Nodo mesh conectado")
                .setSmallIcon(android.R.drawable.ic_dialog_info)
                .setOngoing(true)
                .build()
        } else {
            @Suppress("DEPRECATION")
            Notification.Builder(this)
                .setContentTitle("Sãso Lite")
                .setContentText("Nodo mesh conectado")
                .setSmallIcon(android.R.drawable.ic_dialog_info)
                .setOngoing(true)
                .build()
        }
    }

    override fun onDestroy() {
        loopRunning.set(false)
        if (XioniaNative.loaded) {
            try { XioniaNative.notifyWake() } catch (_: Throwable) {}
        }
        pulseLock?.let { if (it.isHeld) it.release() }
        super.onDestroy()
    }
}
