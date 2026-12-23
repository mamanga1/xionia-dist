package com.xionia.xionchat

import android.content.Intent
import android.media.AudioManager
import android.media.ToneGenerator
import android.net.Uri
import android.os.Build
import android.os.Bundle
import android.os.Handler
import android.os.PowerManager
import android.provider.Settings
import io.flutter.embedding.android.FlutterActivity
import io.flutter.embedding.engine.FlutterEngine
import io.flutter.plugin.common.MethodChannel

class MainActivity : FlutterActivity() {
    private val CHANNEL = "com.xionia/service"
    private val AUDIO_CHANNEL = "com.xionia/audio"
    private var svcChannel: MethodChannel? = null
    private var pendingNav: Map<String, String>? = null
    private var tone: ToneGenerator? = null

    private fun navFromIntent(i: Intent?): Map<String, String>? {
        val t = i?.getStringExtra("nav_type") ?: return null
        val id = i.getStringExtra("nav_id") ?: ""
        val name = i.getStringExtra("nav_name") ?: ""
        i.removeExtra("nav_type")
        return mapOf("type" to t, "id" to id, "name" to name)
    }

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        navFromIntent(intent)?.let { pendingNav = it }
    }

    override fun onNewIntent(intent: Intent) {
        super.onNewIntent(intent)
        setIntent(intent)
        val nav = navFromIntent(intent) ?: return
        pendingNav = nav
        svcChannel?.invokeMethod("openNav", nav)
    }

    override fun onResume() {
        super.onResume()
        if (XioniaNative.ensureLoaded()) {
            try { XioniaNative.setUiForeground(true) } catch (_: Throwable) {}
        }
    }

    override fun onPause() {
        if (XioniaNative.ensureLoaded()) {
            try { XioniaNative.setUiForeground(false) } catch (_: Throwable) {}
        }
        super.onPause()
    }

    private fun beep(kind: String): Boolean = try {
        if (tone == null) tone = ToneGenerator(AudioManager.STREAM_MUSIC, 85)
        when (kind) {
            "roger" -> {
                tone?.startTone(ToneGenerator.TONE_PROP_BEEP2, 80)
                Handler(mainLooper).postDelayed({ tone?.startTone(ToneGenerator.TONE_PROP_BEEP2, 80) }, 110)
                Handler(mainLooper).postDelayed({ tone?.startTone(ToneGenerator.TONE_PROP_BEEP2, 240) }, 230)
            }
            "cancel" -> tone?.startTone(ToneGenerator.TONE_PROP_BEEP, 100)
            else -> tone?.startTone(ToneGenerator.TONE_PROP_PROMPT, 80)
        }
        true
    } catch (_: Exception) { false }

    override fun configureFlutterEngine(flutterEngine: FlutterEngine) {
        super.configureFlutterEngine(flutterEngine)
        svcChannel = MethodChannel(flutterEngine.dartExecutor.binaryMessenger, CHANNEL)
        svcChannel!!.setMethodCallHandler { call, result ->
            when (call.method) {
                "startService" -> {
                    val intent = Intent(this, XioniaService::class.java)
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                        startForegroundService(intent)
                    } else {
                        startService(intent)
                    }
                    result.success(true)
                }
                "batteryStatus" -> {
                    val pm = getSystemService(POWER_SERVICE) as PowerManager
                    result.success(pm.isIgnoringBatteryOptimizations(packageName))
                }
                "batteryExempt" -> {
                    try {
                        startActivity(Intent(
                            Settings.ACTION_REQUEST_IGNORE_BATTERY_OPTIMIZATIONS,
                            Uri.parse("package:$packageName")))
                        result.success(true)
                    } catch (_: Exception) {
                        result.success(false)
                    }
                }
                "consumePendingNav" -> {
                    val nav = pendingNav
                    pendingNav = null
                    result.success(nav)
                }
                "stopService" -> {
                    val intent = Intent(this, XioniaService::class.java)
                    stopService(intent)
                    result.success(true)
                }
                else -> result.notImplemented()
            }
        }

        MethodChannel(flutterEngine.dartExecutor.binaryMessenger, AUDIO_CHANNEL)
            .setMethodCallHandler { call, result ->
                when (call.method) {
                    "beep" -> {
                        val kind = call.argument<String>("kind") ?: "start"
                        result.success(beep(kind))
                    }
                    "pttStart" -> {
                        val err = VoiceNoteAudio.pttStart(this)
                        if (err == null) result.success(true)
                        else result.error("PTT", err, null)
                    }
                    "pttStop" -> {
                        val info = VoiceNoteAudio.pttStop()
                        if (info != null) result.success(info)
                        else result.error("PTT", "sin grabación", null)
                    }
                    "pttCancel" -> {
                        VoiceNoteAudio.pttCancel()
                        result.success(true)
                    }
                    "pttPlay" -> {
                        val path = call.arguments as? String
                        if (path == null) {
                            result.error("ARGS", "pttPlay espera path", null)
                        } else {
                            val ms = VoiceNoteAudio.pttPlay(path)
                            if (ms >= 0) result.success(ms)
                            else result.error("PTT", "no se pudo reproducir", null)
                        }
                    }
                    "pttStopPlay" -> {
                        VoiceNoteAudio.pttStopPlay()
                        result.success(true)
                    }
                    "voiceStopPlay" -> {
                        VoiceNoteAudio.voiceStopPlay()
                        result.success(true)
                    }
                    "voicePlay" -> {
                        val path = call.arguments as? String
                        if (path == null) {
                            result.error("ARGS", "voicePlay espera path", null)
                        } else {
                            val ms = VoiceNoteAudio.voicePlay(path)
                            if (ms >= 0) result.success(ms)
                            else result.error("VOICE", "no se pudo reproducir", null)
                        }
                    }
                    else -> result.notImplemented()
                }
            }
    }
}
