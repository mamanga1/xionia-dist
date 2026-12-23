package com.xionia.xionchat

import android.content.Context
import android.media.MediaPlayer
import android.media.MediaRecorder
import android.os.Build
import java.io.File

object VoiceNoteAudio {
    private var recorder: MediaRecorder? = null
    private var player: MediaPlayer? = null
    private var recPath: String? = null
    private var recStartMs: Long = 0

    @Synchronized
    fun pttStart(context: Context): String? {
        pttCancel()
        return try {
            val useOpus = Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q
            val ext = if (useOpus) "ogg" else "amr"
            val out = File(context.cacheDir, "ptt_${System.currentTimeMillis()}.$ext")
            val r = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                MediaRecorder(context)
            } else {
                @Suppress("DEPRECATION") MediaRecorder()
            }
            r.setAudioSource(MediaRecorder.AudioSource.MIC)
            if (useOpus) {
                r.setOutputFormat(MediaRecorder.OutputFormat.OGG)
                r.setAudioEncoder(MediaRecorder.AudioEncoder.OPUS)
                r.setAudioSamplingRate(16000)
                r.setAudioEncodingBitRate(12000)
            } else {
                r.setOutputFormat(MediaRecorder.OutputFormat.AMR_NB)
                r.setAudioEncoder(MediaRecorder.AudioEncoder.AMR_NB)
            }
            r.setAudioChannels(1)
            r.setMaxDuration(15000)
            r.setOutputFile(out.absolutePath)
            r.prepare()
            r.start()
            recorder = r
            recPath = out.absolutePath
            recStartMs = System.currentTimeMillis()
            null
        } catch (e: Exception) {
            pttCancel()
            "ERROR: ${e.message}"
        }
    }

    @Synchronized
    fun pttStop(): Map<String, Any>? {
        val r = recorder ?: return null
        val path = recPath
        val secs = ((System.currentTimeMillis() - recStartMs) / 1000L).toInt().coerceIn(1, 15)
        recorder = null
        recPath = null
        return try {
            r.stop()
            r.release()
            if (path != null && File(path).length() > 64) {
                mapOf("path" to path, "secs" to secs)
            } else {
                if (path != null) File(path).delete()
                null
            }
        } catch (_: Exception) {
            try { r.release() } catch (_: Exception) {}
            if (path != null) File(path).delete()
            null
        }
    }

    @Synchronized
    fun pttCancel() {
        try { recorder?.stop() } catch (_: Exception) {}
        try { recorder?.release() } catch (_: Exception) {}
        recorder = null
        recPath?.let { File(it).delete() }
        recPath = null
    }

    @Synchronized
    fun voicePlay(path: String): Int {
        voiceStopPlay()
        return try {
            val mp = MediaPlayer()
            mp.setDataSource(path)
            mp.prepare()
            val dur = mp.duration
            mp.setOnCompletionListener { voiceStopPlay() }
            mp.start()
            player = mp
            dur
        } catch (_: Exception) {
            voiceStopPlay()
            0
        }
    }

    @Synchronized
    fun voiceStopPlay() {
        try { player?.stop() } catch (_: Exception) {}
        try { player?.release() } catch (_: Exception) {}
        player = null
    }

    fun pttPlay(path: String): Int = voicePlay(path)
    fun pttStopPlay() = voiceStopPlay()
}
