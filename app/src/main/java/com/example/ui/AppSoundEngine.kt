package com.example.ui

import android.content.Context
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioManager
import android.media.AudioTrack
import android.os.SystemClock
import android.view.SoundEffectConstants
import com.example.security.NativeShieldBridge
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong
import kotlin.math.PI
import kotlin.math.exp
import kotlin.math.roundToInt
import kotlin.math.sin

/**
 * Lightweight zero-permission synthesized sound feedback for button taps and incoming notifications.
 * Uses Android AudioTrack PCM playback on a single background daemon thread and respects device
 * ringer mode (stays silent when the phone is in Silent or Vibrate mode).
 */
object AppSoundEngine {

  internal const val SAMPLE_RATE_HZ = 44100
  private const val CLICK_DEBOUNCE_MS = 45L
  private const val CHIME_DEBOUNCE_MS = 280L

  private val lastClickMs = AtomicLong(0L)
  private val lastChimeMs = AtomicLong(0L)

  private val executor = Executors.newSingleThreadExecutor { runnable ->
    Thread(runnable, "ariyan-sfx-thread").apply { isDaemon = true }
  }

  fun playButtonClick(context: Context?) {
    if (context == null || NativeShieldBridge.isRobolectricHost()) return
    val now = SystemClock.elapsedRealtime()
    val prev = lastClickMs.get()
    if (now - prev < CLICK_DEBOUNCE_MS) return
    if (!lastClickMs.compareAndSet(prev, now)) return

    val appCtx = context.applicationContext ?: context
    executor.execute {
      try {
        if (!isRingerAudible(appCtx)) return@execute
        val samples = buildButtonClickSamples()
        val played = playPcm(
          samples = samples,
          usage = AudioAttributes.USAGE_ASSISTANCE_SONIFICATION,
          contentType = AudioAttributes.CONTENT_TYPE_SONIFICATION,
        )
        if (!played) {
          val am = appCtx.getSystemService(Context.AUDIO_SERVICE) as? AudioManager
          am?.playSoundEffect(SoundEffectConstants.CLICK, 0.55f)
        }
      } catch (_: Throwable) {
      }
    }
  }

  fun playNotificationChime(context: Context?) {
    if (context == null || NativeShieldBridge.isRobolectricHost()) return
    val now = SystemClock.elapsedRealtime()
    val prev = lastChimeMs.get()
    if (now - prev < CHIME_DEBOUNCE_MS) return
    if (!lastChimeMs.compareAndSet(prev, now)) return

    val appCtx = context.applicationContext ?: context
    executor.execute {
      try {
        if (!isRingerAudible(appCtx)) return@execute
        val samples = buildNotificationChimeSamples()
        playPcm(
          samples = samples,
          usage = AudioAttributes.USAGE_NOTIFICATION_EVENT,
          contentType = AudioAttributes.CONTENT_TYPE_SONIFICATION,
        )
      } catch (_: Throwable) {
      }
    }
  }

  private fun isRingerAudible(context: Context): Boolean {
    val am = context.getSystemService(Context.AUDIO_SERVICE) as? AudioManager ?: return true
    return am.ringerMode == AudioManager.RINGER_MODE_NORMAL
  }

  private fun playPcm(
    samples: ShortArray,
    usage: Int,
    contentType: Int,
  ): Boolean {
    if (samples.isEmpty()) return false
    val minBufferBytes = AudioTrack.getMinBufferSize(
      SAMPLE_RATE_HZ,
      AudioFormat.CHANNEL_OUT_MONO,
      AudioFormat.ENCODING_PCM_16BIT,
    )
    val byteLength = samples.size * 2
    val bufferSize = maxOf(byteLength, minBufferBytes.coerceAtLeast(byteLength))
    val track = AudioTrack.Builder()
      .setAudioAttributes(
        AudioAttributes.Builder()
          .setUsage(usage)
          .setContentType(contentType)
          .build(),
      )
      .setAudioFormat(
        AudioFormat.Builder()
          .setSampleRate(SAMPLE_RATE_HZ)
          .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
          .setChannelMask(AudioFormat.CHANNEL_OUT_MONO)
          .build(),
      )
      .setBufferSizeInBytes(bufferSize)
      .setTransferMode(AudioTrack.MODE_STATIC)
      .build()
    return try {
      if (track.state != AudioTrack.STATE_INITIALIZED) {
        false
      } else {
        track.write(samples, 0, samples.size)
        track.play()
        val sleepMs = ((samples.size.toLong() * 1000L) / SAMPLE_RATE_HZ) + 18L
        Thread.sleep(sleepMs.coerceIn(16L, 450L))
        true
      }
    } finally {
      try {
        track.stop()
      } catch (_: Throwable) {
      }
      try {
        track.release()
      } catch (_: Throwable) {
      }
    }
  }

  /**
   * Builds a crisp, subtle 18ms studio tactile click waveform.
   */
  internal fun buildButtonClickSamples(sampleRate: Int = SAMPLE_RATE_HZ): ShortArray {
    val count = ((sampleRate * 18) / 1000).coerceAtLeast(1)
    val out = ShortArray(count)
    val twoPi = 2.0 * PI
    for (i in 0 until count) {
      val t = i.toDouble() / sampleRate.toDouble()
      val attack = (i.toDouble() / (sampleRate * 0.0015)).coerceIn(0.0, 1.0)
      val decay = exp(-t * 210.0)
      val wave = 0.72 * sin(twoPi * 1180.0 * t) + 0.28 * sin(twoPi * 2360.0 * t)
      val sample = (wave * attack * decay * 0.34 * Short.MAX_VALUE).roundToInt()
      out[i] = sample.coerceIn(Short.MIN_VALUE.toInt(), Short.MAX_VALUE.toInt()).toShort()
    }
    return out
  }

  /**
   * Builds a clean, pleasant two-note crystalline chime (C6 -> G6, ~240ms total).
   */
  internal fun buildNotificationChimeSamples(sampleRate: Int = SAMPLE_RATE_HZ): ShortArray {
    val firstCount = (sampleRate * 95) / 1000
    val secondCount = (sampleRate * 155) / 1000
    val totalCount = (firstCount + secondCount).coerceAtLeast(1)
    val out = ShortArray(totalCount)
    val twoPi = 2.0 * PI
    for (i in 0 until totalCount) {
      val value = if (i < firstCount) {
        val t = i.toDouble() / sampleRate.toDouble()
        val attack = (i.toDouble() / (sampleRate * 0.006)).coerceIn(0.0, 1.0)
        val decay = exp(-t * 22.0)
        val wave = 0.78 * sin(twoPi * 1046.50 * t) + 0.22 * sin(twoPi * 2093.0 * t)
        wave * attack * decay * 0.36
      } else {
        val j = i - firstCount
        val t = j.toDouble() / sampleRate.toDouble()
        val attack = (j.toDouble() / (sampleRate * 0.006)).coerceIn(0.0, 1.0)
        val decay = exp(-t * 16.5)
        val wave = 0.78 * sin(twoPi * 1567.98 * t) + 0.22 * sin(twoPi * 3135.96 * t)
        wave * attack * decay * 0.38
      }
      val pcm = (value * Short.MAX_VALUE).roundToInt()
      out[i] = pcm.coerceIn(Short.MIN_VALUE.toInt(), Short.MAX_VALUE.toInt()).toShort()
    }
    return out
  }
}
