package dev.gbridge.companion

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.media.AudioAttributes
import android.media.AudioFormat
import android.media.AudioManager
import android.media.AudioPlaybackCaptureConfiguration
import android.media.AudioRecord
import android.os.SystemClock
import android.view.KeyEvent
import androidx.core.content.ContextCompat
import java.util.ArrayDeque
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Bounded 16-bit LE Stereo PCM ring buffer (`48 kHz`, `20 ms` = `3840`-byte frames) backing
 * low-latency Wi-Fi audio streaming (`Google Pixel -> Windows 11 WebAudio`, `v6.2.0`).
 */
class PcmAudioPacketRing(
    val sampleRate: Int = DEFAULT_SAMPLE_RATE,
    val channels: Int = DEFAULT_CHANNELS,
) {
    data class Chunk(
        val seq: Long,
        val pcmBytes: ByteArray,
    )

    private val lock = Object()
    private var latestSeq: Long = 0L
    private val chunks = ArrayDeque<Chunk>(MAX_BUFFERED_CHUNKS)

    fun reset() {
        synchronized(lock) {
            chunks.clear()
            lock.notifyAll()
        }
    }

    fun pushChunk(
        pcm: ByteArray,
        length: Int = pcm.size,
    ) {
        if (length <= 0 || length > MAX_SINGLE_CHUNK_BYTES) return
        val copy = pcm.copyOf(length)
        synchronized(lock) {
            latestSeq += 1L
            while (chunks.size >= MAX_BUFFERED_CHUNKS) {
                chunks.pollFirst()
            }
            chunks.addLast(Chunk(seq = latestSeq, pcmBytes = copy))
            lock.notifyAll()
        }
    }

    fun pullBatch(
        afterSeq: Long,
        waitMs: Long = 22L,
    ): Pair<Long, ByteArray> {
        synchronized(lock) {
            if (waitMs > 0L && latestSeq <= afterSeq) {
                runCatching { lock.wait(waitMs.coerceIn(1L, 150L)) }
            }
            if (chunks.isEmpty()) {
                return latestSeq to ByteArray(0)
            }
            // If client just joined (afterSeq == 0), start from the freshest 2 chunks (~40ms) for instant low latency
            val effectiveAfter =
                if (afterSeq <= 0L) {
                    (latestSeq - 2L).coerceAtLeast(0L)
                } else {
                    afterSeq
                }
            var total = 0
            val selected = ArrayList<ByteArray>(chunks.size)
            for (c in chunks) {
                if (c.seq > effectiveAfter) {
                    selected.add(c.pcmBytes)
                    total += c.pcmBytes.size
                }
            }
            if (total == 0) {
                return latestSeq to ByteArray(0)
            }
            val out = ByteArray(total)
            var pos = 0
            for (arr in selected) {
                System.arraycopy(arr, 0, out, pos, arr.size)
                pos += arr.size
            }
            return latestSeq to out
        }
    }

    fun currentSeq(): Long = synchronized(lock) { latestSeq }

    companion object {
        const val DEFAULT_SAMPLE_RATE: Int = 48_000
        const val DEFAULT_CHANNELS: Int = 2
        private const val MAX_BUFFERED_CHUNKS: Int = 48
        private const val MAX_SINGLE_CHUNK_BYTES: Int = 32 * 1024
    }
}

data class LanAudioPollSnapshot(
    val state: String,
    val sampleRate: Int,
    val channels: Int,
    val latestSeq: Long,
    val pcmBytes: ByteArray,
)

/**
 * Per-App Android `AudioPlaybackCaptureConfiguration` streamer & Phone-Speaker Mute Guard (`v6.2.0`):
 * - Captures **only** the Windows-streamed app's UID (`addMatchingUid(targetUid)`) at `48 kHz`
 *   16-bit stereo PCM so simultaneous phone multitasking (e.g. `YouTube Music` on Windows while
 *   browsing `Amazon` on the physical phone) isolates the Windows app's audio cleanly.
 * - Mutes the phone's local speaker (`AudioManager.STREAM_MUSIC`) while PC audio routing is active
 *   and **unconditionally restores** the phone speaker on stop, mute-toggle, or phone takeover.
 */
object LanAudioCaptureController {
    const val STATE_IDLE: String = "idle"
    const val STATE_CAPTURING: String = "capturing"
    const val STATE_MUTED_ON_PC: String = "muted_on_pc"
    const val STATE_NEEDS_TURBO: String = "needs_turbo"
    const val STATE_NEEDS_AUDIO_PERMISSION: String = "needs_audio_permission"

    private val lock = Any()
    private val ring = PcmAudioPacketRing()
    private val phoneSpeakerMutedByUs = AtomicBoolean(false)

    @Volatile
    private var pcAudioEnabled: Boolean = true

    @Volatile
    private var activePackage: String = ""

    @Volatile
    private var currentState: String = STATE_IDLE

    @Volatile
    private var captureThread: Thread? = null

    @Volatile
    private var captureRunning: Boolean = false

    @Volatile
    private var audioRecord: AudioRecord? = null

    fun isRecordAudioGranted(context: Context): Boolean =
        ContextCompat.checkSelfPermission(
            context,
            Manifest.permission.RECORD_AUDIO,
        ) == PackageManager.PERMISSION_GRANTED

    fun startForTargetApp(
        context: Context,
        packageName: String,
    ) {
        val appCtx = context.applicationContext
        val cleanPkg = packageName.trim()
        synchronized(lock) {
            if (cleanPkg.isEmpty()) {
                stopCaptureLocked(appCtx)
                return
            }
            if (captureRunning && activePackage == cleanPkg && pcAudioEnabled) {
                return
            }
            stopCaptureLocked(appCtx, resetEnabledFlag = false)
            activePackage = cleanPkg

            if (!pcAudioEnabled) {
                currentState = STATE_MUTED_ON_PC
                return
            }
            if (!isRecordAudioGranted(appCtx)) {
                currentState = STATE_NEEDS_AUDIO_PERMISSION
                TurboAutoConsentActivity.requestIfNeeded(appCtx, forcePrompt = false)
                return
            }
            val projection = HighHzTurboProjectionController.currentProjection()
            if (projection == null) {
                currentState = STATE_NEEDS_TURBO
                TurboAutoConsentActivity.requestIfNeeded(appCtx, forcePrompt = false)
                return
            }

            val targetUid =
                runCatching {
                    appCtx.packageManager.getApplicationInfo(cleanPkg, 0).uid
                }.getOrDefault(-1)

            var record = buildPlaybackAudioRecord(projection, targetUid)
            if ((record == null || record.state != AudioRecord.STATE_INITIALIZED) && targetUid > 0) {
                runCatching { record?.release() }
                record = buildPlaybackAudioRecord(projection, -1)
            }
            if (record == null || record.state != AudioRecord.STATE_INITIALIZED) {
                runCatching { record?.release() }
                currentState = STATE_NEEDS_TURBO
                return
            }

            val started =
                runCatching {
                    record.startRecording()
                    record.recordingState == AudioRecord.RECORDSTATE_RECORDING
                }.getOrDefault(false)
            if (!started) {
                runCatching { record.release() }
                currentState = STATE_NEEDS_TURBO
                return
            }

            ring.reset()
            audioRecord = record
            captureRunning = true
            currentState = STATE_CAPTURING
            mutePhoneSpeakerIfNeeded(appCtx)

            val frameBytes = 3_840 // 20ms @ 48kHz * 2ch * 2B
            val worker =
                Thread(
                    {
                        android.os.Process.setThreadPriority(android.os.Process.THREAD_PRIORITY_URGENT_AUDIO)
                        val buf = ByteArray(frameBytes)
                        while (captureRunning) {
                            val n =
                                runCatching {
                                    record.read(buf, 0, buf.size)
                                }.getOrDefault(-1)
                            if (n > 0) {
                                ring.pushChunk(buf, n)
                            } else if (n < 0) {
                                break
                            } else {
                                SystemClock.sleep(4L)
                            }
                        }
                    },
                    "gbridge-pcm-audio",
                )
            captureThread = worker
            worker.start()
        }
    }

    /**
     * Always includes [AudioAttributes.USAGE_MEDIA], [AudioAttributes.USAGE_GAME], and
     * [AudioAttributes.USAGE_UNKNOWN] alongside any optional [targetUid] filter — Android's
     * `AudioPolicyManager` matches zero playback tracks if no `addMatchingUsage(...)` rule is set!
     */
    fun requiredPlaybackCaptureUsages(): IntArray =
        intArrayOf(
            AudioAttributes.USAGE_MEDIA,
            AudioAttributes.USAGE_GAME,
            AudioAttributes.USAGE_UNKNOWN,
        )

    @SuppressLint("MissingPermission")
    private fun buildPlaybackAudioRecord(
        projection: android.media.projection.MediaProjection,
        targetUid: Int,
    ): AudioRecord? =
        runCatching {
            val cfgBuilder = AudioPlaybackCaptureConfiguration.Builder(projection)
            for (usage in requiredPlaybackCaptureUsages()) {
                cfgBuilder.addMatchingUsage(usage)
            }
            if (targetUid > 0) {
                cfgBuilder.addMatchingUid(targetUid)
            }
            val format =
                AudioFormat
                    .Builder()
                    .setEncoding(AudioFormat.ENCODING_PCM_16BIT)
                    .setSampleRate(PcmAudioPacketRing.DEFAULT_SAMPLE_RATE)
                    .setChannelMask(AudioFormat.CHANNEL_IN_STEREO)
                    .build()
            val minBuf =
                AudioRecord
                    .getMinBufferSize(
                        PcmAudioPacketRing.DEFAULT_SAMPLE_RATE,
                        AudioFormat.CHANNEL_IN_STEREO,
                        AudioFormat.ENCODING_PCM_16BIT,
                    ).coerceAtLeast(3_840 * 4)
            AudioRecord
                .Builder()
                .setAudioFormat(format)
                .setAudioPlaybackCaptureConfig(cfgBuilder.build())
                .setBufferSizeInBytes(minBuf * 2)
                .build()
        }.getOrNull()

    fun setPcAudioEnabled(
        context: Context,
        enabled: Boolean,
    ): String {
        val appCtx = context.applicationContext
        synchronized(lock) {
            pcAudioEnabled = enabled
            val pkg = activePackage
            if (!enabled) {
                stopCaptureLocked(appCtx, resetEnabledFlag = false, keepPackage = true)
                currentState = STATE_MUTED_ON_PC
                return currentState
            }
            if (pkg.isNotEmpty()) {
                startForTargetApp(appCtx, pkg)
                if (currentState == STATE_NEEDS_TURBO || currentState == STATE_NEEDS_AUDIO_PERMISSION) {
                    TurboAutoConsentActivity.requestIfNeeded(appCtx, forcePrompt = true)
                }
            }
            return currentState
        }
    }

    fun pollAudio(
        context: Context?,
        afterSeq: Long,
        waitMs: Long = 22L,
    ): LanAudioPollSnapshot {
        // Self-heal if user just granted 60Hz Turbo / RECORD_AUDIO while stream is already open
        if (context != null &&
            pcAudioEnabled &&
            activePackage.isNotEmpty() &&
            !captureRunning &&
            (currentState == STATE_NEEDS_TURBO || currentState == STATE_NEEDS_AUDIO_PERMISSION)
        ) {
            if (isRecordAudioGranted(context) && HighHzTurboProjectionController.currentProjection() != null) {
                startForTargetApp(context, activePackage)
            }
        }
        val (seq, bytes) =
            if (captureRunning) {
                ring.pullBatch(afterSeq, waitMs)
            } else {
                ring.currentSeq() to ByteArray(0)
            }
        return LanAudioPollSnapshot(
            state = currentState,
            sampleRate = ring.sampleRate,
            channels = ring.channels,
            latestSeq = seq,
            pcmBytes = bytes,
        )
    }

    fun stopCapture(context: Context?) {
        synchronized(lock) {
            stopCaptureLocked(context?.applicationContext, resetEnabledFlag = false, keepPackage = false)
        }
    }

    private fun stopCaptureLocked(
        appCtx: Context?,
        @Suppress("UNUSED_PARAMETER") resetEnabledFlag: Boolean = false,
        keepPackage: Boolean = false,
    ) {
        captureRunning = false
        val rec = audioRecord
        audioRecord = null
        if (rec != null) {
            runCatching { rec.stop() }
            runCatching { rec.release() }
        }
        captureThread = null
        ring.reset()
        if (!keepPackage) {
            activePackage = ""
        }
        currentState = STATE_IDLE
        restorePhoneSpeaker(appCtx)
    }

    private fun mutePhoneSpeakerIfNeeded(appCtx: Context) {
        val am = appCtx.getSystemService(AudioManager::class.java) ?: return
        if (phoneSpeakerMutedByUs.compareAndSet(false, true)) {
            runCatching {
                am.adjustStreamVolume(AudioManager.STREAM_MUSIC, AudioManager.ADJUST_MUTE, 0)
            }
        }
    }

    fun restorePhoneSpeaker(appCtx: Context?) {
        if (phoneSpeakerMutedByUs.compareAndSet(true, false) && appCtx != null) {
            val am = appCtx.getSystemService(AudioManager::class.java) ?: return
            runCatching {
                am.adjustStreamVolume(AudioManager.STREAM_MUSIC, AudioManager.ADJUST_UNMUTE, 0)
            }
        }
    }

    /**
     * Dispatches background media transport controls (`play_pause`, `next`, `previous`) so the
     * Windows user can control e.g. YouTube Music even while browsing Amazon on the physical phone.
     */
    fun dispatchMediaControl(
        context: Context,
        action: String,
    ): Boolean {
        val keyCode =
            when (action.trim().lowercase()) {
                "play_pause", "toggle" -> KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE
                "next" -> KeyEvent.KEYCODE_MEDIA_NEXT
                "previous", "prev" -> KeyEvent.KEYCODE_MEDIA_PREVIOUS
                "play" -> KeyEvent.KEYCODE_MEDIA_PLAY
                "pause" -> KeyEvent.KEYCODE_MEDIA_PAUSE
                else -> return false
            }
        val am = context.getSystemService(AudioManager::class.java) ?: return false
        val now = SystemClock.uptimeMillis()
        return runCatching {
            am.dispatchMediaKeyEvent(KeyEvent(now, now, KeyEvent.ACTION_DOWN, keyCode, 0))
            am.dispatchMediaKeyEvent(KeyEvent(now, now, KeyEvent.ACTION_UP, keyCode, 0))
            true
        }.getOrDefault(false)
    }
}
