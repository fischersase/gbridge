package dev.gbridge.companion

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Context
import android.content.Intent
import android.content.pm.ServiceInfo
import android.net.nsd.NsdManager
import android.net.nsd.NsdServiceInfo
import android.os.IBinder
import android.os.PowerManager
import android.provider.Settings
import androidx.core.app.NotificationCompat
import androidx.core.content.ContextCompat
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Persistent foreground service keeping zero-PII LAN discovery (`_gbridge._udp.`) and
 * encrypted companion transport alive across screen-off / Doze transitions (`NFR-PLAT-003`).
 */
class CompanionForegroundService : Service() {
    private var nsdManager: NsdManager? = null
    private var registrationListener: NsdManager.RegistrationListener? = null

    override fun onBind(intent: Intent?): IBinder? = null

    override fun onStartCommand(
        intent: Intent?,
        flags: Int,
        startId: Int,
    ): Int {
        if (intent?.action == ACTION_STOP) {
            stopSelf()
            return START_NOT_STICKY
        }

        ensureNotificationChannel()
        val fgsStarted =
            runCatching {
                startForeground(
                    NOTIFICATION_ID,
                    buildNotification(),
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE,
                )
            }.isSuccess
        if (!fgsStarted) {
            stopSelf()
            return START_NOT_STICKY
        }
        runningFlag.set(true)

        val disp = runCatching { LanBridgeRuntime.ensureStarted(applicationContext) }.getOrNull()
        val deviceId =
            intent?.getStringExtra(EXTRA_DEVICE_ID)?.takeIf { it.length == 16 }
                ?: disp?.phoneDeviceId
                ?: runCatching {
                    PeerTrustStore(AndroidKeystoreVault(applicationContext)).localDeviceId()
                }.getOrDefault("0000000000000000")
        registerZeroPiiDiscovery(deviceId)
        return START_STICKY
    }

    override fun onDestroy() {
        unregisterDiscovery()
        LanBridgeRuntime.stop()
        runningFlag.set(false)
        super.onDestroy()
    }

    private fun ensureNotificationChannel() {
        val manager = getSystemService(NotificationManager::class.java) ?: return
        val channel =
            NotificationChannel(
                NOTIFICATION_CHANNEL_ID,
                getString(R.string.notification_channel_name),
                NotificationManager.IMPORTANCE_LOW,
            ).apply {
                description = getString(R.string.notification_channel_desc)
                setShowBadge(false)
            }
        manager.createNotificationChannel(channel)
    }

    private fun buildNotification(): Notification {
        val openAppIntent = Intent(this, MainActivity::class.java)
        val pendingIntent =
            PendingIntent.getActivity(
                this,
                0,
                openAppIntent,
                PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT,
            )
        return NotificationCompat
            .Builder(this, NOTIFICATION_CHANNEL_ID)
            .setSmallIcon(R.drawable.ic_stat_gbridge)
            .setContentTitle(getString(R.string.notification_title))
            .setContentText(getString(R.string.notification_body))
            .setOngoing(true)
            .setContentIntent(pendingIntent)
            .build()
    }

    private fun registerZeroPiiDiscovery(shortDeviceId: String) {
        if (registrationListener != null) {
            return
        }
        val manager = getSystemService(NsdManager::class.java) ?: return
        val serviceInfo =
            NsdServiceInfo().apply {
                serviceName = "gbridge-$shortDeviceId"
                serviceType = NSD_SERVICE_TYPE
                port = DEFAULT_QUIC_PORT
                // Zero PII in mDNS TXT records (`FR-PAIR-001`, `NFR-SEC-004`): only version & opaque ID.
                setAttribute("v", ProtocolInfo.PROTOCOL_VERSION.toString())
                setAttribute("id", shortDeviceId)
            }
        val listener =
            object : NsdManager.RegistrationListener {
                override fun onServiceRegistered(info: NsdServiceInfo) = Unit

                override fun onRegistrationFailed(
                    info: NsdServiceInfo,
                    errorCode: Int,
                ) = Unit

                override fun onServiceUnregistered(info: NsdServiceInfo) = Unit

                override fun onUnregistrationFailed(
                    info: NsdServiceInfo,
                    errorCode: Int,
                ) = Unit
            }
        nsdManager = manager
        registrationListener = listener
        try {
            @Suppress("DEPRECATION")
            manager.registerService(serviceInfo, NsdManager.PROTOCOL_DNS_SD, listener)
        } catch (_: IllegalArgumentException) {
            registrationListener = null
        }
    }

    private fun unregisterDiscovery() {
        val manager = nsdManager
        val listener = registrationListener
        registrationListener = null
        nsdManager = null
        if (manager != null && listener != null) {
            try {
                manager.unregisterService(listener)
            } catch (_: IllegalArgumentException) {
                // Already unregistered by system.
            }
        }
    }

    companion object {
        const val NOTIFICATION_CHANNEL_ID: String = "gbridge_companion_channel"
        const val NOTIFICATION_ID: Int = 1001
        const val ACTION_START: String = "dev.gbridge.companion.ACTION_START"
        const val ACTION_STOP: String = "dev.gbridge.companion.ACTION_STOP"
        const val EXTRA_DEVICE_ID: String = "dev.gbridge.companion.EXTRA_DEVICE_ID"
        const val NSD_SERVICE_TYPE: String = "_gbridge._udp."
        const val DEFAULT_QUIC_PORT: Int = 42420

        private val runningFlag = AtomicBoolean(false)

        fun isRunning(): Boolean = runningFlag.get()

        fun start(
            context: Context,
            deviceId: String,
        ) {
            val intent =
                Intent(context, CompanionForegroundService::class.java).apply {
                    action = ACTION_START
                    putExtra(EXTRA_DEVICE_ID, deviceId)
                }
            runCatching {
                ContextCompat.startForegroundService(context, intent)
            }
        }

        fun stop(context: Context) {
            runCatching {
                context.stopService(Intent(context, CompanionForegroundService::class.java))
            }
        }
    }
}

/**
 * Play-Store-safe helper for guiding users to exempt gbridge from Android Doze/App Standby.
 */
object BatteryOptimizationHelper {
    fun isIgnoringBatteryOptimizations(context: Context): Boolean {
        val powerManager = context.getSystemService(PowerManager::class.java) ?: return false
        return powerManager.isIgnoringBatteryOptimizations(context.packageName)
    }

    fun createBatterySettingsIntent(): Intent = Intent(Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)
}
