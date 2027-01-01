package com.waymesh.vpn

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.net.VpnService

class TunnelService : VpnService() {
    companion object {
        const val CONNECT = "com.waymesh.vpn.CONNECT"
        const val DISCONNECT = "com.waymesh.vpn.DISCONNECT"
        private const val CHANNEL = "vpn"
        private const val ID = 1
    }

    @Volatile private var active = false
    private var ending = false
    private val open by lazy {
        PendingIntent.getActivity(this, 0, Intent(this, MainActivity::class.java), PendingIntent.FLAG_IMMUTABLE)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when {
            intent?.action == DISCONNECT -> close()
            active || ending -> Unit
            intent?.action == CONNECT && Client.phase == Phase.STARTING -> startTunnel()
            else -> stopSelf()
        }
        return START_NOT_STICKY
    }

    private fun startTunnel() {
        active = true
        try {
            requireNotNull(getSystemService(NotificationManager::class.java)).createNotificationChannel(
                NotificationChannel(CHANNEL, getString(R.string.channel), NotificationManager.IMPORTANCE_LOW)
            )
            foreground(Phase.STARTING)
        } catch (_: RuntimeException) {
            close(R.string.permission_error)
            return
        }

        Client.worker.execute {
            val started = runCatching {
                ProfileStore(this).withProfile { profile ->
                    Profile.endpoint(profile)
                    if (!active) return@withProfile false
                    // Only Waymesh sockets bypass the TUN. There is no global
                    // exception for the relay address or the DNS resolver.
                    val tun = Builder()
                        .setSession(getString(R.string.app_name))
                        .setConfigureIntent(open)
                        .setMtu(1280)
                        .addAddress("198.18.0.2", 32)
                        .addAddress("fd21:37a4:7dc8::2", 128)
                        .addRoute("0.0.0.0", 0)
                        .addRoute("::", 0)
                        .addDnsServer("1.1.1.1")
                        .addDisallowedApplication(packageName)
                        .establish()
                    // start duplicates the descriptor synchronously. Android
                    // relinquishes its copy on both acceptance and failure.
                    checkNotNull(tun).use { active && NativeBridge.start(it.fd, profile) == 0 }
                }
            }.getOrDefault(false)
            Client.main.post {
                if (active) {
                    if (started) poll() else close(R.string.start_error)
                }
            }
        }
    }

    private fun poll() {
        if (!active) return
        when (runCatching { NativeBridge.status() }.getOrDefault(-6)) {
            1 -> Unit
            2 -> if (Client.phase == Phase.STARTING) {
                try {
                    foreground(Phase.ONLINE)
                    Client.update(Phase.ONLINE)
                } catch (_: RuntimeException) {
                    close(R.string.start_error)
                    return
                }
            }
            -5 -> return close(R.string.unreachable)
            else -> return close(R.string.failed)
        }
        Client.main.postDelayed({ poll() }, if (Client.phase == Phase.ONLINE) 1000L else 200L)
    }

    private fun foreground(phase: Phase) {
        val disconnect = PendingIntent.getService(
            this, 1, Intent(this, TunnelService::class.java).setAction(DISCONNECT), PendingIntent.FLAG_IMMUTABLE
        )
        val action = Notification.Action.Builder(null, getString(R.string.disconnect), disconnect).build()
        val notification = Notification.Builder(this, CHANNEL)
            .setSmallIcon(R.drawable.shield)
            .setContentTitle(getString(R.string.app_name))
            .setContentText(getString(phase.label))
            .setContentIntent(open)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .addAction(action)
            .build()
        startForeground(ID, notification)
    }

    override fun onRevoke() {
        Client.main.post { if (active) close(R.string.permission_error) }
    }

    override fun onDestroy() {
        if (active) close()
        super.onDestroy()
    }

    private fun close(problem: Int = 0) {
        if (ending) return
        if (!active) {
            stopSelf()
            return
        }
        active = false
        ending = true
        Client.update(Phase.STOPPING)
        Client.worker.execute {
            runCatching { NativeBridge.stop() }
            Client.main.post {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                Client.update(Phase.OFF, problem)
            }
        }
    }
}
