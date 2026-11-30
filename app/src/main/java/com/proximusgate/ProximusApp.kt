package com.proximusgate

import android.app.Application
import android.app.NotificationChannel
import android.app.NotificationManager

class ProximusApp : Application() {
    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    private fun createNotificationChannel() {
        val channel = NotificationChannel(
            CHANNEL_VPN,
            "ProximusGate VPN",
            NotificationManager.IMPORTANCE_LOW
        ).apply {
            description = "Статус активного прокси-подключения ProximusGate"
            setShowBadge(false)
        }
        val nm = getSystemService(NotificationManager::class.java)
        nm.createNotificationChannel(channel)
    }

    companion object {
        const val CHANNEL_VPN = "proximusgate_vpn_channel"
    }
}
