package com.proximusgate.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import androidx.core.content.ContextCompat
import com.proximusgate.data.ProxyRepository

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent?) {
        val action = intent?.action ?: return
        if (action == Intent.ACTION_BOOT_COMPLETED ||
            action == Intent.ACTION_LOCKED_BOOT_COMPLETED ||
            action == "android.intent.action.QUICKBOOT_POWERON" ||
            action == "com.htc.intent.action.QUICKBOOT_POWERON"
        ) {
            val repo = ProxyRepository(context)
            val settings = repo.getSettings()
            if (!settings.autoConnectOnBoot) return
            if (repo.getProxies().isEmpty()) return

            if (VpnService.prepare(context) == null) {
                val svcIntent = Intent(context, ProximusVpnService::class.java).apply {
                    this.action = ProximusVpnService.ACTION_AUTO_CONNECT
                }
                try {
                    ContextCompat.startForegroundService(context, svcIntent)
                } catch (_: Exception) {}
            }
        }
    }
}
