package com.proximusgate.vpn

import android.app.Notification
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Intent
import android.content.pm.PackageManager
import android.content.pm.ServiceInfo
import android.net.IpPrefix
import android.net.ProxyInfo
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import androidx.core.app.NotificationCompat
import com.proximusgate.ProximusApp
import com.proximusgate.R
import com.proximusgate.data.ProxyProfile
import com.proximusgate.data.ProxyRepository
import com.proximusgate.data.SplitTunnelMode
import com.proximusgate.net.ProxyTester
import com.proximusgate.ui.MainActivity
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import java.net.InetAddress

class ProximusVpnService : VpnService() {

    private lateinit var repository: ProxyRepository
    private val serviceScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private var vpnInterface: ParcelFileDescriptor? = null
    private var tunEngine: TunEngine? = null
    private var localHttpProxy: LocalHttpProxyServer? = null
    private var watchdogJob: Job? = null
    private var geoIpJob: Job? = null
    private var currentProxy: ProxyProfile? = null

    override fun onCreate() {
        super.onCreate()
        repository = ProxyRepository(this)
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_DISCONNECT -> {
                stopVpnTunnel()
                return START_NOT_STICKY
            }
            ACTION_CONNECT -> {
                val proxyId = intent.getStringExtra(EXTRA_PROXY_ID)
                val profile = repository.getProxyById(proxyId)
                    ?: repository.getProxyById(repository.getSelectedProxyId())
                    ?: repository.getProxies().firstOrNull()
                if (profile != null) {
                    startForegroundCompat(buildNotification("Подключение к ${profile.displayName()}…"))
                    serviceScope.launch { connectToProxy(profile) }
                } else {
                    stopVpnTunnel()
                }
            }
            ACTION_AUTO_CONNECT -> {
                val settings = repository.getSettings()
                if (!settings.autoConnectOnBoot) {
                    stopSelf()
                    return START_NOT_STICKY
                }
                val profile = repository.getProxyById(repository.getLastConnectedProxyId())
                    ?: repository.getProxyById(repository.getSelectedProxyId())
                    ?: repository.getProxies().firstOrNull()
                if (profile != null && prepare(this) == null) {
                    startForegroundCompat(buildNotification("Автоподключение к ${profile.displayName()}…"))
                    serviceScope.launch { connectToProxy(profile) }
                } else {
                    stopSelf()
                    return START_NOT_STICKY
                }
            }
        }
        return START_STICKY
    }

    private fun connectToProxy(profile: ProxyProfile) {
        try {
            VpnStateManager.update {
                it.copy(
                    status = VpnStatus.CONNECTING,
                    activeProxy = profile,
                    detectedCountry = profile.countryName,
                    detectedCountryCode = profile.countryCode,
                    detectedIp = profile.exitIp,
                    statusMessage = "Запуск туннеля…"
                )
            }

            tearDownTunnelOnly()

            val settings = repository.getSettings()

            val httpBridge = LocalHttpProxyServer(
                profile = profile,
                lanBypass = settings.lanBypass,
                protectSocket = { sock -> protect(sock) }
            )
            val localHttpPort = httpBridge.start()
            localHttpProxy = httpBridge

            val builder = Builder()
                .setSession("ProximusGate: ${profile.displayName()}")
                .setMtu(TUN_MTU)
                .setBlocking(true)
                .addAddress("10.233.233.1", 30)
                .addAddress("fd00:233:233::1", 126)
                .addDnsServer("1.1.1.1")
                .addDnsServer("8.8.8.8")
                .setMetered(false)

            val bypassList = if (settings.lanBypass) {
                listOf("localhost", "127.0.0.1", "192.168.*", "10.*", "172.16.*", "*.local")
            } else {
                listOf("localhost", "127.0.0.1")
            }
            builder.setHttpProxy(ProxyInfo.buildDirectProxy("127.0.0.1", localHttpPort, bypassList))

            if (settings.lanBypass) {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    builder.addRoute("0.0.0.0", 0)
                    builder.addRoute("::", 0)
                    try {
                        builder.excludeRoute(IpPrefix(InetAddress.getByName("10.0.0.0"), 8))
                        builder.excludeRoute(IpPrefix(InetAddress.getByName("172.16.0.0"), 12))
                        builder.excludeRoute(IpPrefix(InetAddress.getByName("192.168.0.0"), 16))
                        builder.excludeRoute(IpPrefix(InetAddress.getByName("169.254.0.0"), 16))
                        builder.excludeRoute(IpPrefix(InetAddress.getByName("224.0.0.0"), 4))
                        builder.excludeRoute(IpPrefix(InetAddress.getByName("fc00::"), 7))
                        builder.excludeRoute(IpPrefix(InetAddress.getByName("fe80::"), 10))
                    } catch (_: Exception) {}
                } else {
                    RouteUtils.PUBLIC_IPV4_ROUTES.forEach { (addr, prefix) ->
                        builder.addRoute(addr, prefix)
                    }
                    builder.addRoute("2000::", 3)
                }
            } else {
                builder.addRoute("0.0.0.0", 0)
                builder.addRoute("::", 0)
            }

            applySplitTunneling(builder, settings.splitTunnelMode, settings.splitTunnelPackages)

            val pfd = try {
                builder.establish()
            } catch (e: Exception) {
                VpnStateManager.update {
                    it.copy(
                        status = VpnStatus.DISCONNECTED,
                        statusMessage = "Ошибка VPN-интерфейса: ${e.message}"
                    )
                }
                tearDownTunnelOnly()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return
            }

            if (pfd == null) {
                VpnStateManager.update {
                    it.copy(
                        status = VpnStatus.DISCONNECTED,
                        statusMessage = "Не выдано системное разрешение VPN"
                    )
                }
                tearDownTunnelOnly()
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
                return
            }

            vpnInterface = pfd
            currentProxy = profile

            val engine = TunEngine(
                pfd = pfd,
                profile = profile,
                protectSocket = { sock -> protect(sock) },
                protectDatagram = { ds -> protect(ds) }
            )
            engine.start()
            tunEngine = engine

            repository.setSelectedProxyId(profile.id)
            repository.setLastConnectedProxyId(profile.id)

            val flag = profile.flagEmoji()
            val cText = if (profile.countryName.isNotBlank()) "$flag ${profile.countryName}" else profile.displayName()
            VpnStateManager.update {
                it.copy(
                    status = VpnStatus.CONNECTED,
                    activeProxy = profile,
                    detectedCountry = profile.countryName,
                    detectedCountryCode = profile.countryCode,
                    detectedIp = profile.exitIp,
                    statusMessage = "Подключено • ${profile.protocol.label}"
                )
            }
            updateNotification("Подключено: $cText (${profile.host}:${profile.port})")

            startGeoIpDetection(profile)

            if (settings.autoFailover) {
                startFailoverWatchdog()
            }
        } catch (t: Throwable) {
            VpnStateManager.update {
                it.copy(
                    status = VpnStatus.DISCONNECTED,
                    statusMessage = "Ошибка подключения: ${t.message ?: t.javaClass.simpleName}"
                )
            }
            stopVpnTunnel()
        }
    }

    private fun applySplitTunneling(
        builder: Builder,
        mode: SplitTunnelMode,
        selectedPackages: Set<String>
    ) {
        when (mode) {
            SplitTunnelMode.ALL -> {
                safeDisallow(builder, packageName)
            }
            SplitTunnelMode.EXCLUDE -> {
                safeDisallow(builder, packageName)
                selectedPackages.forEach { pkg ->
                    if (pkg != packageName) safeDisallow(builder, pkg)
                }
            }
            SplitTunnelMode.INCLUDE -> {
                val allowed = selectedPackages.filter { it != packageName }
                if (allowed.isEmpty()) {
                    safeDisallow(builder, packageName)
                } else {
                    allowed.forEach { pkg -> safeAllow(builder, pkg) }
                }
            }
        }
    }

    private fun safeDisallow(builder: Builder, pkg: String) {
        try {
            builder.addDisallowedApplication(pkg)
        } catch (_: PackageManager.NameNotFoundException) {}
    }

    private fun safeAllow(builder: Builder, pkg: String) {
        try {
            builder.addAllowedApplication(pkg)
        } catch (_: PackageManager.NameNotFoundException) {}
    }

    private fun startGeoIpDetection(profile: ProxyProfile) {
        geoIpJob?.cancel()
        geoIpJob = serviceScope.launch {
            val res = ProxyTester.testProxy(profile)
            if (!isActive || currentProxy?.id != profile.id) return@launch
            if (res.success) {
                val updated = profile.copy(
                    countryName = res.countryName,
                    countryCode = res.countryCode,
                    exitIp = res.exitIp,
                    latencyMs = res.latencyMs,
                    lastError = ""
                )
                currentProxy = updated
                repository.upsertProxy(updated)
                VpnStateManager.update {
                    it.copy(
                        activeProxy = updated,
                        detectedCountry = res.countryName,
                        detectedCountryCode = res.countryCode,
                        detectedIp = res.exitIp,
                        statusMessage = "Подключено • ${res.latencyMs} мс"
                    )
                }
                val flag = updated.flagEmoji()
                updateNotification("$flag ${res.countryName} • ${res.exitIp} (${res.latencyMs} мс)")
            }
        }
    }

    private fun startFailoverWatchdog() {
        watchdogJob?.cancel()
        watchdogJob = serviceScope.launch {
            var consecutiveFailures = 0
            delay(20_000)
            while (isActive) {
                val active = currentProxy ?: break
                val healthy = ProxyTester.quickHealthCheck(active)
                if (healthy) {
                    consecutiveFailures = 0
                } else {
                    consecutiveFailures++
                    if (consecutiveFailures >= 2) {
                        VpnStateManager.update {
                            it.copy(
                                status = VpnStatus.RECONNECTING,
                                statusMessage = "Прокси не отвечает — поиск резервного сервера…"
                            )
                        }
                        updateNotification("Потеря связи — поиск резервного сервера…")

                        val retryCurrent = ProxyTester.testProxy(active)
                        if (retryCurrent.success && isActive) {
                            consecutiveFailures = 0
                            connectToProxy(active)
                            return@launch
                        }

                        val candidates = repository.getProxies().filter { it.id != active.id }
                        var switched = false
                        for (candidate in candidates) {
                            if (!isActive) return@launch
                            val check = ProxyTester.testProxy(candidate)
                            if (check.success) {
                                val updated = candidate.copy(
                                    countryName = check.countryName,
                                    countryCode = check.countryCode,
                                    exitIp = check.exitIp,
                                    latencyMs = check.latencyMs,
                                    lastError = ""
                                )
                                repository.upsertProxy(updated)
                                connectToProxy(updated)
                                switched = true
                                break
                            }
                        }

                        if (!switched && isActive) {
                            VpnStateManager.update {
                                it.copy(
                                    status = VpnStatus.RECONNECTING,
                                    statusMessage = "Все серверы недоступны, повтор через 20 сек…"
                                )
                            }
                        } else {
                            return@launch
                        }
                    }
                }
                delay(30_000)
            }
        }
    }

    private fun tearDownTunnelOnly() {
        watchdogJob?.cancel()
        watchdogJob = null
        geoIpJob?.cancel()
        geoIpJob = null
        try {
            tunEngine?.stop()
        } catch (_: Throwable) {}
        tunEngine = null
        try {
            localHttpProxy?.stop()
        } catch (_: Throwable) {}
        localHttpProxy = null
        try {
            vpnInterface?.close()
        } catch (_: Exception) {}
        vpnInterface = null
    }

    private fun stopVpnTunnel() {
        tearDownTunnelOnly()
        currentProxy = null
        VpnStateManager.reset()
        try {
            stopForeground(STOP_FOREGROUND_REMOVE)
        } catch (_: Exception) {}
        stopSelf()
    }

    override fun onRevoke() {
        stopVpnTunnel()
        super.onRevoke()
    }

    override fun onDestroy() {
        tearDownTunnelOnly()
        serviceScope.cancel()
        super.onDestroy()
    }

    private fun startForegroundCompat(notification: Notification) {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                startForeground(
                    NOTIFICATION_ID,
                    notification,
                    ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE
                )
            } else {
                startForeground(NOTIFICATION_ID, notification)
            }
        } catch (_: Exception) {
            try {
                startForeground(NOTIFICATION_ID, notification)
            } catch (_: Exception) {}
        }
    }

    private fun updateNotification(content: String) {
        try {
            val nm = getSystemService(NotificationManager::class.java)
            nm.notify(NOTIFICATION_ID, buildNotification(content))
        } catch (_: Exception) {}
    }

    private fun buildNotification(content: String): Notification {
        val openIntent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val openPending = PendingIntent.getActivity(
            this, 0, openIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        val stopIntent = Intent(this, ProximusVpnService::class.java).apply {
            action = ACTION_DISCONNECT
        }
        val stopPending = PendingIntent.getService(
            this, 1, stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
        )

        return NotificationCompat.Builder(this, ProximusApp.CHANNEL_VPN)
            .setSmallIcon(R.drawable.ic_notification)
            .setContentTitle("ProximusGate")
            .setContentText(content)
            .setOngoing(true)
            .setOnlyAlertOnce(true)
            .setContentIntent(openPending)
            .addAction(0, "Отключить", stopPending)
            .build()
    }

    companion object {
        const val ACTION_CONNECT = "com.proximusgate.action.CONNECT"
        const val ACTION_DISCONNECT = "com.proximusgate.action.DISCONNECT"
        const val ACTION_AUTO_CONNECT = "com.proximusgate.action.AUTO_CONNECT"
        const val EXTRA_PROXY_ID = "extra_proxy_id"
        private const val NOTIFICATION_ID = 1001
        private const val TUN_MTU = 1500
    }
}
