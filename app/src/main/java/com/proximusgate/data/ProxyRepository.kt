package com.proximusgate.data

import android.content.Context
import android.content.SharedPreferences
import org.json.JSONArray
import org.json.JSONObject

class ProxyRepository(context: Context) {

    private val prefs: SharedPreferences =
        context.applicationContext.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)

    @Synchronized
    fun getProxies(): List<ProxyProfile> {
        val raw = prefs.getString(KEY_PROXIES, null) ?: return emptyList()
        return try {
            val arr = JSONArray(raw)
            val list = mutableListOf<ProxyProfile>()
            for (i in 0 until arr.length()) {
                val obj = arr.optJSONObject(i) ?: continue
                ProxyProfile.fromJson(obj)?.let { list.add(it) }
            }
            list
        } catch (_: Exception) {
            emptyList()
        }
    }

    @Synchronized
    fun saveProxies(list: List<ProxyProfile>) {
        val arr = JSONArray()
        list.forEach { arr.put(it.toJson()) }
        prefs.edit().putString(KEY_PROXIES, arr.toString()).apply()
    }

    @Synchronized
    fun upsertProxy(profile: ProxyProfile): List<ProxyProfile> {
        val current = getProxies().toMutableList()
        val idx = current.indexOfFirst { it.id == profile.id }
        if (idx >= 0) {
            current[idx] = profile
        } else {
            current.add(profile)
        }
        saveProxies(current)
        if (getSelectedProxyId().isNullOrBlank()) {
            setSelectedProxyId(profile.id)
        }
        return current
    }

    @Synchronized
    fun deleteProxy(id: String): List<ProxyProfile> {
        val current = getProxies().filterNot { it.id == id }
        saveProxies(current)
        if (getSelectedProxyId() == id) {
            setSelectedProxyId(current.firstOrNull()?.id)
        }
        if (getLastConnectedProxyId() == id) {
            setLastConnectedProxyId(current.firstOrNull()?.id)
        }
        return current
    }

    fun getProxyById(id: String?): ProxyProfile? {
        if (id.isNullOrBlank()) return null
        return getProxies().firstOrNull { it.id == id }
    }

    fun getSelectedProxyId(): String? = prefs.getString(KEY_SELECTED_ID, null)

    fun setSelectedProxyId(id: String?) {
        prefs.edit().putString(KEY_SELECTED_ID, id).apply()
    }

    fun getLastConnectedProxyId(): String? = prefs.getString(KEY_LAST_CONNECTED_ID, null)

    fun setLastConnectedProxyId(id: String?) {
        prefs.edit().putString(KEY_LAST_CONNECTED_ID, id).apply()
    }

    fun getSettings(): AppSettings {
        val pkgSet = prefs.getStringSet(KEY_SPLIT_PACKAGES, emptySet())?.toSet() ?: emptySet()
        return AppSettings(
            autoConnectOnBoot = prefs.getBoolean(KEY_AUTO_BOOT, true),
            autoFailover = prefs.getBoolean(KEY_AUTO_FAILOVER, true),
            socks5UseDohDns = prefs.getBoolean(KEY_SOCKS5_DOH, false),
            lanBypass = prefs.getBoolean(KEY_LAN_BYPASS, true),
            splitTunnelMode = SplitTunnelMode.fromString(prefs.getString(KEY_SPLIT_MODE, SplitTunnelMode.ALL.name)),
            splitTunnelPackages = pkgSet
        )
    }

    fun saveSettings(settings: AppSettings) {
        prefs.edit()
            .putBoolean(KEY_AUTO_BOOT, settings.autoConnectOnBoot)
            .putBoolean(KEY_AUTO_FAILOVER, settings.autoFailover)
            .putBoolean(KEY_SOCKS5_DOH, settings.socks5UseDohDns)
            .putBoolean(KEY_LAN_BYPASS, settings.lanBypass)
            .putString(KEY_SPLIT_MODE, settings.splitTunnelMode.name)
            .putStringSet(KEY_SPLIT_PACKAGES, settings.splitTunnelPackages)
            .apply()
    }

    fun exportBackupJson(): String {
        val root = JSONObject()
        root.put("app", "ProximusGate")
        root.put("version", 1)
        val arr = JSONArray()
        getProxies().forEach { arr.put(it.toJson()) }
        root.put("proxies", arr)

        val s = getSettings()
        val settingsObj = JSONObject().apply {
            put("autoConnectOnBoot", s.autoConnectOnBoot)
            put("autoFailover", s.autoFailover)
            put("socks5UseDohDns", s.socks5UseDohDns)
            put("lanBypass", s.lanBypass)
            put("splitTunnelMode", s.splitTunnelMode.name)
            put("splitTunnelPackages", JSONArray(s.splitTunnelPackages.toList()))
        }
        root.put("settings", settingsObj)
        return root.toString(2)
    }

    @Synchronized
    fun importBackupJson(jsonText: String): Int {
        val trimmed = jsonText.trim()
        val arr: JSONArray = when {
            trimmed.startsWith("[") -> JSONArray(trimmed)
            trimmed.startsWith("{") -> {
                val root = JSONObject(trimmed)
                root.optJSONObject("settings")?.let { sObj ->
                    val pkgs = mutableSetOf<String>()
                    sObj.optJSONArray("splitTunnelPackages")?.let { pArr ->
                        for (i in 0 until pArr.length()) {
                            val pkg = pArr.optString(i, "").trim()
                            if (pkg.isNotEmpty()) pkgs.add(pkg)
                        }
                    }
                    val cur = getSettings()
                    saveSettings(
                        cur.copy(
                            autoConnectOnBoot = sObj.optBoolean("autoConnectOnBoot", cur.autoConnectOnBoot),
                            autoFailover = sObj.optBoolean("autoFailover", cur.autoFailover),
                            socks5UseDohDns = sObj.optBoolean("socks5UseDohDns", cur.socks5UseDohDns),
                            lanBypass = sObj.optBoolean("lanBypass", cur.lanBypass),
                            splitTunnelMode = SplitTunnelMode.fromString(
                                sObj.optString("splitTunnelMode", cur.splitTunnelMode.name)
                            ),
                            splitTunnelPackages = if (pkgs.isNotEmpty()) pkgs else cur.splitTunnelPackages
                        )
                    )
                }
                root.optJSONArray("proxies") ?: JSONArray()
            }
            else -> throw IllegalArgumentException("Неверный формат JSON")
        }

        val existing = getProxies().toMutableList()
        var importedCount = 0
        for (i in 0 until arr.length()) {
            val obj = arr.optJSONObject(i) ?: continue
            val profile = ProxyProfile.fromJson(obj) ?: continue
            val sameIdx = existing.indexOfFirst {
                it.id == profile.id || (it.host.equals(profile.host, true) && it.port == profile.port && it.protocol == profile.protocol)
            }
            if (sameIdx >= 0) {
                existing[sameIdx] = profile.copy(id = existing[sameIdx].id)
            } else {
                existing.add(profile)
            }
            importedCount++
        }
        saveProxies(existing)
        if (getSelectedProxyId().isNullOrBlank() && existing.isNotEmpty()) {
            setSelectedProxyId(existing.first().id)
        }
        return importedCount
    }

    companion object {
        private const val PREFS_NAME = "proximusgate_prefs"
        private const val KEY_PROXIES = "proxies_json"
        private const val KEY_SELECTED_ID = "selected_proxy_id"
        private const val KEY_LAST_CONNECTED_ID = "last_connected_proxy_id"
        private const val KEY_AUTO_BOOT = "auto_connect_boot"
        private const val KEY_AUTO_FAILOVER = "auto_failover"
        private const val KEY_SOCKS5_DOH = "socks5_doh_dns"
        private const val KEY_LAN_BYPASS = "lan_bypass"
        private const val KEY_SPLIT_MODE = "split_tunnel_mode"
        private const val KEY_SPLIT_PACKAGES = "split_tunnel_packages"
    }
}
