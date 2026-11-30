package com.proximusgate.data

import org.json.JSONObject
import java.net.URI
import java.net.URLDecoder
import java.net.URLEncoder
import java.util.UUID

enum class ProxyProtocol(val label: String, val scheme: String) {
    SOCKS5("SOCKS5", "socks5"),
    HTTP("HTTP/HTTPS", "http");

    companion object {
        fun fromString(value: String?): ProxyProtocol {
            return when (value?.trim()?.uppercase()) {
                "HTTP", "HTTPS", "HTTP/HTTPS", "HTTP/S" -> HTTP
                else -> SOCKS5
            }
        }
    }
}

enum class SplitTunnelMode {
    ALL,
    EXCLUDE,
    INCLUDE;

    companion object {
        fun fromString(value: String?): SplitTunnelMode {
            return entries.firstOrNull { it.name.equals(value, ignoreCase = true) } ?: ALL
        }
    }
}

data class ProxyProfile(
    val id: String = UUID.randomUUID().toString(),
    val name: String = "",
    val protocol: ProxyProtocol = ProxyProtocol.SOCKS5,
    val host: String,
    val port: Int,
    val username: String = "",
    val password: String = "",
    val countryName: String = "",
    val countryCode: String = "",
    val exitIp: String = "",
    val latencyMs: Int = -1,
    val lastError: String = ""
) {
    fun displayName(): String {
        return name.ifBlank { "$host:$port" }
    }

    fun flagEmoji(): String {
        return countryCodeToFlag(countryCode)
    }

    fun toUpstreamUri(): String {
        val scheme = protocol.scheme
        val cleanHost = if (host.contains(":") && !host.startsWith("[")) "[$host]" else host
        return if (username.isNotBlank()) {
            val u = URLEncoder.encode(username, "UTF-8").replace("+", "%20")
            val p = URLEncoder.encode(password, "UTF-8").replace("+", "%20")
            "$scheme://$u:$p@$cleanHost:$port"
        } else {
            "$scheme://$cleanHost:$port"
        }
    }

    fun toJson(): JSONObject {
        return JSONObject().apply {
            put("id", id)
            put("name", name)
            put("protocol", protocol.name)
            put("host", host)
            put("port", port)
            put("username", username)
            put("password", password)
            put("countryName", countryName)
            put("countryCode", countryCode)
            put("exitIp", exitIp)
            put("latencyMs", latencyMs)
        }
    }

    companion object {
        fun fromJson(obj: JSONObject): ProxyProfile? {
            val host = obj.optString("host", "").trim()
            val port = obj.optInt("port", 0)
            if (host.isEmpty() || port !in 1..65535) return null
            return ProxyProfile(
                id = obj.optString("id", "").ifBlank { UUID.randomUUID().toString() },
                name = obj.optString("name", "").trim(),
                protocol = ProxyProtocol.fromString(obj.optString("protocol", "SOCKS5")),
                host = host,
                port = port,
                username = obj.optString("username", "").trim(),
                password = obj.optString("password", ""),
                countryName = obj.optString("countryName", "").trim(),
                countryCode = obj.optString("countryCode", "").trim().uppercase(),
                exitIp = obj.optString("exitIp", "").trim(),
                latencyMs = obj.optInt("latencyMs", -1)
            )
        }

        fun countryCodeToFlag(code: String?): String {
            val cc = code?.trim()?.uppercase() ?: ""
            if (cc.length != 2 || !cc[0].isLetter() || !cc[1].isLetter()) return "🌐"
            val first = Character.codePointAt(cc, 0) - 0x41 + 0x1F1E6
            val second = Character.codePointAt(cc, 1) - 0x41 + 0x1F1E6
            return String(Character.toChars(first)) + String(Character.toChars(second))
        }

        fun parseQuickString(raw: String, defaultProtocol: ProxyProtocol = ProxyProtocol.SOCKS5): ProxyProfile? {
            val trimmed = raw.trim()
            if (trimmed.isEmpty()) return null

            if (trimmed.contains("://")) {
                return try {
                    val uri = URI(trimmed)
                    val scheme = uri.scheme?.lowercase() ?: ""
                    val proto = when {
                        scheme.startsWith("http") -> ProxyProtocol.HTTP
                        else -> ProxyProtocol.SOCKS5
                    }
                    val host = uri.host ?: return null
                    val port = uri.port
                    if (port !in 1..65535) return null
                    var user = ""
                    var pass = ""
                    val userInfo = uri.rawUserInfo
                    if (!userInfo.isNullOrEmpty()) {
                        val idx = userInfo.indexOf(':')
                        if (idx >= 0) {
                            user = URLDecoder.decode(userInfo.substring(0, idx), "UTF-8")
                            pass = URLDecoder.decode(userInfo.substring(idx + 1), "UTF-8")
                        } else {
                            user = URLDecoder.decode(userInfo, "UTF-8")
                        }
                    }
                    val fragmentName = uri.fragment?.let { URLDecoder.decode(it, "UTF-8") } ?: ""
                    ProxyProfile(
                        name = fragmentName,
                        protocol = proto,
                        host = host,
                        port = port,
                        username = user,
                        password = pass
                    )
                } catch (_: Exception) {
                    null
                }
            }

            if (trimmed.contains("@")) {
                val atIdx = trimmed.lastIndexOf('@')
                val creds = trimmed.substring(0, atIdx)
                val endpoint = trimmed.substring(atIdx + 1)
                val epParts = endpoint.split(":")
                if (epParts.size == 2) {
                    val host = epParts[0].trim()
                    val port = epParts[1].trim().toIntOrNull() ?: return null
                    if (host.isEmpty() || port !in 1..65535) return null
                    val cIdx = creds.indexOf(':')
                    val user = if (cIdx >= 0) creds.substring(0, cIdx) else creds
                    val pass = if (cIdx >= 0) creds.substring(cIdx + 1) else ""
                    return ProxyProfile(
                        protocol = defaultProtocol,
                        host = host,
                        port = port,
                        username = user.trim(),
                        password = pass
                    )
                }
            }

            val parts = trimmed.split(":")
            if (parts.size == 2) {
                val host = parts[0].trim()
                val port = parts[1].trim().toIntOrNull() ?: return null
                if (host.isEmpty() || port !in 1..65535) return null
                return ProxyProfile(protocol = defaultProtocol, host = host, port = port)
            }
            if (parts.size >= 4) {
                val host = parts[0].trim()
                val port = parts[1].trim().toIntOrNull() ?: return null
                if (host.isEmpty() || port !in 1..65535) return null
                val user = parts[2].trim()
                val pass = parts.subList(3, parts.size).joinToString(":")
                return ProxyProfile(
                    protocol = defaultProtocol,
                    host = host,
                    port = port,
                    username = user,
                    password = pass
                )
            }
            return null
        }
    }
}

data class AppSettings(
    val autoConnectOnBoot: Boolean = true,
    val autoFailover: Boolean = true,
    val socks5UseDohDns: Boolean = false,
    val lanBypass: Boolean = true,
    val splitTunnelMode: SplitTunnelMode = SplitTunnelMode.ALL,
    val splitTunnelPackages: Set<String> = emptySet()
)
