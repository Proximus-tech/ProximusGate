package com.proximusgate.net

import android.util.Base64
import com.proximusgate.data.ProxyProfile
import com.proximusgate.data.ProxyProtocol
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.InputStream
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.StandardCharsets
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

data class ProxyTestResult(
    val success: Boolean,
    val latencyMs: Int = -1,
    val exitIp: String = "",
    val countryName: String = "",
    val countryCode: String = "",
    val city: String = "",
    val error: String = ""
)

object ProxyTester {

    private const val CONNECT_TIMEOUT_MS = 8000
    private const val READ_TIMEOUT_MS = 9000

    suspend fun testProxy(profile: ProxyProfile): ProxyTestResult = withContext(Dispatchers.IO) {
        val startMs = System.currentTimeMillis()
        try {
            val body = httpGetThroughProxy(
                profile = profile,
                targetHost = "ipwho.is",
                targetPort = 443,
                path = "/",
                useTls = true
            )
            val latency = (System.currentTimeMillis() - startMs).toInt().coerceAtLeast(1)
            val json = extractJsonObject(body)
            if (json.optBoolean("success", true) && json.optString("ip").isNotBlank()) {
                return@withContext ProxyTestResult(
                    success = true,
                    latencyMs = latency,
                    exitIp = json.optString("ip", ""),
                    countryName = json.optString("country", ""),
                    countryCode = json.optString("country_code", "").uppercase(),
                    city = json.optString("city", "")
                )
            }
        } catch (_: Exception) {
            // Fall through to secondary GeoIP API
        }

        val fbStart = System.currentTimeMillis()
        try {
            val body = httpGetThroughProxy(
                profile = profile,
                targetHost = "ip-api.com",
                targetPort = 80,
                path = "/json/?fields=status,country,countryCode,city,query",
                useTls = false
            )
            val latency = (System.currentTimeMillis() - fbStart).toInt().coerceAtLeast(1)
            val json = extractJsonObject(body)
            if (json.optString("status") == "success") {
                return@withContext ProxyTestResult(
                    success = true,
                    latencyMs = latency,
                    exitIp = json.optString("query", ""),
                    countryName = json.optString("country", ""),
                    countryCode = json.optString("countryCode", "").uppercase(),
                    city = json.optString("city", "")
                )
            }
            return@withContext ProxyTestResult(
                success = false,
                error = "Ошибка GeoIP ответа"
            )
        } catch (e: Exception) {
            return@withContext ProxyTestResult(
                success = false,
                error = e.message?.take(60) ?: "Прокси недоступен"
            )
        }
    }

    suspend fun quickHealthCheck(profile: ProxyProfile): Boolean = withContext(Dispatchers.IO) {
        var sock: Socket? = null
        try {
            sock = openTunnelThroughProxy(profile, "1.1.1.1", 443)
            true
        } catch (_: Exception) {
            false
        } finally {
            try { sock?.close() } catch (_: Exception) {}
        }
    }

    private fun httpGetThroughProxy(
        profile: ProxyProfile,
        targetHost: String,
        targetPort: Int,
        path: String,
        useTls: Boolean
    ): String {
        val rawSocket = openTunnelThroughProxy(profile, targetHost, targetPort)
        val activeSocket: Socket = if (useTls) {
            val sslFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
            val ssl = sslFactory.createSocket(rawSocket, targetHost, targetPort, true) as SSLSocket
            ssl.soTimeout = READ_TIMEOUT_MS
            ssl.startHandshake()
            ssl
        } else {
            rawSocket
        }

        activeSocket.use { sock ->
            val req = buildString {
                append("GET ").append(path).append(" HTTP/1.0\r\n")
                append("Host: ").append(targetHost).append("\r\n")
                append("User-Agent: ProximusGate/1.0\r\n")
                append("Accept: application/json\r\n")
                append("Connection: close\r\n\r\n")
            }
            sock.getOutputStream().write(req.toByteArray(StandardCharsets.UTF_8))
            sock.getOutputStream().flush()

            val fullBytes = readAllBytes(sock.getInputStream())
            val fullText = String(fullBytes, StandardCharsets.UTF_8)
            val sepIdx = fullText.indexOf("\r\n\r\n")
            if (sepIdx < 0) throw IllegalStateException("Пустой ответ от сервера")
            val headers = fullText.substring(0, sepIdx)
            val firstLine = headers.lineSequence().firstOrNull() ?: ""
            if (!firstLine.contains("200")) {
                throw IllegalStateException("HTTP ошибка: $firstLine")
            }
            return fullText.substring(sepIdx + 4)
        }
    }

    private fun openTunnelThroughProxy(
        profile: ProxyProfile,
        targetHost: String,
        targetPort: Int
    ): Socket {
        val socket = Socket()
        socket.connect(InetSocketAddress(profile.host, profile.port), CONNECT_TIMEOUT_MS)
        socket.soTimeout = READ_TIMEOUT_MS
        try {
            when (profile.protocol) {
                ProxyProtocol.SOCKS5 -> performSocks5Handshake(socket, profile, targetHost, targetPort)
                ProxyProtocol.HTTP -> performHttpConnectHandshake(socket, profile, targetHost, targetPort)
            }
            return socket
        } catch (e: Exception) {
            try { socket.close() } catch (_: Exception) {}
            throw e
        }
    }

    private fun performSocks5Handshake(
        socket: Socket,
        profile: ProxyProfile,
        targetHost: String,
        targetPort: Int
    ) {
        val out = socket.getOutputStream()
        val inp = DataInputStream(BufferedInputStream(socket.getInputStream()))
        val hasAuth = profile.username.isNotBlank()

        if (hasAuth) {
            out.write(byteArrayOf(0x05, 0x02, 0x00, 0x02))
        } else {
            out.write(byteArrayOf(0x05, 0x01, 0x00))
        }
        out.flush()

        val ver = inp.readUnsignedByte()
        val method = inp.readUnsignedByte()
        if (ver != 0x05) throw IllegalStateException("Некорректный ответ SOCKS5")

        when (method) {
            0x00 -> Unit
            0x02 -> {
                if (!hasAuth) throw IllegalStateException("Прокси требует логин/пароль")
                val uBytes = profile.username.toByteArray(StandardCharsets.UTF_8)
                val pBytes = profile.password.toByteArray(StandardCharsets.UTF_8)
                val authBuf = ByteArrayOutputStream()
                authBuf.write(0x01)
                authBuf.write(uBytes.size)
                authBuf.write(uBytes)
                authBuf.write(pBytes.size)
                authBuf.write(pBytes)
                out.write(authBuf.toByteArray())
                out.flush()
                inp.readUnsignedByte()
                val status = inp.readUnsignedByte()
                if (status != 0x00) throw IllegalStateException("Неверный логин или пароль SOCKS5")
            }
            0xFF -> throw IllegalStateException("Метод авторизации SOCKS5 отклонен")
            else -> throw IllegalStateException("Неподдерживаемый метод SOCKS5: $method")
        }

        val hostBytes = targetHost.toByteArray(StandardCharsets.UTF_8)
        val reqBuf = ByteArrayOutputStream()
        reqBuf.write(0x05)
        reqBuf.write(0x01)
        reqBuf.write(0x00)
        reqBuf.write(0x03)
        reqBuf.write(hostBytes.size)
        reqBuf.write(hostBytes)
        reqBuf.write((targetPort shr 8) and 0xFF)
        reqBuf.write(targetPort and 0xFF)
        out.write(reqBuf.toByteArray())
        out.flush()

        val repVer = inp.readUnsignedByte()
        val repCode = inp.readUnsignedByte()
        inp.readUnsignedByte()
        val atyp = inp.readUnsignedByte()
        if (repVer != 0x05 || repCode != 0x00) {
            throw IllegalStateException("SOCKS5 отказ подключения (код $repCode)")
        }
        when (atyp) {
            0x01 -> inp.readFully(ByteArray(4))
            0x03 -> {
                val len = inp.readUnsignedByte()
                inp.readFully(ByteArray(len))
            }
            0x04 -> inp.readFully(ByteArray(16))
            else -> throw IllegalStateException("Неизвестный ATYP $atyp")
        }
        inp.readFully(ByteArray(2))
    }

    private fun performHttpConnectHandshake(
        socket: Socket,
        profile: ProxyProfile,
        targetHost: String,
        targetPort: Int
    ) {
        val out = socket.getOutputStream()
        val req = buildString {
            append("CONNECT ").append(targetHost).append(":").append(targetPort).append(" HTTP/1.1\r\n")
            append("Host: ").append(targetHost).append(":").append(targetPort).append("\r\n")
            if (profile.username.isNotBlank()) {
                val cred = "${profile.username}:${profile.password}"
                val encoded = Base64.encodeToString(cred.toByteArray(StandardCharsets.UTF_8), Base64.NO_WRAP)
                append("Proxy-Authorization: Basic ").append(encoded).append("\r\n")
            }
            append("\r\n")
        }
        out.write(req.toByteArray(StandardCharsets.UTF_8))
        out.flush()

        val inp = socket.getInputStream()
        val headerBuf = ByteArrayOutputStream()
        var state = 0
        while (true) {
            val b = inp.read()
            if (b == -1) throw IllegalStateException("Прокси закрыл соединение")
            headerBuf.write(b)
            state = when (state) {
                0 -> if (b == '\r'.code) 1 else 0
                1 -> if (b == '\n'.code) 2 else if (b == '\r'.code) 1 else 0
                2 -> if (b == '\r'.code) 3 else 0
                3 -> if (b == '\n'.code) 4 else 0
                else -> 0
            }
            if (state == 4 || headerBuf.size() > 16384) break
        }
        val headerText = headerBuf.toString("UTF-8")
        val statusLine = headerText.lineSequence().firstOrNull()?.trim() ?: ""
        if (statusLine.contains(" 407")) {
            throw IllegalStateException("Ошибка авторизации HTTP-прокси (407)")
        }
        if (!statusLine.contains(" 200")) {
            throw IllegalStateException("HTTP CONNECT отказ: $statusLine")
        }
    }

    private fun readAllBytes(inp: InputStream): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(4096)
        var total = 0
        while (true) {
            val n = inp.read(buf)
            if (n <= 0) break
            out.write(buf, 0, n)
            total += n
            if (total > 256 * 1024) break
        }
        return out.toByteArray()
    }

    private fun extractJsonObject(body: String): JSONObject {
        val start = body.indexOf('{')
        val end = body.lastIndexOf('}')
        if (start < 0 || end <= start) throw IllegalStateException("Некорректный JSON")
        return JSONObject(body.substring(start, end + 1))
    }
}
