package com.proximusgate.vpn

import android.util.Base64
import com.proximusgate.data.ProxyProfile
import com.proximusgate.data.ProxyProtocol
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.URI
import java.nio.charset.StandardCharsets
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean

class LocalHttpProxyServer(
    private val profile: ProxyProfile,
    private val lanBypass: Boolean,
    private val protectSocket: (Socket) -> Boolean
) {
    private val running = AtomicBoolean(false)
    private var serverSocket: ServerSocket? = null
    private var executor: ExecutorService? = null

    fun start(): Int {
        stop()
        val ss = ServerSocket(0, 128, InetAddress.getByName("127.0.0.1"))
        val pool = Executors.newCachedThreadPool()
        serverSocket = ss
        executor = pool
        running.set(true)
        pool.execute {
            while (running.get()) {
                try {
                    val client = ss.accept()
                    client.tcpNoDelay = true
                    pool.execute { handleClient(client) }
                } catch (_: Exception) {
                    if (!running.get()) break
                }
            }
        }
        return ss.localPort
    }

    fun stop() {
        running.set(false)
        try { serverSocket?.close() } catch (_: Exception) {}
        serverSocket = null
        try { executor?.shutdownNow() } catch (_: Exception) {}
        executor = null
    }

    private fun handleClient(client: Socket) {
        try {
            client.soTimeout = 30_000
            val clientIn = client.getInputStream()
            val clientOut = client.getOutputStream()

            val headerBytes = readHttpHeaders(clientIn) ?: return
            val headerText = String(headerBytes, StandardCharsets.ISO_8859_1)
            val lines = headerText.split("\r\n")
            if (lines.isEmpty()) return

            val reqLineParts = lines[0].trim().split(" ")
            if (reqLineParts.size < 3) return
            val method = reqLineParts[0].uppercase()
            val target = reqLineParts[1]
            val httpVer = reqLineParts[2]

            if (method == "CONNECT") {
                val (host, port) = parseHostPort(target, 443) ?: return
                val upstream = openTargetSocket(host, port) ?: run {
                    clientOut.write("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray())
                    clientOut.flush()
                    return
                }
                upstream.use { up ->
                    client.soTimeout = 0
                    up.soTimeout = 0
                    clientOut.write("HTTP/1.1 200 Connection Established\r\n\r\n".toByteArray())
                    clientOut.flush()
                    relayBidirectional(client, up)
                }
            } else {
                val uri = try { URI(target) } catch (_: Exception) { null }
                val hostHeader = lines.drop(1).firstOrNull { it.lowercase().startsWith("host:") }
                    ?.substringAfter(':')?.trim()
                val rawHost = uri?.host ?: hostHeader?.substringBefore(':') ?: return
                val port = when {
                    uri != null && uri.port > 0 -> uri.port
                    hostHeader != null && hostHeader.contains(':') -> hostHeader.substringAfter(':').toIntOrNull() ?: 80
                    else -> 80
                }

                if (profile.protocol == ProxyProtocol.HTTP && !(lanBypass && isLanHost(rawHost))) {
                    val upstream = Socket().apply {
                        tcpNoDelay = true
                        protectSocket(this)
                        connect(InetSocketAddress(profile.host, profile.port), 10_000)
                        soTimeout = 0
                    }
                    upstream.use { up ->
                        val rebuilt = buildString {
                            append(lines[0]).append("\r\n")
                            for (i in 1 until lines.size) {
                                val l = lines[i]
                                if (l.isEmpty()) continue
                                if (l.lowercase().startsWith("proxy-authorization:")) continue
                                append(l).append("\r\n")
                            }
                            if (profile.username.isNotBlank()) {
                                val cred = "${profile.username}:${profile.password}"
                                val enc = Base64.encodeToString(cred.toByteArray(StandardCharsets.UTF_8), Base64.NO_WRAP)
                                append("Proxy-Authorization: Basic ").append(enc).append("\r\n")
                            }
                            append("\r\n")
                        }
                        client.soTimeout = 0
                        val upOut = up.getOutputStream()
                        upOut.write(rebuilt.toByteArray(StandardCharsets.ISO_8859_1))
                        upOut.flush()
                        relayBidirectional(client, up)
                    }
                } else {
                    val upstream = openTargetSocket(rawHost, port) ?: run {
                        clientOut.write("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".toByteArray())
                        clientOut.flush()
                        return
                    }
                    val relPath = buildString {
                        val p = uri?.rawPath
                        append(if (p.isNullOrEmpty()) "/" else p)
                        val q = uri?.rawQuery
                        if (!q.isNullOrEmpty()) append("?").append(q)
                    }
                    upstream.use { up ->
                        val rebuilt = buildString {
                            append(method).append(" ").append(relPath).append(" ").append(httpVer).append("\r\n")
                            var hasHost = false
                            for (i in 1 until lines.size) {
                                val l = lines[i]
                                if (l.isEmpty()) continue
                                val low = l.lowercase()
                                if (low.startsWith("proxy-connection:") || low.startsWith("proxy-authorization:")) continue
                                if (low.startsWith("host:")) hasHost = true
                                append(l).append("\r\n")
                            }
                            if (!hasHost) {
                                append("Host: ").append(rawHost)
                                if (port != 80) append(":").append(port)
                                append("\r\n")
                            }
                            append("\r\n")
                        }
                        client.soTimeout = 0
                        up.soTimeout = 0
                        val upOut = up.getOutputStream()
                        upOut.write(rebuilt.toByteArray(StandardCharsets.ISO_8859_1))
                        upOut.flush()
                        relayBidirectional(client, up)
                    }
                }
            }
        } catch (_: Exception) {
        } finally {
            try { client.close() } catch (_: Exception) {}
        }
    }

    private fun openTargetSocket(host: String, port: Int): Socket? {
        return try {
            if (lanBypass && isLanHost(host)) {
                Socket().apply {
                    tcpNoDelay = true
                    protectSocket(this)
                    connect(InetSocketAddress(host, port), 8_000)
                }
            } else {
                openViaUpstreamProxy(host, port)
            }
        } catch (_: Exception) {
            null
        }
    }

    private fun openViaUpstreamProxy(targetHost: String, targetPort: Int): Socket {
        val sock = Socket()
        sock.tcpNoDelay = true
        protectSocket(sock)
        sock.connect(InetSocketAddress(profile.host, profile.port), 10_000)
        sock.soTimeout = 15_000
        try {
            when (profile.protocol) {
                ProxyProtocol.SOCKS5 -> {
                    val out = sock.getOutputStream()
                    val inp = DataInputStream(sock.getInputStream())
                    val hasAuth = profile.username.isNotBlank()
                    if (hasAuth) {
                        out.write(byteArrayOf(0x05, 0x02, 0x00, 0x02))
                    } else {
                        out.write(byteArrayOf(0x05, 0x01, 0x00))
                    }
                    out.flush()
                    if (inp.readUnsignedByte() != 0x05) throw IllegalStateException("Bad SOCKS5")
                    when (inp.readUnsignedByte()) {
                        0x00 -> Unit
                        0x02 -> {
                            val u = profile.username.toByteArray(StandardCharsets.UTF_8)
                            val p = profile.password.toByteArray(StandardCharsets.UTF_8)
                            val ab = ByteArrayOutputStream()
                            ab.write(0x01); ab.write(u.size); ab.write(u); ab.write(p.size); ab.write(p)
                            out.write(ab.toByteArray())
                            out.flush()
                            inp.readUnsignedByte()
                            if (inp.readUnsignedByte() != 0x00) throw IllegalStateException("SOCKS5 auth error")
                        }
                        else -> throw IllegalStateException("Unsupported SOCKS5 auth")
                    }
                    val hb = targetHost.toByteArray(StandardCharsets.UTF_8)
                    val req = ByteArrayOutputStream()
                    req.write(0x05); req.write(0x01); req.write(0x00); req.write(0x03)
                    req.write(hb.size); req.write(hb)
                    req.write((targetPort shr 8) and 0xFF); req.write(targetPort and 0xFF)
                    out.write(req.toByteArray())
                    out.flush()

                    val ver = inp.readUnsignedByte()
                    val rep = inp.readUnsignedByte()
                    inp.readUnsignedByte()
                    val atyp = inp.readUnsignedByte()
                    if (ver != 0x05 || rep != 0x00) throw IllegalStateException("SOCKS5 connect err $rep")
                    when (atyp) {
                        0x01 -> inp.readFully(ByteArray(4))
                        0x03 -> inp.readFully(ByteArray(inp.readUnsignedByte()))
                        0x04 -> inp.readFully(ByteArray(16))
                    }
                    inp.readFully(ByteArray(2))
                }
                ProxyProtocol.HTTP -> {
                    val out = sock.getOutputStream()
                    val req = buildString {
                        append("CONNECT ").append(targetHost).append(":").append(targetPort).append(" HTTP/1.1\r\n")
                        append("Host: ").append(targetHost).append(":").append(targetPort).append("\r\n")
                        if (profile.username.isNotBlank()) {
                            val cred = "${profile.username}:${profile.password}"
                            val enc = Base64.encodeToString(cred.toByteArray(StandardCharsets.UTF_8), Base64.NO_WRAP)
                            append("Proxy-Authorization: Basic ").append(enc).append("\r\n")
                        }
                        append("\r\n")
                    }
                    out.write(req.toByteArray(StandardCharsets.UTF_8))
                    out.flush()

                    val inp = sock.getInputStream()
                    val head = readHttpHeaders(inp) ?: throw IllegalStateException("EOF from proxy")
                    val firstLine = String(head, StandardCharsets.ISO_8859_1).lineSequence().firstOrNull() ?: ""
                    if (!firstLine.contains(" 200")) {
                        throw IllegalStateException("Proxy CONNECT failed: $firstLine")
                    }
                }
            }
            return sock
        } catch (e: Exception) {
            try { sock.close() } catch (_: Exception) {}
            throw e
        }
    }

    private fun relayBidirectional(client: Socket, upstream: Socket) {
        val pool = executor ?: return
        val upTask = pool.submit {
            try {
                copyStream(client.getInputStream(), upstream.getOutputStream())
            } catch (_: Exception) {
            } finally {
                try { upstream.shutdownOutput() } catch (_: Exception) {}
            }
        }
        try {
            copyStream(upstream.getInputStream(), client.getOutputStream())
        } catch (_: Exception) {
        } finally {
            try { client.shutdownOutput() } catch (_: Exception) {}
            try { upTask.get() } catch (_: Exception) {}
        }
    }

    private fun copyStream(inp: InputStream, out: OutputStream) {
        val buf = ByteArray(16384)
        while (running.get()) {
            val n = inp.read(buf)
            if (n <= 0) break
            out.write(buf, 0, n)
            out.flush()
        }
    }

    private fun readHttpHeaders(inp: InputStream): ByteArray? {
        val buf = ByteArrayOutputStream()
        var state = 0
        while (true) {
            val b = inp.read()
            if (b == -1) return null
            buf.write(b)
            state = when (state) {
                0 -> if (b == 13) 1 else 0
                1 -> if (b == 10) 2 else if (b == 13) 1 else 0
                2 -> if (b == 13) 3 else 0
                3 -> if (b == 10) 4 else 0
                else -> 0
            }
            if (state == 4 || buf.size() > 32768) break
        }
        return buf.toByteArray()
    }

    private fun parseHostPort(authority: String, defaultPort: Int): Pair<String, Int>? {
        val trimmed = authority.trim()
        if (trimmed.isEmpty()) return null
        return if (trimmed.startsWith("[")) {
            val end = trimmed.indexOf(']')
            if (end < 0) return null
            val h = trimmed.substring(1, end)
            val p = trimmed.substring(end + 1).removePrefix(":").toIntOrNull() ?: defaultPort
            h to p
        } else {
            val idx = trimmed.lastIndexOf(':')
            if (idx > 0) {
                val h = trimmed.substring(0, idx)
                val p = trimmed.substring(idx + 1).toIntOrNull() ?: defaultPort
                h to p
            } else {
                trimmed to defaultPort
            }
        }
    }

    private fun isLanHost(host: String): Boolean {
        val h = host.lowercase()
        if (h == "localhost" || h.endsWith(".local")) return true
        if (h.startsWith("127.") || h.startsWith("10.") || h.startsWith("192.168.") || h.startsWith("169.254.")) return true
        if (h.startsWith("172.")) {
            val second = h.split(".").getOrNull(1)?.toIntOrNull() ?: return false
            if (second in 16..31) return true
        }
        return false
    }
}
