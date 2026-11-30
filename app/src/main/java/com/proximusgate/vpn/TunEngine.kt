package com.proximusgate.vpn

import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.OsConstants
import android.util.Base64
import com.proximusgate.data.ProxyProfile
import com.proximusgate.data.ProxyProtocol
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.InputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.charset.StandardCharsets
import java.util.TreeMap
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

class TunEngine(
    private val pfd: ParcelFileDescriptor,
    private val profile: ProxyProfile,
    private val protectSocket: (Socket) -> Boolean,
    private val protectDatagram: (DatagramSocket) -> Boolean
) {
    private val running = AtomicBoolean(false)
    private val writeLock = Any()
    private var tunOut: FileOutputStream? = null
    private var tunIn: FileInputStream? = null

    private val ioPool = Executors.newCachedThreadPool()
    private val scheduler: ScheduledExecutorService = Executors.newSingleThreadScheduledExecutor()

    private val tcpSessions = ConcurrentHashMap<String, TcpSession>()
    private val udpSessions = ConcurrentHashMap<String, UdpRelaySession>()
    private val dnsCache = ConcurrentHashMap<String, DnsCacheEntry>()
    private val ipIdGen = AtomicInteger(1)

    private data class DnsCacheEntry(val response: ByteArray, val expiresAtMs: Long)

    fun start() {
        if (!running.compareAndSet(false, true)) return
        tunIn = FileInputStream(pfd.fileDescriptor)
        tunOut = FileOutputStream(pfd.fileDescriptor)

        ioPool.execute { readTunLoop() }
        scheduler.scheduleAtFixedRate({ housekeep() }, 5, 5, TimeUnit.SECONDS)
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        scheduler.shutdownNow()
        tcpSessions.values.forEach { it.closeQuietly(sendRst = false) }
        tcpSessions.clear()
        udpSessions.values.forEach { it.closeQuietly() }
        udpSessions.clear()
        try { tunIn?.close() } catch (_: Exception) {}
        try { tunOut?.close() } catch (_: Exception) {}
        ioPool.shutdownNow()
    }

    private fun writePacket(packet: ByteArray) {
        if (!running.get()) return
        synchronized(writeLock) {
            try {
                tunOut?.write(packet)
            } catch (_: Exception) {
            }
        }
    }

    private fun readTunLoop() {
        val buf = ByteArray(32767)
        val input = tunIn ?: return
        while (running.get()) {
            val len = try {
                input.read(buf)
            } catch (e: Exception) {
                val cause = e.cause
                if (cause is ErrnoException && (cause.errno == OsConstants.EAGAIN || cause.errno == OsConstants.EINTR)) {
                    try { Thread.sleep(5) } catch (_: InterruptedException) { break }
                    continue
                }
                if (!running.get()) break
                break
            }
            if (len < 0) break
            if (len == 0) {
                try { Thread.sleep(2) } catch (_: InterruptedException) { break }
                continue
            }
            if (len < 20) continue
            val version = (buf[0].toInt() ushr 4) and 0x0F
            if (version == 6) {
                handleIpv6Packet(buf, len)
                continue
            }
            if (version != 4) continue
            val ihl = (buf[0].toInt() and 0x0F) * 4
            if (ihl < 20 || len < ihl) continue
            val totalLen = ((buf[2].toInt() and 0xFF) shl 8) or (buf[3].toInt() and 0xFF)
            val pktLen = totalLen.coerceAtMost(len)
            if (pktLen < ihl) continue

            val proto = buf[9].toInt() and 0xFF
            val pkt = buf.copyOf(pktLen)
            when (proto) {
                6 -> handleTcpPacket(pkt, ihl)
                17 -> handleUdpPacket(pkt, ihl)
            }
        }
    }

    private fun handleIpv6Packet(buf: ByteArray, len: Int) {
        if (len < 60) return
        val nextHeader = buf[6].toInt() and 0xFF
        if (nextHeader != 6) return
        val flags = buf[53].toInt() and 0xFF
        val isSyn = (flags and 0x02) != 0
        val isRst = (flags and 0x04) != 0
        if (!isSyn || isRst) return

        val srcAddr = buf.copyOfRange(8, 24)
        val dstAddr = buf.copyOfRange(24, 40)
        val srcPort = readU16(buf, 40)
        val dstPort = readU16(buf, 42)
        val seq = readU32(buf, 44)

        val rst = ByteArray(60)
        rst[0] = 0x60
        writeU16(rst, 4, 20)
        rst[6] = 6
        rst[7] = 64
        System.arraycopy(dstAddr, 0, rst, 8, 16)
        System.arraycopy(srcAddr, 0, rst, 24, 16)

        writeU16(rst, 40, dstPort)
        writeU16(rst, 42, srcPort)
        writeU32(rst, 44, 0L)
        writeU32(rst, 48, (seq + 1L) and 0xFFFFFFFFL)
        rst[52] = 0x50
        rst[53] = 0x14
        writeU16(rst, 54, 0)
        writeU16(rst, 56, ipv6TcpChecksum(dstAddr, srcAddr, rst, 40, 20))
        writePacket(rst)
    }

    private fun handleTcpPacket(pkt: ByteArray, ihl: Int) {
        if (pkt.size < ihl + 20) return
        val srcIp = readIp(pkt, 12)
        val dstIp = readIp(pkt, 16)
        val srcPort = readU16(pkt, ihl)
        val dstPort = readU16(pkt, ihl + 2)
        val seq = readU32(pkt, ihl + 4)
        val ack = readU32(pkt, ihl + 8)
        val dataOff = ((pkt[ihl + 12].toInt() ushr 4) and 0x0F) * 4
        if (dataOff < 20 || pkt.size < ihl + dataOff) return
        val flags = pkt[ihl + 13].toInt() and 0xFF

        val isSyn = (flags and 0x02) != 0
        val isAck = (flags and 0x10) != 0
        val isFin = (flags and 0x01) != 0
        val isRst = (flags and 0x04) != 0

        val payloadOffset = ihl + dataOff
        val payloadLen = pkt.size - payloadOffset
        val payload = if (payloadLen > 0) pkt.copyOfRange(payloadOffset, pkt.size) else ByteArray(0)

        val key = "$srcIp:$srcPort->$dstIp:$dstPort"

        if (isRst) {
            tcpSessions.remove(key)?.closeQuietly(sendRst = false)
            return
        }

        if (isSyn && !isAck) {
            val existing = tcpSessions[key]
            if (existing != null && existing.clientIsn == seq && !existing.isClosed()) {
                existing.onDuplicateSyn()
                return
            }
            existing?.closeQuietly(sendRst = false)
            val session = TcpSession(key, srcIp, srcPort, dstIp, dstPort, seq)
            tcpSessions[key] = session
            session.connectAsync()
            return
        }

        val session = tcpSessions[key]
        if (session == null) {
            if (!isRst) {
                val rstSeq = if (isAck) ack else 0L
                val rstAck = (seq + payloadLen + (if (isFin) 1 else 0)) and 0xFFFFFFFFL
                writePacket(buildTcpPacket(dstIp, dstPort, srcIp, srcPort, rstSeq, rstAck, 0x14, ByteArray(0)))
            }
            return
        }

        session.onClientSegment(seq, ack, isAck, isFin, payload)
    }

    private inner class TcpSession(
        val key: String,
        val clientIp: Int,
        val clientPort: Int,
        val serverIp: Int,
        val serverPort: Int,
        val clientIsn: Long
    ) {
        private val lock = Any()
        private var clientNextSeq: Long = (clientIsn + 1L) and 0xFFFFFFFFL
        private var serverSeq: Long = (System.nanoTime() and 0x7FFFFFFFL)
        private var serverIsn: Long = serverSeq
        private var serverAcked: Long = serverSeq
        private var established = false
        @Volatile private var closed = false
        private var clientFinReceived = false
        private var upstreamSocket: Socket? = null
        private val outOfOrder = TreeMap<Long, ByteArray>()
        private val outboundQueue = LinkedBlockingQueue<ByteArray>()
        @Volatile var lastActivityMs: Long = System.currentTimeMillis()

        fun isClosed(): Boolean = closed

        fun onDuplicateSyn() {
            synchronized(lock) {
                if (established && !closed) {
                    writePacket(
                        buildTcpPacket(
                            serverIp, serverPort, clientIp, clientPort,
                            serverIsn, (clientIsn + 1L) and 0xFFFFFFFFL,
                            0x12, byteArrayOf(0x02, 0x04, 0x05, 0x50), 65535
                        )
                    )
                }
            }
        }

        fun connectAsync() {
            ioPool.execute {
                try {
                    val dstHost = ipToString(serverIp)
                    val sock = openUpstreamTcpTunnel(profile, dstHost, serverPort)
                    synchronized(lock) {
                        if (closed || !running.get()) {
                            try { sock.close() } catch (_: Exception) {}
                            return@execute
                        }
                        upstreamSocket = sock
                        established = true
                        val synAck = buildTcpPacket(
                            srcIp = serverIp,
                            srcPort = serverPort,
                            dstIp = clientIp,
                            dstPort = clientPort,
                            seq = serverIsn,
                            ack = clientNextSeq,
                            flags = 0x12,
                            payload = byteArrayOf(0x02, 0x04, 0x05, 0x50),
                            window = 65535
                        )
                        serverSeq = (serverIsn + 1L) and 0xFFFFFFFFL
                        serverAcked = serverSeq
                        writePacket(synAck)
                    }
                    ioPool.execute { writeToUpstreamLoop(sock) }
                    readFromUpstreamLoop(sock)
                } catch (_: Exception) {
                    closeQuietly(sendRst = true)
                }
            }
        }

        fun onClientSegment(seq: Long, ack: Long, isAck: Boolean, isFin: Boolean, payload: ByteArray) {
            lastActivityMs = System.currentTimeMillis()
            synchronized(lock) {
                if (closed) return
                if (isAck && seqGreater(ack, serverAcked) && !seqGreater(ack, serverSeq)) {
                    serverAcked = ack
                }

                var sendAckNow = false

                if (payload.isNotEmpty()) {
                    if (seq == clientNextSeq) {
                        outboundQueue.offer(payload)
                        clientNextSeq = (clientNextSeq + payload.size) and 0xFFFFFFFFL

                        while (outOfOrder.isNotEmpty()) {
                            val firstSeq = outOfOrder.firstKey()
                            if (firstSeq == clientNextSeq) {
                                val chunk = outOfOrder.remove(firstSeq)!!
                                outboundQueue.offer(chunk)
                                clientNextSeq = (clientNextSeq + chunk.size) and 0xFFFFFFFFL
                            } else {
                                break
                            }
                        }
                        sendAckNow = true
                    } else if (seqGreater(seq, clientNextSeq)) {
                        if (outOfOrder.size < 48) {
                            outOfOrder[seq] = payload
                        }
                        sendAckNow = true
                    } else {
                        sendAckNow = true
                    }
                }

                if (isFin && !clientFinReceived && seq == clientNextSeq) {
                    clientFinReceived = true
                    clientNextSeq = (clientNextSeq + 1L) and 0xFFFFFFFFL
                    sendAckNow = true
                    outboundQueue.offer(FIN_SENTINEL)
                }

                if (sendAckNow && established) {
                    writePacket(
                        buildTcpPacket(
                            serverIp, serverPort, clientIp, clientPort,
                            serverSeq, clientNextSeq, 0x10, ByteArray(0)
                        )
                    )
                }
            }
        }

        private fun writeToUpstreamLoop(sock: Socket) {
            try {
                val out = sock.getOutputStream()
                while (running.get() && !closed) {
                    val data = outboundQueue.poll(5, TimeUnit.SECONDS) ?: continue
                    if (data === FIN_SENTINEL) {
                        try { sock.shutdownOutput() } catch (_: Exception) {}
                        return
                    }
                    if (data.isEmpty()) continue
                    out.write(data)
                    out.flush()
                    lastActivityMs = System.currentTimeMillis()
                }
            } catch (_: Exception) {
                closeQuietly(sendRst = true)
            }
        }

        private fun readFromUpstreamLoop(sock: Socket) {
            val buf = ByteArray(1340)
            try {
                val inp = sock.getInputStream()
                while (running.get() && !closed) {
                    var waitCount = 0
                    while (!closed && running.get()) {
                        val inFlight = synchronized(lock) { (serverSeq - serverAcked) and 0xFFFFFFFFL }
                        if (inFlight < 49152L || waitCount > 200) break
                        Thread.sleep(5)
                        waitCount++
                    }

                    val n = inp.read(buf)
                    if (n < 0) {
                        synchronized(lock) {
                            if (!closed) {
                                val finPkt = buildTcpPacket(
                                    serverIp, serverPort, clientIp, clientPort,
                                    serverSeq, clientNextSeq, 0x11, ByteArray(0)
                                )
                                serverSeq = (serverSeq + 1L) and 0xFFFFFFFFL
                                writePacket(finPkt)
                            }
                        }
                        closeQuietly(sendRst = false)
                        return
                    }
                    if (n == 0) continue

                    lastActivityMs = System.currentTimeMillis()
                    val chunk = buf.copyOf(n)
                    synchronized(lock) {
                        if (closed) return
                        val pkt = buildTcpPacket(
                            serverIp, serverPort, clientIp, clientPort,
                            serverSeq, clientNextSeq, 0x18, chunk
                        )
                        serverSeq = (serverSeq + n.toLong()) and 0xFFFFFFFFL
                        writePacket(pkt)
                    }
                }
            } catch (_: Exception) {
                closeQuietly(sendRst = true)
            }
        }

        fun closeQuietly(sendRst: Boolean) {
            synchronized(lock) {
                if (closed) return
                closed = true
                if (sendRst && established) {
                    writePacket(
                        buildTcpPacket(
                            serverIp, serverPort, clientIp, clientPort,
                            serverSeq, clientNextSeq, 0x14, ByteArray(0)
                        )
                    )
                }
            }
            outboundQueue.offer(FIN_SENTINEL)
            tcpSessions.remove(key)
            try { upstreamSocket?.close() } catch (_: Exception) {}
        }

        private fun seqGreater(a: Long, b: Long): Boolean {
            return ((a - b).toInt()) > 0
        }
    }

    private fun handleUdpPacket(pkt: ByteArray, ihl: Int) {
        if (pkt.size < ihl + 8) return
        val srcIp = readIp(pkt, 12)
        val dstIp = readIp(pkt, 16)
        val srcPort = readU16(pkt, ihl)
        val dstPort = readU16(pkt, ihl + 2)
        val udpLen = readU16(pkt, ihl + 4)
        val payloadOffset = ihl + 8
        val payloadLen = (udpLen - 8).coerceAtMost(pkt.size - payloadOffset)
        if (payloadLen <= 0) return
        val payload = pkt.copyOfRange(payloadOffset, payloadOffset + payloadLen)

        if (dstPort == 53) {
            ioPool.execute { handleDnsQuery(srcIp, srcPort, dstIp, dstPort, payload) }
            return
        }

        if (profile.protocol == ProxyProtocol.SOCKS5) {
            val key = "$srcIp:$srcPort"
            val relay = udpSessions.computeIfAbsent(key) {
                UdpRelaySession(key, srcIp, srcPort).also { it.startAsync() }
            }
            relay.sendDatagram(dstIp, dstPort, payload)
        } else {
            writePacket(buildIcmpPortUnreachable(dstIp, srcIp, pkt, ihl))
        }
    }

    private fun handleDnsQuery(srcIp: Int, srcPort: Int, dstIp: Int, dstPort: Int, dnsQuery: ByteArray) {
        if (dnsQuery.size < 12) return
        val txId0 = dnsQuery[0]
        val txId1 = dnsQuery[1]
        val cacheKey = Base64.encodeToString(dnsQuery, 2, dnsQuery.size - 2, Base64.NO_WRAP)

        val now = System.currentTimeMillis()
        val cached = dnsCache[cacheKey]
        if (cached != null && cached.expiresAtMs > now && cached.response.size >= 12) {
            val resp = cached.response.copyOf()
            resp[0] = txId0
            resp[1] = txId1
            writePacket(buildUdpPacket(dstIp, dstPort, srcIp, srcPort, resp))
            return
        }

        val resolved = resolveDnsOverHttpsViaProxy(dnsQuery) ?: return
        if (resolved.size >= 12) {
            dnsCache[cacheKey] = DnsCacheEntry(resolved.copyOf(), now + 60_000L)
            resolved[0] = txId0
            resolved[1] = txId1
            writePacket(buildUdpPacket(dstIp, dstPort, srcIp, srcPort, resolved))
        }
    }

    private fun resolveDnsOverHttpsViaProxy(dnsWire: ByteArray): ByteArray? {
        val dohEndpoints = listOf(
            "1.1.1.1" to "1.1.1.1",
            "8.8.8.8" to "dns.google"
        )
        for ((ip, hostHeader) in dohEndpoints) {
            if (!running.get()) return null
            try {
                val raw = openUpstreamTcpTunnel(profile, ip, 443)
                val sslFactory = SSLSocketFactory.getDefault() as SSLSocketFactory
                val ssl = sslFactory.createSocket(raw, hostHeader, 443, true) as SSLSocket
                ssl.soTimeout = 7000
                ssl.startHandshake()
                ssl.use { sock ->
                    val header = buildString {
                        append("POST /dns-query HTTP/1.1\r\n")
                        append("Host: ").append(hostHeader).append("\r\n")
                        append("Content-Type: application/dns-message\r\n")
                        append("Accept: application/dns-message\r\n")
                        append("Content-Length: ").append(dnsWire.size).append("\r\n")
                        append("Connection: close\r\n\r\n")
                    }
                    val out = sock.getOutputStream()
                    out.write(header.toByteArray(StandardCharsets.UTF_8))
                    out.write(dnsWire)
                    out.flush()

                    val full = readAllBytes(sock.getInputStream(), 65535)
                    val sep = findHeaderEnd(full)
                    if (sep > 0 && sep < full.size) {
                        val headStr = String(full, 0, sep, StandardCharsets.UTF_8)
                        if (headStr.lineSequence().firstOrNull()?.contains(" 200") == true) {
                            val rawBody = full.copyOfRange(sep, full.size)
                            val isChunked = headStr.lowercase().contains("transfer-encoding: chunked")
                            return if (isChunked) decodeChunked(rawBody) else rawBody
                        }
                    }
                }
            } catch (_: Exception) {
            }
        }
        return null
    }

    private fun decodeChunked(raw: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        var pos = 0
        while (pos < raw.size) {
            var lineEnd = pos
            while (lineEnd + 1 < raw.size && !(raw[lineEnd] == 13.toByte() && raw[lineEnd + 1] == 10.toByte())) {
                lineEnd++
            }
            val sizeStr = String(raw, pos, lineEnd - pos, StandardCharsets.US_ASCII).substringBefore(';').trim()
            val chunkSize = sizeStr.toIntOrNull(16) ?: break
            pos = lineEnd + 2
            if (chunkSize <= 0 || pos + chunkSize > raw.size) break
            out.write(raw, pos, chunkSize)
            pos += chunkSize + 2
        }
        return out.toByteArray()
    }

    private inner class UdpRelaySession(
        val key: String,
        val clientIp: Int,
        val clientPort: Int
    ) {
        private var ctrlSocket: Socket? = null
        private var udpSocket: DatagramSocket? = null
        private var relayAddr: InetAddress? = null
        private var relayPort: Int = 0
        @Volatile private var ready = false
        @Volatile private var closed = false
        @Volatile var lastActivityMs = System.currentTimeMillis()

        fun startAsync() {
            ioPool.execute {
                try {
                    val tcp = Socket()
                    protectSocket(tcp)
                    tcp.connect(InetSocketAddress(profile.host, profile.port), 8000)
                    tcp.soTimeout = 10000
                    performSocks5AuthOnly(tcp, profile)

                    val out = tcp.getOutputStream()
                    val inp = DataInputStream(BufferedInputStream(tcp.getInputStream()))
                    out.write(byteArrayOf(0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0))
                    out.flush()

                    val ver = inp.readUnsignedByte()
                    val rep = inp.readUnsignedByte()
                    inp.readUnsignedByte()
                    val atyp = inp.readUnsignedByte()
                    if (ver != 0x05 || rep != 0x00) {
                        tcp.close()
                        closeQuietly()
                        return@execute
                    }
                    val bndHost = when (atyp) {
                        0x01 -> {
                            val b = ByteArray(4)
                            inp.readFully(b)
                            InetAddress.getByAddress(b).hostAddress ?: profile.host
                        }
                        0x03 -> {
                            val l = inp.readUnsignedByte()
                            val b = ByteArray(l)
                            inp.readFully(b)
                            String(b, StandardCharsets.UTF_8)
                        }
                        else -> {
                            val b = ByteArray(16)
                            inp.readFully(b)
                            profile.host
                        }
                    }
                    val bndPort = inp.readUnsignedShort()
                    val targetIp = if (bndHost == "0.0.0.0" || bndHost == "::") profile.host else bndHost
                    relayAddr = InetAddress.getByName(targetIp)
                    relayPort = bndPort
                    ctrlSocket = tcp

                    val ds = DatagramSocket()
                    protectDatagram(ds)
                    ds.soTimeout = 30000
                    udpSocket = ds
                    ready = true

                    val rBuf = ByteArray(4096)
                    while (running.get() && !closed) {
                        val dp = DatagramPacket(rBuf, rBuf.size)
                        ds.receive(dp)
                        lastActivityMs = System.currentTimeMillis()
                        unpackSocks5UdpAndWriteTun(dp.data, dp.length)
                    }
                } catch (_: Exception) {
                    closeQuietly()
                }
            }
        }

        fun sendDatagram(dstIp: Int, dstPort: Int, payload: ByteArray) {
            lastActivityMs = System.currentTimeMillis()
            if (!ready || closed) return
            ioPool.execute {
                try {
                    val addr = relayAddr ?: return@execute
                    val ds = udpSocket ?: return@execute
                    val pkt = ByteArray(10 + payload.size)
                    pkt[0] = 0x00; pkt[1] = 0x00; pkt[2] = 0x00; pkt[3] = 0x01
                    writeIp(pkt, 4, dstIp)
                    writeU16(pkt, 8, dstPort)
                    System.arraycopy(payload, 0, pkt, 10, payload.size)
                    ds.send(DatagramPacket(pkt, pkt.size, addr, relayPort))
                } catch (_: Exception) {
                }
            }
        }

        private fun unpackSocks5UdpAndWriteTun(data: ByteArray, len: Int) {
            if (len < 10 || data[2].toInt() != 0) return
            val atyp = data[3].toInt() and 0xFF
            var offset = 4
            val srcIp: Int
            when (atyp) {
                0x01 -> {
                    if (len < 10) return
                    srcIp = readIp(data, 4)
                    offset += 4
                }
                0x03 -> {
                    val dLen = data[4].toInt() and 0xFF
                    if (len < 7 + dLen) return
                    srcIp = 0x01010101
                    offset += 1 + dLen
                }
                else -> return
            }
            val srcPort = readU16(data, offset)
            offset += 2
            if (len <= offset) return
            val body = data.copyOfRange(offset, len)
            writePacket(buildUdpPacket(srcIp, srcPort, clientIp, clientPort, body))
        }

        fun closeQuietly() {
            closed = true
            udpSessions.remove(key)
            try { udpSocket?.close() } catch (_: Exception) {}
            try { ctrlSocket?.close() } catch (_: Exception) {}
        }
    }

    private fun housekeep() {
        val now = System.currentTimeMillis()
        tcpSessions.values.filter { now - it.lastActivityMs > 90_000L }.forEach {
            it.closeQuietly(sendRst = false)
        }
        udpSessions.values.filter { now - it.lastActivityMs > 60_000L }.forEach {
            it.closeQuietly()
        }
        dnsCache.entries.removeIf { it.value.expiresAtMs <= now }
    }

    private fun openUpstreamTcpTunnel(profile: ProxyProfile, targetHost: String, targetPort: Int): Socket {
        val socket = Socket()
        socket.tcpNoDelay = true
        protectSocket(socket)
        socket.connect(InetSocketAddress(profile.host, profile.port), 10000)
        socket.soTimeout = 30000
        try {
            when (profile.protocol) {
                ProxyProtocol.SOCKS5 -> {
                    performSocks5AuthOnly(socket, profile)
                    val out = socket.getOutputStream()
                    val inp = DataInputStream(BufferedInputStream(socket.getInputStream()))
                    val ipBytes = try {
                        InetAddress.getByName(targetHost).address
                    } catch (_: Exception) {
                        null
                    }
                    val req = ByteArrayOutputStream()
                    req.write(0x05); req.write(0x01); req.write(0x00)
                    if (ipBytes != null && ipBytes.size == 4) {
                        req.write(0x01)
                        req.write(ipBytes)
                    } else {
                        val hb = targetHost.toByteArray(StandardCharsets.UTF_8)
                        req.write(0x03); req.write(hb.size); req.write(hb)
                    }
                    req.write((targetPort shr 8) and 0xFF)
                    req.write(targetPort and 0xFF)
                    out.write(req.toByteArray())
                    out.flush()

                    val ver = inp.readUnsignedByte()
                    val rep = inp.readUnsignedByte()
                    inp.readUnsignedByte()
                    val atyp = inp.readUnsignedByte()
                    if (ver != 0x05 || rep != 0x00) {
                        throw IllegalStateException("SOCKS5 connect error $rep")
                    }
                    when (atyp) {
                        0x01 -> inp.readFully(ByteArray(4))
                        0x03 -> inp.readFully(ByteArray(inp.readUnsignedByte()))
                        0x04 -> inp.readFully(ByteArray(16))
                    }
                    inp.readFully(ByteArray(2))
                }
                ProxyProtocol.HTTP -> {
                    val out = socket.getOutputStream()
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

                    val inp = socket.getInputStream()
                    val headBuf = ByteArrayOutputStream()
                    var state = 0
                    while (true) {
                        val b = inp.read()
                        if (b == -1) throw IllegalStateException("Proxy closed connection")
                        headBuf.write(b)
                        state = when (state) {
                            0 -> if (b == 13) 1 else 0
                            1 -> if (b == 10) 2 else if (b == 13) 1 else 0
                            2 -> if (b == 13) 3 else 0
                            3 -> if (b == 10) 4 else 0
                            else -> 0
                        }
                        if (state == 4 || headBuf.size() > 16384) break
                    }
                    val firstLine = headBuf.toString("UTF-8").lineSequence().firstOrNull() ?: ""
                    if (!firstLine.contains(" 200")) {
                        throw IllegalStateException("HTTP CONNECT failed: $firstLine")
                    }
                }
            }
            return socket
        } catch (e: Exception) {
            try { socket.close() } catch (_: Exception) {}
            throw e
        }
    }

    private fun performSocks5AuthOnly(socket: Socket, profile: ProxyProfile) {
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
        if (ver != 0x05) throw IllegalStateException("Invalid SOCKS5")
        if (method == 0x02) {
            val u = profile.username.toByteArray(StandardCharsets.UTF_8)
            val p = profile.password.toByteArray(StandardCharsets.UTF_8)
            val buf = ByteArrayOutputStream()
            buf.write(0x01); buf.write(u.size); buf.write(u); buf.write(p.size); buf.write(p)
            out.write(buf.toByteArray())
            out.flush()
            inp.readUnsignedByte()
            if (inp.readUnsignedByte() != 0x00) throw IllegalStateException("SOCKS5 auth failed")
        } else if (method != 0x00) {
            throw IllegalStateException("Unsupported SOCKS5 auth: $method")
        }
    }

    private fun buildIcmpPortUnreachable(srcIp: Int, dstIp: Int, origPkt: ByteArray, origIhl: Int): ByteArray {
        val copyLen = (origIhl + 8).coerceAtMost(origPkt.size)
        val icmpLen = 8 + copyLen
        val totalLen = 20 + icmpLen
        val pkt = ByteArray(totalLen)

        pkt[0] = 0x45
        writeU16(pkt, 2, totalLen)
        writeU16(pkt, 4, ipIdGen.getAndIncrement() and 0xFFFF)
        pkt[8] = 64
        pkt[9] = 1
        writeIp(pkt, 12, srcIp)
        writeIp(pkt, 16, dstIp)
        writeU16(pkt, 10, ipv4Checksum(pkt, 0, 20))

        pkt[20] = 3
        pkt[21] = 3
        System.arraycopy(origPkt, 0, pkt, 28, copyLen)
        writeU16(pkt, 22, ipv4Checksum(pkt, 20, icmpLen))
        return pkt
    }

    private fun buildTcpPacket(
        srcIp: Int,
        srcPort: Int,
        dstIp: Int,
        dstPort: Int,
        seq: Long,
        ack: Long,
        flags: Int,
        payload: ByteArray,
        window: Int = 65535
    ): ByteArray {
        val optLen = if ((flags and 0x02) != 0 && payload.isNotEmpty()) payload.size else 0
        val dataPayload = if (optLen > 0) ByteArray(0) else payload
        val tcpHeaderLen = 20 + optLen
        val totalLen = 20 + tcpHeaderLen + dataPayload.size
        val pkt = ByteArray(totalLen)

        pkt[0] = 0x45
        writeU16(pkt, 2, totalLen)
        writeU16(pkt, 4, ipIdGen.getAndIncrement() and 0xFFFF)
        writeU16(pkt, 6, 0x4000)
        pkt[8] = 64
        pkt[9] = 6
        writeIp(pkt, 12, srcIp)
        writeIp(pkt, 16, dstIp)
        writeU16(pkt, 10, ipv4Checksum(pkt, 0, 20))

        writeU16(pkt, 20, srcPort)
        writeU16(pkt, 22, dstPort)
        writeU32(pkt, 24, seq)
        writeU32(pkt, 28, ack)
        pkt[32] = (((tcpHeaderLen / 4) shl 4) and 0xF0).toByte()
        pkt[33] = (flags and 0xFF).toByte()
        writeU16(pkt, 34, window)

        if (optLen > 0) {
            System.arraycopy(payload, 0, pkt, 40, optLen)
        }
        if (dataPayload.isNotEmpty()) {
            System.arraycopy(dataPayload, 0, pkt, 20 + tcpHeaderLen, dataPayload.size)
        }
        writeU16(pkt, 36, transportChecksum(srcIp, dstIp, 6, pkt, 20, tcpHeaderLen + dataPayload.size))
        return pkt
    }

    private fun buildUdpPacket(
        srcIp: Int,
        srcPort: Int,
        dstIp: Int,
        dstPort: Int,
        payload: ByteArray
    ): ByteArray {
        val udpLen = 8 + payload.size
        val totalLen = 20 + udpLen
        val pkt = ByteArray(totalLen)

        pkt[0] = 0x45
        writeU16(pkt, 2, totalLen)
        writeU16(pkt, 4, ipIdGen.getAndIncrement() and 0xFFFF)
        pkt[8] = 64
        pkt[9] = 17
        writeIp(pkt, 12, srcIp)
        writeIp(pkt, 16, dstIp)
        writeU16(pkt, 10, ipv4Checksum(pkt, 0, 20))

        writeU16(pkt, 20, srcPort)
        writeU16(pkt, 22, dstPort)
        writeU16(pkt, 24, udpLen)
        System.arraycopy(payload, 0, pkt, 28, payload.size)
        val csum = transportChecksum(srcIp, dstIp, 17, pkt, 20, udpLen)
        writeU16(pkt, 26, if (csum == 0) 0xFFFF else csum)
        return pkt
    }

    private fun ipv4Checksum(buf: ByteArray, offset: Int, len: Int): Int {
        var sum = 0L
        var i = offset
        val end = offset + len
        while (i + 1 < end) {
            sum += ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) {
            sum += (buf[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    private fun transportChecksum(srcIp: Int, dstIp: Int, proto: Int, buf: ByteArray, offset: Int, len: Int): Int {
        var sum = 0L
        sum += ((srcIp ushr 16) and 0xFFFF)
        sum += (srcIp and 0xFFFF)
        sum += ((dstIp ushr 16) and 0xFFFF)
        sum += (dstIp and 0xFFFF)
        sum += (proto and 0xFF)
        sum += (len and 0xFFFF)

        var i = offset
        val end = offset + len
        while (i + 1 < end) {
            sum += ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) {
            sum += (buf[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    private fun ipv6TcpChecksum(srcAddr: ByteArray, dstAddr: ByteArray, buf: ByteArray, offset: Int, len: Int): Int {
        var sum = 0L
        for (i in 0 until 16 step 2) {
            sum += ((srcAddr[i].toInt() and 0xFF) shl 8) or (srcAddr[i + 1].toInt() and 0xFF)
            sum += ((dstAddr[i].toInt() and 0xFF) shl 8) or (dstAddr[i + 1].toInt() and 0xFF)
        }
        sum += len.toLong()
        sum += 6L
        var i = offset
        val end = offset + len
        while (i + 1 < end) {
            sum += ((buf[i].toInt() and 0xFF) shl 8) or (buf[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) {
            sum += (buf[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0L) {
            sum = (sum and 0xFFFFL) + (sum ushr 16)
        }
        return (sum.inv() and 0xFFFFL).toInt()
    }

    private fun readIp(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 24) or
            ((b[off + 1].toInt() and 0xFF) shl 16) or
            ((b[off + 2].toInt() and 0xFF) shl 8) or
            (b[off + 3].toInt() and 0xFF)

    private fun writeIp(b: ByteArray, off: Int, ip: Int) {
        b[off] = ((ip ushr 24) and 0xFF).toByte()
        b[off + 1] = ((ip ushr 16) and 0xFF).toByte()
        b[off + 2] = ((ip ushr 8) and 0xFF).toByte()
        b[off + 3] = (ip and 0xFF).toByte()
    }

    private fun ipToString(ip: Int): String =
        "${(ip ushr 24) and 0xFF}.${(ip ushr 16) and 0xFF}.${(ip ushr 8) and 0xFF}.${ip and 0xFF}"

    private fun readU16(b: ByteArray, off: Int): Int =
        ((b[off].toInt() and 0xFF) shl 8) or (b[off + 1].toInt() and 0xFF)

    private fun writeU16(b: ByteArray, off: Int, v: Int) {
        b[off] = ((v ushr 8) and 0xFF).toByte()
        b[off + 1] = (v and 0xFF).toByte()
    }

    private fun readU32(b: ByteArray, off: Int): Long =
        (((b[off].toLong() and 0xFF) shl 24) or
            ((b[off + 1].toLong() and 0xFF) shl 16) or
            ((b[off + 2].toLong() and 0xFF) shl 8) or
            (b[off + 3].toLong() and 0xFF)) and 0xFFFFFFFFL

    private fun writeU32(b: ByteArray, off: Int, v: Long) {
        b[off] = ((v ushr 24) and 0xFF).toByte()
        b[off + 1] = ((v ushr 16) and 0xFF).toByte()
        b[off + 2] = ((v ushr 8) and 0xFF).toByte()
        b[off + 3] = (v and 0xFF).toByte()
    }

    private fun readAllBytes(inp: InputStream, maxBytes: Int): ByteArray {
        val out = ByteArrayOutputStream()
        val buf = ByteArray(4096)
        while (out.size() < maxBytes) {
            val n = inp.read(buf)
            if (n <= 0) break
            out.write(buf, 0, n)
        }
        return out.toByteArray()
    }

    private fun findHeaderEnd(data: ByteArray): Int {
        for (i in 0 until data.size - 3) {
            if (data[i] == 13.toByte() && data[i + 1] == 10.toByte() &&
                data[i + 2] == 13.toByte() && data[i + 3] == 10.toByte()
            ) {
                return i + 4
            }
        }
        return -1
    }

    companion object {
        private val FIN_SENTINEL = ByteArray(0)
    }
}
