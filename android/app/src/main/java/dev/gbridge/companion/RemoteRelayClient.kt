package dev.gbridge.companion

import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.EOFException
import java.io.OutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.HttpURLConnection
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.URI
import java.net.URL
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.Base64
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.SynchronousQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/**
 * Encrypted storage and renewal for the 90-day Ed25519-bound Remote Device Token (`gbridge-rdt-v1`)
 * issued by `gbridge-platform` after verifying a Google Sign-In `id_token`.
 */
object RemoteRelayTokenStore {
    private const val VAULT_KEY = "remote_device_token_v1"
    private const val RENEW_BEFORE_MS = 30L * 24L * 3600L * 1000L

    data class StoredRemoteToken(
        val token: String,
        val sub: String,
        val expiresAtMs: Long,
    ) {
        fun isValid(
            expectedSub: String?,
            nowMs: Long = System.currentTimeMillis(),
        ): Boolean =
            token.startsWith("gbridge-rdt-v1.") &&
                expectedSub != null &&
                sub == expectedSub &&
                nowMs < expiresAtMs - 60_000L

        fun shouldRenew(nowMs: Long = System.currentTimeMillis()): Boolean = nowMs >= expiresAtMs - RENEW_BEFORE_MS
    }

    fun load(vault: SecretVault): StoredRemoteToken? {
        val raw = vault.getBytes(VAULT_KEY) ?: return null
        return runCatching {
            val obj = JSONObject(String(raw, StandardCharsets.UTF_8))
            val tok = obj.optString("token", "").trim()
            val sub = obj.optString("sub", "").trim()
            val exp = obj.optLong("expiresAtMs", 0L)
            if (tok.isEmpty() || sub.isEmpty() || exp <= 0L) null else StoredRemoteToken(tok, sub, exp)
        }.getOrNull()
    }

    fun save(
        vault: SecretVault,
        entry: StoredRemoteToken,
    ) {
        val obj =
            JSONObject()
                .put("token", entry.token)
                .put("sub", entry.sub)
                .put("expiresAtMs", entry.expiresAtMs)
        vault.putBytes(VAULT_KEY, obj.toString().toByteArray(StandardCharsets.UTF_8))
    }

    fun clear(vault: SecretVault) {
        vault.delete(VAULT_KEY)
    }

    fun hasValidToken(
        vault: SecretVault,
        expectedSub: String?,
    ): Boolean = load(vault)?.isValid(expectedSub) == true

    /**
     * Exchanges a fresh Google OIDC `id_token` (or an existing RDT nearing renewal) for a 90-day
     * `gbridge-rdt-v1` token bound to this phone's `Ed25519` identity and stores it in [SecretVault].
     */
    fun exchangeAndStore(
        controlPlaneUrl: String,
        bearerToken: String,
        deviceId: String,
        ed25519PubHex: String,
        vault: SecretVault,
    ): StoredRemoteToken? {
        val cleanBase = controlPlaneUrl.trim().trimEnd('/')
        if (!cleanBase.startsWith("https://") &&
            !cleanBase.startsWith("http://127.0.0.1:") &&
            !cleanBase.startsWith("http://localhost:")
        ) {
            return null
        }
        return runCatching {
            val url = URL("$cleanBase/api/v1/remote/device-cert")
            val conn = (url.openConnection() as HttpURLConnection)
            conn.requestMethod = "POST"
            conn.connectTimeout = 8_000
            conn.readTimeout = 8_000
            conn.doOutput = true
            conn.setRequestProperty("Authorization", "Bearer ${bearerToken.trim()}")
            conn.setRequestProperty("Content-Type", "application/json")
            val body =
                JSONObject()
                    .put("deviceId", deviceId.lowercase())
                    .put("ed25519PubHex", ed25519PubHex.lowercase())
                    .put("role", "phone")
                    .toString()
                    .toByteArray(StandardCharsets.UTF_8)
            conn.outputStream.use { it.write(body) }
            try {
                if (conn.responseCode !in 200..299) return@runCatching null
                val text = conn.inputStream.bufferedReader(StandardCharsets.UTF_8).use { it.readText() }
                val json = JSONObject(text)
                val rdt = json.optString("remoteDeviceToken", "").trim()
                val sub = json.optString("sub", "").trim()
                val exp = json.optLong("expiresAt", 0L)
                if (!rdt.startsWith("gbridge-rdt-v1.") || sub.isEmpty() || exp <= 0L) {
                    return@runCatching null
                }
                val entry = StoredRemoteToken(rdt, sub, exp)
                save(vault, entry)
                entry
            } finally {
                conn.disconnect()
            }
        }.getOrNull()
    }
}

/**
 * Pure-JVM RFC 5389 STUN Binding Request client discovering this phone's public reflexive `ip:port`
 * for Tier-2 Direct P2P signaling without any external dependencies.
 */
object StunEndpointProbe {
    private const val MAGIC_COOKIE: Int = 0x2112A442
    private val STUN_SERVERS =
        listOf(
            "stun.l.google.com" to 19302,
            "stun1.l.google.com" to 19302,
        )

    fun probePublicEndpoint(timeoutMs: Int = 1_200): String? {
        val rng = SecureRandom()
        val txId = ByteArray(12).also { rng.nextBytes(it) }
        val req = ByteArray(20)
        req[0] = 0x00
        req[1] = 0x01 // Binding Request
        req[2] = 0x00
        req[3] = 0x00
        ByteBuffer.wrap(req, 4, 4).putInt(MAGIC_COOKIE)
        System.arraycopy(txId, 0, req, 8, 12)

        return runCatching {
            DatagramSocket().use { sock ->
                sock.soTimeout = timeoutMs
                for ((host, port) in STUN_SERVERS) {
                    val addr =
                        runCatching {
                            InetAddress.getAllByName(host).firstOrNull { it is Inet4Address }
                        }.getOrNull() ?: continue
                    runCatching {
                        sock.send(DatagramPacket(req, req.size, addr, port))
                        val resp = ByteArray(512)
                        val pkt = DatagramPacket(resp, resp.size)
                        sock.receive(pkt)
                        parseBindingResponse(resp.copyOf(pkt.length), txId)
                    }.getOrNull()?.let { return@use it }
                }
                null
            }
        }.getOrNull()
    }

    internal fun parseBindingResponse(
        pkt: ByteArray,
        expectedTxId: ByteArray,
    ): String? {
        if (pkt.size < 20 || expectedTxId.size != 12) return null
        val msgType = ((pkt[0].toInt() and 0xFF) shl 8) or (pkt[1].toInt() and 0xFF)
        val msgLen = ((pkt[2].toInt() and 0xFF) shl 8) or (pkt[3].toInt() and 0xFF)
        val cookie = ByteBuffer.wrap(pkt, 4, 4).int
        if (msgType != 0x0101 || cookie != MAGIC_COOKIE) return null
        for (i in 0 until 12) {
            if (pkt[8 + i] != expectedTxId[i]) return null
        }

        val end = minOf(20 + msgLen, pkt.size)
        var off = 20
        val cookieBytes = ByteBuffer.allocate(4).putInt(MAGIC_COOKIE).array()
        val cookieHigh16 = (MAGIC_COOKIE ushr 16) and 0xFFFF

        while (off + 4 <= end) {
            val attrType = ((pkt[off].toInt() and 0xFF) shl 8) or (pkt[off + 1].toInt() and 0xFF)
            val attrLen = ((pkt[off + 2].toInt() and 0xFF) shl 8) or (pkt[off + 3].toInt() and 0xFF)
            off += 4
            if (off + attrLen > end) break
            if (attrType == 0x0020 && attrLen >= 8 && (pkt[off + 1].toInt() and 0xFF) == 0x01) {
                val rawPort = ((pkt[off + 2].toInt() and 0xFF) shl 8) or (pkt[off + 3].toInt() and 0xFF)
                val port = rawPort xor cookieHigh16
                val ip =
                    "${(pkt[off + 4].toInt() xor cookieBytes[0].toInt()) and 0xFF}." +
                        "${(pkt[off + 5].toInt() xor cookieBytes[1].toInt()) and 0xFF}." +
                        "${(pkt[off + 6].toInt() xor cookieBytes[2].toInt()) and 0xFF}." +
                        "${(pkt[off + 7].toInt() xor cookieBytes[3].toInt()) and 0xFF}"
                return "$ip:$port"
            }
            if (attrType == 0x0001 && attrLen >= 8 && (pkt[off + 1].toInt() and 0xFF) == 0x01) {
                val port = ((pkt[off + 2].toInt() and 0xFF) shl 8) or (pkt[off + 3].toInt() and 0xFF)
                val ip =
                    "${pkt[off + 4].toInt() and 0xFF}." +
                        "${pkt[off + 5].toInt() and 0xFF}." +
                        "${pkt[off + 6].toInt() and 0xFF}." +
                        "${pkt[off + 7].toInt() and 0xFF}"
                return "$ip:$port"
            }
            off += (attrLen + 3) and 3.inv()
        }
        return null
    }
}

/**
 * Minimal, ProGuard-safe RFC 6455 TLS WebSocket client over JDK `SSLSocket` / loopback `Socket`.
 * Requires zero external Gradle libraries and supports binary frames up to 20 MB + Ping/Pong.
 */
internal class RelayWebSocketClient private constructor(
    private val socket: Socket,
    private val input: DataInputStream,
    private val output: OutputStream,
) {
    private val writeLock = Any()
    private val rng = SecureRandom()
    private val closed = AtomicBoolean(false)

    fun sendBinary(payload: ByteArray) {
        sendFrame(opcode = 0x02, payload = payload)
    }

    fun sendPong(payload: ByteArray) {
        sendFrame(opcode = 0x0A, payload = payload)
    }

    private fun sendFrame(
        opcode: Int,
        payload: ByteArray,
    ) {
        if (closed.get()) return
        val len = payload.size
        val mask = ByteArray(4).also { rng.nextBytes(it) }
        val header = ByteArrayOutputStream(14)
        header.write(0x80 or (opcode and 0x0F))
        when {
            len < 126 -> header.write(0x80 or len)
            len <= 65_535 -> {
                header.write(0x80 or 126)
                header.write((len ushr 8) and 0xFF)
                header.write(len and 0xFF)
            }
            else -> {
                header.write(0x80 or 127)
                val lenBytes = ByteBuffer.allocate(8).putLong(len.toLong()).array()
                header.write(lenBytes)
            }
        }
        header.write(mask)
        val masked = ByteArray(len)
        for (i in 0 until len) {
            masked[i] = (payload[i].toInt() xor mask[i and 3].toInt()).toByte()
        }
        synchronized(writeLock) {
            if (closed.get()) return
            output.write(header.toByteArray())
            output.write(masked)
            output.flush()
        }
    }

    fun readLoop(
        onBinary: (ByteArray) -> Unit,
        onText: (String) -> Unit,
    ) {
        val assembled = ByteArrayOutputStream()
        var currentKind = -1

        while (!closed.get() && !socket.isClosed) {
            val b0 =
                try {
                    input.readUnsignedByte()
                } catch (_: EOFException) {
                    break
                } catch (_: Exception) {
                    break
                }
            val b1 =
                try {
                    input.readUnsignedByte()
                } catch (_: Exception) {
                    break
                }
            val fin = (b0 and 0x80) != 0
            val opcode = b0 and 0x0F
            val masked = (b1 and 0x80) != 0
            val lenIndicator = b1 and 0x7F
            val payloadLenLong =
                when (lenIndicator) {
                    in 0..125 -> lenIndicator.toLong()
                    126 -> input.readUnsignedShort().toLong()
                    127 -> input.readLong()
                    else -> break
                }
            if (payloadLenLong < 0L || payloadLenLong > MAX_WS_PAYLOAD_BYTES.toLong()) break
            val payloadLen = payloadLenLong.toInt()
            val maskKey =
                if (masked) {
                    ByteArray(4).also { input.readFully(it) }
                } else {
                    null
                }
            val chunk = ByteArray(payloadLen)
            if (payloadLen > 0) {
                input.readFully(chunk)
            }
            if (maskKey != null) {
                for (i in 0 until payloadLen) {
                    chunk[i] = (chunk[i].toInt() xor maskKey[i and 3].toInt()).toByte()
                }
            }

            when (opcode) {
                0x09 -> runCatching { sendPong(chunk) }
                0x0A -> Unit
                0x08 -> break
                0x01, 0x02 -> {
                    if (fin) {
                        if (opcode == 0x02) {
                            onBinary(chunk)
                        } else {
                            onText(String(chunk, StandardCharsets.UTF_8))
                        }
                    } else {
                        assembled.reset()
                        assembled.write(chunk)
                        currentKind = opcode
                    }
                }
                0x00 -> {
                    if (currentKind != -1) {
                        if (assembled.size() + chunk.size > MAX_WS_PAYLOAD_BYTES) break
                        assembled.write(chunk)
                        if (fin) {
                            val full = assembled.toByteArray()
                            val kind = currentKind
                            assembled.reset()
                            currentKind = -1
                            if (kind == 0x02) {
                                onBinary(full)
                            } else {
                                onText(String(full, StandardCharsets.UTF_8))
                            }
                        }
                    }
                }
            }
        }
    }

    fun close() {
        if (closed.compareAndSet(false, true)) {
            runCatching { socket.close() }
        }
    }

    companion object {
        private const val WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
        private const val MAX_WS_PAYLOAD_BYTES = LanBridgeCrypto.MAX_FRAME_BYTES + 16

        fun connect(
            wsUrl: String,
            bearerToken: String,
            connectTimeoutMs: Int = 10_000,
        ): RelayWebSocketClient {
            val uri = URI(wsUrl)
            val scheme = uri.scheme?.lowercase() ?: throw IllegalArgumentException("Missing scheme")
            val useTls =
                when (scheme) {
                    "wss", "https" -> true
                    "ws", "http" -> {
                        val host = uri.host?.lowercase().orEmpty()
                        require(host == "127.0.0.1" || host == "localhost") {
                            "Plaintext ws:// only allowed on localhost"
                        }
                        false
                    }
                    else -> throw IllegalArgumentException("Unsupported scheme: $scheme")
                }
            val host = uri.host ?: throw IllegalArgumentException("Missing host")
            val port =
                if (uri.port > 0) {
                    uri.port
                } else if (useTls) {
                    443
                } else {
                    80
                }
            val pathWithQuery =
                buildString {
                    append(uri.rawPath?.takeIf { it.isNotEmpty() } ?: "/")
                    if (!uri.rawQuery.isNullOrEmpty()) {
                        append('?')
                        append(uri.rawQuery)
                    }
                }

            val rawSocket = Socket()
            rawSocket.connect(InetSocketAddress(host, port), connectTimeoutMs)
            rawSocket.tcpNoDelay = true
            rawSocket.soTimeout = 60_000

            val sock: Socket =
                if (useTls) {
                    val ssl =
                        (SSLSocketFactory.getDefault() as SSLSocketFactory)
                            .createSocket(rawSocket, host, port, true) as SSLSocket
                    ssl.soTimeout = 60_000
                    ssl.startHandshake()
                    ssl
                } else {
                    rawSocket
                }

            val nonce = ByteArray(16).also { SecureRandom().nextBytes(it) }
            val wsKey = Base64.getEncoder().encodeToString(nonce)
            val hostHeader = if ((useTls && port == 443) || (!useTls && port == 80)) host else "$host:$port"
            val req =
                "GET $pathWithQuery HTTP/1.1\r\n" +
                    "Host: $hostHeader\r\n" +
                    "Upgrade: websocket\r\n" +
                    "Connection: Upgrade\r\n" +
                    "Sec-WebSocket-Key: $wsKey\r\n" +
                    "Sec-WebSocket-Version: 13\r\n" +
                    "Authorization: Bearer ${bearerToken.trim()}\r\n" +
                    "\r\n"

            val out = sock.getOutputStream()
            out.write(req.toByteArray(StandardCharsets.US_ASCII))
            out.flush()

            val bufferedIn = BufferedInputStream(sock.getInputStream(), 32 * 1024)
            val headerBytes = ByteArrayOutputStream(512)
            var matched = 0
            val crlf2 = byteArrayOf('\r'.code.toByte(), '\n'.code.toByte(), '\r'.code.toByte(), '\n'.code.toByte())
            while (headerBytes.size() < 8192) {
                val next = bufferedIn.read()
                if (next < 0) {
                    runCatching { sock.close() }
                    throw EOFException("Unexpected EOF during WS handshake")
                }
                headerBytes.write(next)
                matched =
                    if (next.toByte() == crlf2[matched]) {
                        matched + 1
                    } else if (next.toByte() == crlf2[0]) {
                        1
                    } else {
                        0
                    }
                if (matched == 4) break
            }
            val headerText = String(headerBytes.toByteArray(), StandardCharsets.US_ASCII)
            val lines = headerText.split("\r\n")
            val statusLine = lines.firstOrNull().orEmpty()
            if (!statusLine.contains(" 101 ")) {
                runCatching { sock.close() }
                throw IllegalStateException("Relay upgrade failed: $statusLine")
            }

            val expectedAccept =
                Base64.getEncoder().encodeToString(
                    MessageDigest
                        .getInstance("SHA-1")
                        .digest((wsKey + WS_GUID).toByteArray(StandardCharsets.US_ASCII)),
                )
            val acceptOk =
                lines.any { line ->
                    val idx = line.indexOf(':')
                    idx > 0 &&
                        line.substring(0, idx).trim().equals("Sec-WebSocket-Accept", ignoreCase = true) &&
                        line.substring(idx + 1).trim() == expectedAccept
                }
            if (!acceptOk) {
                runCatching { sock.close() }
                throw IllegalStateException("Invalid Sec-WebSocket-Accept from relay")
            }

            return RelayWebSocketClient(sock, DataInputStream(bufferedIn), out)
        }
    }
}

/**
 * Persistent background Zero-Knowledge Remote Relay client for Android (`gbridge v7.0.0`).
 *
 * Maintains a lightweight authenticated signaling + binary pipe connection to `gbridge-platform`
 * whenever the user is signed in with Google and holds a valid `gbridge-rdt-v1` token.
 * Every incoming desktop channel is dispatched to its own [LanBridgeDispatcher.ConnectionSession]
 * (`Ed25519 + X25519 + HKDF-SHA256 + AES-256-GCM`), so all app streaming (60 Hz), Pixel Drive VFS,
 * clipboard sync, and screenshot sync work identically across 5G / remote Wi-Fi with zero
 * plaintext ever visible to the relay server.
 */
class RemoteRelayClient(
    private val dispatcher: LanBridgeDispatcher,
    private val vault: SecretVault,
    private val controlPlaneUrlProvider: () -> String?,
    private val modelNameProvider: () -> String,
    private val localLanIpProvider: () -> String,
    private val tcpPort: Int = LanBridgeRuntime.TCP_RPC_PORT,
) {
    private val running = AtomicBoolean(false)
    private val connected = AtomicBoolean(false)
    private val activeWs = AtomicReference<RelayWebSocketClient?>(null)
    private val channels = ConcurrentHashMap<Int, LanBridgeConnectionSession>()
    private val channelExecutors =
        ThreadPoolExecutor(
            2,
            16,
            45L,
            TimeUnit.SECONDS,
            SynchronousQueue(),
        ) { r -> Thread(r, "gbridge-remote-ch").apply { isDaemon = true } }
    private val scheduler: ScheduledExecutorService =
        Executors.newSingleThreadScheduledExecutor { r ->
            Thread(r, "gbridge-remote-hb").apply { isDaemon = true }
        }
    private val wakeLockObj = Object()

    @Volatile
    private var loopThread: Thread? = null

    fun isConnected(): Boolean = connected.get()

    fun start() {
        if (!running.compareAndSet(false, true)) return
        val t =
            Thread({ runLoop() }, "gbridge-remote-relay").apply {
                isDaemon = true
            }
        loopThread = t
        t.start()
    }

    fun notifyCredentialsUpdated() {
        synchronized(wakeLockObj) {
            wakeLockObj.notifyAll()
        }
        // If signed out, immediately close any open relay socket & channels
        val sub = dispatcher.googleAccountSub()
        if (sub == null || !RemoteRelayTokenStore.hasValidToken(vault, sub)) {
            disconnectCurrentSession()
        }
    }

    fun disconnectCurrentSession() {
        connected.set(false)
        activeWs.getAndSet(null)?.close()
        closeAllChannels()
    }

    fun stop() {
        running.set(false)
        disconnectCurrentSession()
        synchronized(wakeLockObj) {
            wakeLockObj.notifyAll()
        }
        runCatching { scheduler.shutdownNow() }
        runCatching { channelExecutors.shutdownNow() }
    }

    private fun closeAllChannels() {
        val keys = channels.keys.toList()
        for (chId in keys) {
            channels.remove(chId)?.close()
        }
    }

    private fun runLoop() {
        var backoffMs = 2_000L
        while (running.get()) {
            val baseUrl = controlPlaneUrlProvider()?.trim()?.trimEnd('/')
            val sub = dispatcher.googleAccountSub()
            val stored = if (sub != null) RemoteRelayTokenStore.load(vault) else null
            if (baseUrl.isNullOrEmpty() || sub == null || stored == null || !stored.isValid(sub)) {
                connected.set(false)
                sleepInterruptibly(8_000L)
                continue
            }

            // Silently renew 90-day RDT when < 30 days remain
            val activeToken =
                if (stored.shouldRenew()) {
                    RemoteRelayTokenStore.exchangeAndStore(
                        controlPlaneUrl = baseUrl,
                        bearerToken = stored.token,
                        deviceId = dispatcher.phoneDeviceId,
                        ed25519PubHex = dispatcher.phonePublicKeyHex,
                        vault = vault,
                    ) ?: stored
                } else {
                    stored
                }

            var hbTask: ScheduledFuture<*>? = null
            try {
                val stunEp = StunEndpointProbe.probePublicEndpoint(1_200)
                registerPresence(baseUrl, activeToken.token, stunEp)

                val wsBase =
                    when {
                        baseUrl.startsWith("https://") -> "wss://${baseUrl.removePrefix("https://")}"
                        baseUrl.startsWith("http://") -> "ws://${baseUrl.removePrefix("http://")}"
                        else -> baseUrl
                    }
                val wsUrl = "$wsBase/api/v1/remote/relay?role=phone&device_id=${dispatcher.phoneDeviceId.lowercase()}"
                val ws = RelayWebSocketClient.connect(wsUrl, activeToken.token, connectTimeoutMs = 10_000)
                activeWs.set(ws)
                connected.set(true)
                backoffMs = 2_000L

                hbTask =
                    scheduler.scheduleWithFixedDelay(
                        {
                            if (running.get() && connected.get()) {
                                val nextStun = StunEndpointProbe.probePublicEndpoint(900) ?: stunEp
                                runCatching { registerPresence(baseUrl, activeToken.token, nextStun) }
                            }
                        },
                        25L,
                        25L,
                        TimeUnit.SECONDS,
                    )

                ws.readLoop(
                    onBinary = { raw -> handleIncomingRelayBinary(ws, raw) },
                    onText = { text -> handleIncomingRelayControl(text) },
                )
            } catch (_: Exception) {
                // Network change (Wi-Fi <-> 5G) or server restart — reconnect cleanly with backoff
            } finally {
                hbTask?.cancel(false)
                disconnectCurrentSession()
            }

            if (running.get()) {
                sleepInterruptibly(backoffMs)
                backoffMs = minOf(backoffMs * 2L, 30_000L)
            }
        }
    }

    private fun registerPresence(
        baseUrl: String,
        bearerToken: String,
        stunEndpoint: String?,
    ) {
        val url = URL("$baseUrl/api/v1/remote/register")
        val conn = (url.openConnection() as HttpURLConnection)
        conn.requestMethod = "POST"
        conn.connectTimeout = 6_000
        conn.readTimeout = 6_000
        conn.doOutput = true
        conn.setRequestProperty("Authorization", "Bearer $bearerToken")
        conn.setRequestProperty("Content-Type", "application/json")
        val body =
            JSONObject()
                .put("deviceId", dispatcher.phoneDeviceId.lowercase())
                .put("role", "phone")
                .put("modelName", modelNameProvider())
                .put("ed25519PubHex", dispatcher.phonePublicKeyHex.lowercase())
                .put("enrollX25519PubHex", dispatcher.enrollX25519PublicKeyHex.lowercase())
                .put("localLanIp", localLanIpProvider())
                .put("tcpPort", tcpPort)
        if (!stunEndpoint.isNullOrBlank()) {
            body.put("stunEndpoint", stunEndpoint)
        }
        conn.outputStream.use { it.write(body.toString().toByteArray(StandardCharsets.UTF_8)) }
        try {
            val code = conn.responseCode
            if (code == 401 || code == 403) {
                // Token revoked or rejected — clear cached RDT so UI prompts a clean refresh
                RemoteRelayTokenStore.clear(vault)
            }
        } finally {
            conn.disconnect()
        }
    }

    private fun handleIncomingRelayBinary(
        ws: RelayWebSocketClient,
        raw: ByteArray,
    ) {
        if (raw.size < 5) return
        val channelId = ByteBuffer.wrap(raw, 0, 4).int
        val reqFrame = raw.copyOfRange(4, raw.size)
        val session = channels.computeIfAbsent(channelId) { dispatcher.newConnectionSession() }
        val maxAllowed =
            if (session.isAuthenticated()) {
                LanBridgeCrypto.MAX_FRAME_BYTES
            } else {
                LanBridgeCrypto.MAX_PRE_AUTH_FRAME_BYTES
            }
        if (reqFrame.size > maxAllowed) {
            channels.remove(channelId)?.close()
            return
        }

        val submitted =
            runCatching {
                channelExecutors.execute {
                    val respBytes =
                        runCatching { session.handleFrame(reqFrame) }
                            .getOrElse { byteArrayOf(LanBridgeCrypto.FRAME_AUTH_ERR) }
                    val out = ByteArray(4 + respBytes.size)
                    ByteBuffer.wrap(out, 0, 4).putInt(channelId)
                    System.arraycopy(respBytes, 0, out, 4, respBytes.size)
                    runCatching { ws.sendBinary(out) }
                }
            }.isSuccess
        if (!submitted) {
            val errOut = ByteArray(5)
            ByteBuffer.wrap(errOut, 0, 4).putInt(channelId)
            errOut[4] = LanBridgeCrypto.FRAME_AUTH_ERR
            runCatching { ws.sendBinary(errOut) }
        }
    }

    private fun handleIncomingRelayControl(text: String) {
        val obj = runCatching { JSONObject(text) }.getOrNull() ?: return
        when (obj.optString("type", "")) {
            "channel_closed" -> {
                val chId = obj.optInt("channelId", -1)
                if (chId > 0) {
                    channels.remove(chId)?.close()
                }
            }
            "p2p_punch" -> {
                val ep = obj.optString("desktopStunEndpoint", "").trim()
                val idx = ep.lastIndexOf(':')
                if (idx > 0) {
                    val host = ep.substring(0, idx)
                    val port = ep.substring(idx + 1).toIntOrNull()
                    if (port != null && port in 1..65535) {
                        runCatching {
                            channelExecutors.execute {
                                runCatching {
                                    DatagramSocket().use { sock ->
                                        val addr = InetAddress.getByName(host)
                                        val punch = "GBRIDGE_P2P_PUNCH_V1".toByteArray(StandardCharsets.US_ASCII)
                                        repeat(3) {
                                            sock.send(DatagramPacket(punch, punch.size, addr, port))
                                            Thread.sleep(60L)
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    private fun sleepInterruptibly(ms: Long) {
        synchronized(wakeLockObj) {
            runCatching { wakeLockObj.wait(ms) }
        }
    }
}
