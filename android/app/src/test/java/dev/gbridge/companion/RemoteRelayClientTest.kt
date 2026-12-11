package dev.gbridge.companion

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.DataInputStream
import java.net.ServerSocket
import java.nio.ByteBuffer
import java.nio.charset.StandardCharsets
import java.security.MessageDigest
import java.util.Base64
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

class RemoteRelayClientTest {
    @Test
    fun stunXorMappedAddressParsesCorrectly() {
        val txId = ByteArray(12) { 7 }
        val pkt = ByteArray(32)
        pkt[0] = 0x01
        pkt[1] = 0x01
        pkt[2] = 0x00
        pkt[3] = 0x0C
        ByteBuffer.wrap(pkt, 4, 4).putInt(0x2112A442)
        System.arraycopy(txId, 0, pkt, 8, 12)
        // XOR-MAPPED-ADDRESS (0x0020)
        pkt[20] = 0x00
        pkt[21] = 0x20
        pkt[22] = 0x00
        pkt[23] = 0x08
        pkt[25] = 0x01
        val xport = 51820 xor 0x2112
        pkt[26] = ((xport ushr 8) and 0xFF).toByte()
        pkt[27] = (xport and 0xFF).toByte()
        val cookie = byteArrayOf(0x21, 0x12, 0xA4.toByte(), 0x42)
        val ip = byteArrayOf(203.toByte(), 0, 113, 42)
        for (i in 0 until 4) {
            pkt[28 + i] = (ip[i].toInt() xor cookie[i].toInt()).toByte()
        }
        assertEquals("203.0.113.42:51820", StunEndpointProbe.parseBindingResponse(pkt, txId))
    }

    @Test
    fun remoteTokenStoreEnforcesSubAndExpiry() {
        val vault = InMemorySecretVault()
        val future = System.currentTimeMillis() + 86_400_000L
        RemoteRelayTokenStore.save(
            vault,
            RemoteRelayTokenStore.StoredRemoteToken(
                token = "gbridge-rdt-v1.payload.sig",
                sub = "sub-123",
                expiresAtMs = future,
            ),
        )
        assertTrue(RemoteRelayTokenStore.hasValidToken(vault, "sub-123"))
        assertFalse(RemoteRelayTokenStore.hasValidToken(vault, "sub-999"))
        RemoteRelayTokenStore.clear(vault)
        assertFalse(RemoteRelayTokenStore.hasValidToken(vault, "sub-123"))
    }

    @Test
    fun relayWebSocketClientCompletesHandshakeAndBinaryRoundTrip() {
        val server = ServerSocket(0)
        val port = server.localPort
        val receivedLatch = CountDownLatch(1)
        var gotFromClient: ByteArray? = null

        val srvThread =
            Thread {
                server.accept().use { sock ->
                    val input = DataInputStream(sock.getInputStream())
                    val out = sock.getOutputStream()
                    val reqLines = mutableListOf<String>()
                    while (true) {
                        val line = readHttpLine(input)
                        if (line.isEmpty()) break
                        reqLines.add(line)
                    }
                    val key =
                        reqLines
                            .first { it.lowercase().startsWith("sec-websocket-key:") }
                            .substringAfter(':')
                            .trim()
                    val accept =
                        Base64.getEncoder().encodeToString(
                            MessageDigest
                                .getInstance("SHA-1")
                                .digest((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").toByteArray(StandardCharsets.US_ASCII)),
                        )
                    val resp =
                        "HTTP/1.1 101 Switching Protocols\r\n" +
                            "Upgrade: websocket\r\n" +
                            "Connection: Upgrade\r\n" +
                            "Sec-WebSocket-Accept: $accept\r\n\r\n"
                    out.write(resp.toByteArray(StandardCharsets.US_ASCII))
                    out.flush()

                    // Send a binary frame from server -> client
                    val msg = byteArrayOf(0, 0, 0, 1, 0x25, 0x42)
                    out.write(byteArrayOf(0x82.toByte(), msg.size.toByte()))
                    out.write(msg)
                    out.flush()

                    // Read masked binary reply from client -> server
                    val b0 = input.readUnsignedByte()
                    val b1 = input.readUnsignedByte()
                    assertEquals(0x82, b0)
                    val len = b1 and 0x7F
                    val mask = ByteArray(4).also { input.readFully(it) }
                    val payload = ByteArray(len).also { input.readFully(it) }
                    for (i in payload.indices) {
                        payload[i] = (payload[i].toInt() xor mask[i and 3].toInt()).toByte()
                    }
                    gotFromClient = payload
                    receivedLatch.countDown()
                }
            }
        srvThread.start()

        val ws =
            RelayWebSocketClient.connect(
                wsUrl = "ws://127.0.0.1:$port/api/v1/remote/relay?role=phone&device_id=a1b2c3d4e5f60708",
                bearerToken = "gbridge-rdt-v1.test.token",
            )
        val echoReply = byteArrayOf(0, 0, 0, 1, 0x25, 0x7F)
        val clientLoop =
            Thread {
                ws.readLoop(
                    onBinary = { incoming ->
                        assertEquals(6, incoming.size)
                        ws.sendBinary(echoReply)
                        ws.close()
                    },
                    onText = {},
                )
            }
        clientLoop.start()

        assertTrue(receivedLatch.await(5, TimeUnit.SECONDS))
        assertNotNull(gotFromClient)
        assertEquals(echoReply.toList(), gotFromClient!!.toList())
        ws.close()
        server.close()
    }

    private fun readHttpLine(input: DataInputStream): String {
        val sb = StringBuilder()
        while (true) {
            val c = input.readUnsignedByte()
            if (c == '\r'.code) {
                input.readUnsignedByte() // \n
                return sb.toString()
            }
            sb.append(c.toChar())
        }
    }
}
