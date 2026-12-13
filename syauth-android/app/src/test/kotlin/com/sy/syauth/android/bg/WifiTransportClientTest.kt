package com.sy.syauth.android.bg

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicReference
import kotlin.concurrent.thread

class WifiTransportClientTest {

    @Test
    fun parseHostPortHandlesIpv4HostAndIpv6() {
        assertEquals("192.168.0.5" to DEFAULT_WIFI_PORT, WifiProtocol.parseHostPort("192.168.0.5"))
        assertEquals("192.168.0.5" to 50000, WifiProtocol.parseHostPort("192.168.0.5:50000"))
        assertEquals("::1" to 47291, WifiProtocol.parseHostPort("[::1]"))
        assertEquals("::1" to 12345, WifiProtocol.parseHostPort("[::1]:12345"))
        assertNull(WifiProtocol.parseHostPort(""))
        assertNull(WifiProtocol.parseHostPort("192.168.0.5:99999"))
    }

    @Test
    fun handshakePamAndVaultRoundTrip() {
        val bondKey = ByteArray(32) { (it + 1).toByte() }
        val peerId = "0123456789abcdef"
        val challengeExpected = "challenge-frame-bytes".toByteArray()
        val responseExpected = "signed-response-bytes".toByteArray()
        val vaultOutExpected = ByteArray(40) { 0x5A.toByte() }
        val vaultInExpected = ByteArray(36) { 0x3C.toByte() }

        val serverSocket = ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"))
        val port = serverSocket.localPort
        val serverDone = CountDownLatch(1)
        val serverError = AtomicReference<Throwable?>(null)
        val receivedPamResp = AtomicReference<ByteArray?>(null)
        val receivedVaultResp = AtomicReference<ByteArray?>(null)

        val serverThread = thread(start = true) {
            try {
                serverSocket.use { ss ->
                    ss.soTimeout = 5_000
                    ss.accept().use { sock ->
                        sock.soTimeout = 5_000
                        val input = DataInputStream(BufferedInputStream(sock.getInputStream()))
                        val output = DataOutputStream(BufferedOutputStream(sock.getOutputStream()))

                        val serverNonce = ByteArray(32) { 0x7E.toByte() }
                        output.writeByte(WifiProtocol.MSG_SERVER_HELLO)
                        output.writeShort(serverNonce.size)
                        output.write(serverNonce)
                        output.flush()

                        val authType = input.readUnsignedByte()
                        assertEquals(WifiProtocol.MSG_CLIENT_AUTH, authType)
                        val authLen = input.readUnsignedShort()
                        val authPayload = ByteArray(authLen)
                        input.readFully(authPayload)

                        val clientNonce = authPayload.copyOfRange(0, 32)
                        val pidLen = authPayload[32].toInt() and 0xFF
                        val pid = String(authPayload.copyOfRange(33, 33 + pidLen), Charsets.UTF_8)
                        assertEquals(peerId, pid)
                        val clientTag = authPayload.copyOfRange(33 + pidLen, authLen)
                        val expectedClientTag = WifiProtocol.hmacSha256(
                            bondKey,
                            WifiProtocol.CLIENT_AUTH_DOMAIN,
                            serverNonce,
                            clientNonce,
                            pid.toByteArray(Charsets.UTF_8),
                        )
                        assertTrue(WifiProtocol.constantTimeEquals(expectedClientTag, clientTag))

                        val serverTag = WifiProtocol.hmacSha256(
                            bondKey,
                            WifiProtocol.SERVER_AUTH_DOMAIN,
                            serverNonce,
                            clientNonce,
                            pid.toByteArray(Charsets.UTF_8),
                        )
                        val serverAuth = ByteArray(33)
                        System.arraycopy(serverTag, 0, serverAuth, 0, 32)
                        serverAuth[32] = 1
                        output.writeByte(WifiProtocol.MSG_SERVER_AUTH)
                        output.writeShort(serverAuth.size)
                        output.write(serverAuth)
                        output.flush()

                        // Send PAM challenge
                        output.writeByte(WifiProtocol.MSG_PAM_CHALLENGE)
                        output.writeShort(challengeExpected.size)
                        output.write(challengeExpected)
                        output.flush()

                        val respType = input.readUnsignedByte()
                        assertEquals(WifiProtocol.MSG_PAM_RESPONSE, respType)
                        val respLen = input.readUnsignedShort()
                        val respBytes = ByteArray(respLen)
                        input.readFully(respBytes)
                        receivedPamResp.set(respBytes)

                        // Send Vault packet
                        output.writeByte(WifiProtocol.MSG_VAULT_PACKET)
                        output.writeShort(vaultOutExpected.size)
                        output.write(vaultOutExpected)
                        output.flush()

                        val vType = input.readUnsignedByte()
                        assertEquals(WifiProtocol.MSG_VAULT_PACKET, vType)
                        val vLen = input.readUnsignedShort()
                        val vBytes = ByteArray(vLen)
                        input.readFully(vBytes)
                        receivedVaultResp.set(vBytes)
                    }
                }
            } catch (t: Throwable) {
                serverError.set(t)
            } finally {
                serverDone.countDown()
            }
        }

        val challengeLatch = CountDownLatch(1)
        val vaultReadyLatch = CountDownLatch(1)
        val vaultPacketLatch = CountDownLatch(1)
        val gotChallenge = AtomicReference<ByteArray?>(null)
        val gotVaultPacket = AtomicReference<ByteArray?>(null)

        lateinit var client: WifiTransportClient
        client = WifiTransportClient(
            context = null,
            peerId = peerId,
            bondKey = bondKey,
            onChallenge = { _, bytes ->
                gotChallenge.set(bytes)
                challengeLatch.countDown()
                client.writeResponse(responseExpected)
            },
            manualHostProvider = { "127.0.0.1:$port" },
            onReadinessChanged = { _, _ -> },
        )
        client.attachVaultListener(object : VaultGattListener {
            override fun onReady(valueLimit: Int) {
                assertEquals(512, valueLimit)
                vaultReadyLatch.countDown()
            }

            override fun onPacket(packet: ByteArray) {
                gotVaultPacket.set(packet)
                vaultPacketLatch.countDown()
                client.writeVaultPackets(listOf(vaultInExpected))
            }

            override fun onDisconnected() {}
        })

        client.start()
        try {
            assertTrue("vault ready", vaultReadyLatch.await(5, TimeUnit.SECONDS))
            assertTrue("pam challenge", challengeLatch.await(5, TimeUnit.SECONDS))
            assertTrue("vault packet", vaultPacketLatch.await(5, TimeUnit.SECONDS))
            assertTrue("server done", serverDone.await(5, TimeUnit.SECONDS))
        } finally {
            client.stop()
            serverThread.join(2_000)
        }

        assertNull("server error: ${serverError.get()}", serverError.get())
        assertArrayEquals(challengeExpected, gotChallenge.get())
        assertArrayEquals(responseExpected, receivedPamResp.get())
        assertArrayEquals(vaultOutExpected, gotVaultPacket.get())
        assertArrayEquals(vaultInExpected, receivedVaultResp.get())
    }
}
