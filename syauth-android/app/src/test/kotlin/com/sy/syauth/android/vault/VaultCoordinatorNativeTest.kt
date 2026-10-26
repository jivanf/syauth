package com.sy.syauth.android.vault

import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.File
import java.net.Socket
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import org.junit.Assert.*
import org.junit.Assume.assumeNotNull
import org.junit.Test

/** Actual native TLS; loopback replaces the radio, and approval payloads are disposable. */
class VaultCoordinatorNativeTest {
    @Test(timeout = 20000) fun authenticatesBeforeApprovalAndQueuesOneResponse() = exchange(true)
    @Test(timeout = 20000) fun disconnectRejectsLateApproval() = exchange(false)
    @Test(timeout = 20000) fun mismatchedBindingNeverPrompts() = exchange(false, false)
    @Test(timeout = 20000) fun revokedEnrollmentRejectsPendingApproval() = exchange(false, revoke = true)

    private fun exchange(complete: Boolean, validBinding: Boolean = true, revoke: Boolean = false) {
        val root = System.getenv("SYAUTH_NATIVE_TEST_ROOT")
        assumeNotNull(root)
        System.setProperty("jna.library.path", File(root!!, "target/debug").absolutePath)
        val peer = ProcessBuilder(File(root, "target/debug/examples/vault_ffi_peer").absolutePath, "0")
            .redirectErrorStream(true).start()
        var coordinator: VaultCoordinator? = null
        try {
            val port = peer.inputStream.bufferedReader().readLine().substringAfterLast(' ').toInt()
            Socket("127.0.0.1", port).use { socket ->
                socket.soTimeout = 5000
                val input = DataInputStream(socket.getInputStream())
                val output = DataOutputStream(socket.getOutputStream())
                fun frame(): ByteArray {
                    val size = input.readInt()
                    require(size in 0..16384)
                    return ByteArray(size).also { input.readFully(it) }
                }
                val host = frame()
                val phone = frame()
                val key = frame()
                val opening = frame()
                val binding = "SYVBND01".toByteArray() + byteArrayOf(0, 0, 3, -24) +
                    ByteArray(32) { 2 } + ByteArray(32) { 3 } + ByteArray(32) { 4 }
                if (!validBinding) binding[12] = 9
                val outgoing = LinkedBlockingQueue<List<ByteArray>>()
                var approval: VaultApproval? = null
                var responded = false
                var current = true
                val enrolled = VaultEnrollment.decode(VaultEnrollment(binding, ByteArray(32) { 7 }, host, phone,
                    "AA:BB:CC:DD:EE:FF", "syauth.vault.test", "host", "account").encode())
                val invalidKey = ByteArray(32) { 9 }
                assertThrows(Exception::class.java) { enrolled.openSession(invalidKey, opening, 61) }
                assertTrue(invalidKey.all { it == 0.toByte() })
                val handler = VaultCoordinator(enrolled.binding, { packet, limit ->
                    enrolled.openSession(key, packet, limit).also { assertTrue(key.all { it == 0.toByte() }) }
                }, { packets -> outgoing.offer(packets.map { it.copyOf() }) }, { pending ->
                    assertTrue(validBinding)
                    assertNull(approval)
                    approval = pending
                    val snapshot = pending.snapshot()!!
                    assertArrayEquals(ByteArray(32) { 5 }, snapshot.payload)
                    snapshot.payload.fill(0)
                    if (complete) {
                        responded = pending.complete(ByteArray(60) { 6 })
                        assertTrue(responded)
                        assertFalse(pending.complete(ByteArray(60)))
                    }
                    true
                }, isEnrollmentCurrent = { current })
                coordinator = handler
                handler.onReady(61)
                handler.onPacket(opening)
                repeat(16) {
                    val packets = outgoing.poll(5, TimeUnit.SECONDS) ?: error("No native flight")
                    output.writeInt(packets.size)
                    for (packet in packets) { output.writeInt(packet.size); output.write(packet) }
                    output.flush()
                    if (!validBinding && packets.any { it.size == 22 && it[1] == 2.toByte() }) {
                        assertNull(approval)
                        assertTrue(peer.waitFor(5, TimeUnit.SECONDS))
                        assertNotEquals(0, peer.exitValue())
                        return
                    }
                    if (responded) {
                        assertEquals(1, input.readUnsignedByte())
                        assertTrue(peer.waitFor(5, TimeUnit.SECONDS))
                        assertEquals(0, peer.exitValue())
                        return
                    }
                    val count = input.readInt()
                    require(count in 0..4096)
                    repeat(count) { handler.onPacket(frame()) }
                    if (!complete && approval != null) {
                        if (revoke) {
                            current = false
                            assertFalse(approval!!.complete(ByteArray(60) { 6 }))
                            assertTrue(outgoing.isEmpty())
                            return
                        }
                        handler.onDisconnected()
                        assertTrue(approval!!.cancelled.isCompleted)
                        assertFalse(approval!!.complete(ByteArray(60) { 6 }))
                        assertTrue(outgoing.isEmpty())
                        return
                    }
                }
                fail("Native request did not complete")
            }
        } finally {
            coordinator?.close()
            peer.destroyForcibly()
            peer.waitFor(5, TimeUnit.SECONDS)
        }
    }
}
