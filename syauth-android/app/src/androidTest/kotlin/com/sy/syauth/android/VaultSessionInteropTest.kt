package com.sy.syauth.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import java.io.DataInputStream
import java.io.DataOutputStream
import android.net.LocalSocket
import android.net.LocalSocketAddress
import org.junit.Assert.*
import org.junit.Assume.assumeTrue
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.syauth_mobile.MobileException
import uniffi.syauth_mobile.VaultBleSession

/** Opt-in disposable identities from the loopback Rust example, never real enrollment. */
@RunWith(AndroidJUnit4::class)
class VaultSessionInteropTest {
    @Test
    fun nativeSessionHandshakesAndBindsOneResponse() {
        assumeTrue(InstrumentationRegistry.getArguments().getString("vaultInteropTest") == "true")
        LocalSocket().use { socket ->
            socket.connect(LocalSocketAddress("syauth-vault-ffi", LocalSocketAddress.Namespace.ABSTRACT))
            socket.soTimeout = 30_000
            val input = DataInputStream(socket.getInputStream())
            val output = DataOutputStream(socket.getOutputStream())
            fun readFrame(): ByteArray {
                val size = input.readInt()
                require(size in 0..16384)
                return ByteArray(size).also { input.readFully(it) }
            }
            val host = readFrame()
            val phone = readFrame()
            val key = readFrame()
            val opening = readFrame()
            val session = try { VaultBleSession(host, phone, key, opening, 61u) } finally { key.fill(0) }
            fun sendPackets(packets: List<ByteArray>) {
                output.writeInt(packets.size)
                for (packet in packets) { output.writeInt(packet.size); output.write(packet) }
                output.flush()
            }
            session.use {
                repeat(16) {
                    val outgoing = session.takeOutgoing()
                    require(outgoing.isNotEmpty())
                    sendPackets(outgoing)
                    val count = input.readInt()
                    require(count in 0..4096)
                    var completed = false
                    repeat(count) {
                        val packet = readFrame()
                        require(packet.size <= 61)
                        val request = session.receive(packet)
                        if (request != null) {
                        assertEquals(1.toUByte(), request.kind)
                        assertEquals(108, request.binding.size)
                        assertArrayEquals(ByteArray(32) { 5 }, request.payload)
                        request.payload.fill(0)
                        session.respond(ByteArray(60) { 6 })
                        completed = true
                        }
                    }
                    if (completed) {
                        val response = session.takeOutgoing()
                        sendPackets(response)
                        assertEquals(1, input.readUnsignedByte())
                        session.cancel()
                        try { session.respond(ByteArray(60)); fail("late response accepted") }
                        catch (_: MobileException.VerifyFailed) { }
                        return
                    }
                }
                fail("bounded native handshake did not finish")
            }
        }
    }
}
