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
import uniffi.syauth_mobile.VaultSession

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
            val session = try { VaultSession(host, phone, key) } finally { key.fill(0) }
            session.use {
                assertFalse(session.isReady())
                repeat(16) {
                    val outgoing = session.takeOutgoing()
                    require(outgoing.isNotEmpty())
                    output.writeInt(outgoing.size)
                    output.write(outgoing)
                    output.flush()
                    val wire = readFrame()
                    var completed = false
                    for (chunk in wire.toList().chunked(19)) {
                        val request = session.receive(chunk.toByteArray()) ?: continue
                        assertTrue(session.isReady())
                        assertEquals(1.toUByte(), request.kind)
                        assertEquals(108, request.binding.size)
                        assertArrayEquals(ByteArray(32) { 5 }, request.payload)
                        request.payload.fill(0)
                        session.respond(ByteArray(60) { 6 })
                        completed = true
                    }
                    if (completed) {
                        val response = session.takeOutgoing()
                        output.writeInt(response.size)
                        output.write(response)
                        output.flush()
                        assertEquals(1, input.readUnsignedByte())
                        session.cancel()
                        assertFalse(session.isReady())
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
