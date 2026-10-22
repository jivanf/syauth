package com.sy.syauth.android

import androidx.test.ext.junit.runners.AndroidJUnit4
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.fail
import org.junit.Test
import org.junit.runner.RunWith
import uniffi.syauth_mobile.MobileException
import uniffi.syauth_mobile.FrameSigner
import uniffi.syauth_mobile.buildResponseFrame
import uniffi.syauth_mobile.oobCodeForBond
import uniffi.syauth_mobile.parseInviteUri
import uniffi.syauth_mobile.sessionUuidForBond
import uniffi.syauth_mobile.verifyChallengeFrame
import uniffi.syauth_mobile.VaultSession

/** DEV-005: exercises the packaged native ABI without reading real bonds. */
@RunWith(AndroidJUnit4::class)
class NativeBindingSmokeTest {
    @Test
    fun vaultConstructorRejectsInvalidEnrollmentAcrossNativeBoundary() {
        try {
            VaultSession(byteArrayOf(), byteArrayOf(), byteArrayOf()).use { }
            fail("untrusted enrollment must not create a vault session")
        } catch (_: MobileException.VerifyFailed) {
            // Typed rejection proves the new constructor ABI is packaged.
        }
    }
    @Test
    fun callbackOwnershipAndResponseBuffersRoundTrip() {
        // Synthetic framing fixture; this does not represent an approved request.
        val challenge = ByteArray(33).also { it[0] = 1 }
        val key = ByteArray(32) { 0x42 }
        val signature = ByteArray(64) { 0x55 }
        var calls = 0
        val signer = object : FrameSigner {
            override fun sign(message: ByteArray): ByteArray {
                assertArrayEquals(challenge.copyOfRange(0, 17), message)
                calls += 1
                return signature.copyOf()
            }
        }
        val response = buildResponseFrame(key, signer, challenge)
        assertEquals(1, calls)
        assertArrayEquals(signature, verifyChallengeFrame(key, response))
    }

    @Test
    fun recordsAndByteArraysCrossTheNativeBoundary() {
        val invite = parseInviteUri("syauth://invite?host=binding-test&pubkey=${"42".repeat(32)}")
        assertEquals("binding-test", invite.hostName)
        assertArrayEquals(ByteArray(32) { 0x42 }, invite.hostPubkey)
        assertEquals(16, sessionUuidForBond(ByteArray(32) { 0x42 }, 123L).size)
    }

    @Test
    fun repeatedNativeCallsReturnOwnedStrings() {
        val key = ByteArray(32) { 0x42 }
        val expected = oobCodeForBond(key)
        assertEquals(4, expected.size)
        repeat(100) { assertEquals(expected, oobCodeForBond(key)) }
    }

    @Test
    fun nativeErrorsRemainTyped() {
        try {
            oobCodeForBond(ByteArray(31))
            fail("invalid key must not cross the boundary as success")
        } catch (_: MobileException.InvalidKey) {
            // Expected typed Rust error, not a crash or ABI mismatch.
        }
    }
}
