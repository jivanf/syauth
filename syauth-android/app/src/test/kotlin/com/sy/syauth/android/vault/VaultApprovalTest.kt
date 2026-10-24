package com.sy.syauth.android.vault

import org.junit.Assert.*
import org.junit.Test
import uniffi.syauth_mobile.VaultRequest

class VaultApprovalTest {
    private fun request() = VaultRequest(1u, ByteArray(108) { 1 }, ByteArray(32) { 2 })
    @Test fun completesOnlyOnce() {
        var calls = 0
        val approval = VaultApproval(request()) { calls++; true }
        assertTrue(approval.complete(ByteArray(60)))
        assertFalse(approval.complete(ByteArray(60)))
        assertEquals(1, calls)
    }
    @Test fun cancellationRejectsLateResult() {
        var calls = 0
        val approval = VaultApproval(request()) { calls++; true }
        approval.cancel()
        assertTrue(approval.cancelled.isCompleted)
        assertFalse(approval.complete(ByteArray(60)))
        assertEquals(0, calls)
    }
    @Test fun snapshotOwnsItsDataAndClosesOnCancel() {
        val request = request()
        val approval = VaultApproval(request) { true }
        request.payload.fill(9)
        val snapshot = approval.snapshot()!!
        assertArrayEquals(ByteArray(32) { 2 }, snapshot.payload)
        snapshot.payload.fill(8)
        assertArrayEquals(ByteArray(32) { 2 }, approval.snapshot()!!.payload)
        approval.cancel()
        assertNull(approval.snapshot())
    }
    @Test fun resultIsWipedEvenWhenDeliveryFails() {
        val payload = ByteArray(60) { 7 }
        val approval = VaultApproval(request()) { throw IllegalStateException("test") }
        assertFalse(approval.complete(payload))
        assertArrayEquals(ByteArray(60), payload)
        assertNull(approval.snapshot())
    }
}
