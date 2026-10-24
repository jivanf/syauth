package com.sy.syauth.android.vault

import org.junit.Assert.*
import org.junit.Test
import uniffi.syauth_mobile.VaultRequest

class VaultApprovalRegistryTest {
    private fun approval() = VaultApproval(VaultRequest(1u, ByteArray(108), ByteArray(32))) { true }
    @Test fun allowsOnePromptAndOneClaim() {
        val registry = VaultApprovalRegistry()
        val ticket = registry.offer(approval(), "syauth.vault.test", "host", "account")!!
        assertNull(registry.offer(approval(), "syauth.vault.test", "host", "account"))
        assertNull(registry.claim("wrong"))
        assertSame(ticket, registry.claim(ticket.token))
        assertNull(registry.claim(ticket.token))
        registry.release(ticket)
        assertNotNull(registry.offer(approval(), "syauth.vault.test", "host", "account"))
    }
    @Test fun cancelledRequestCannotBeClaimed() {
        val registry = VaultApprovalRegistry()
        val approval = approval()
        val ticket = registry.offer(approval, "syauth.vault.test", "host", "account")!!
        approval.cancel()
        assertNull(registry.claim(ticket.token))
        assertNotNull(registry.offer(approval(), "syauth.vault.test", "host", "account"))
    }
}
