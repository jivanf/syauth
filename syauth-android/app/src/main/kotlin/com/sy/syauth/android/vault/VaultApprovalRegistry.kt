package com.sy.syauth.android.vault

import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference

/** In-process handoff. No payload, identity key or cipher handle crosses an Intent. */
internal class VaultApprovalRegistry {
    class Ticket(val approval: VaultApproval, val keyAlias: String, val hostName: String, val accountName: String) {
        val token: String = UUID.randomUUID().toString()
        val claimed = AtomicBoolean(false)
    }
    private val pending = AtomicReference<Ticket?>(null)

    fun offer(approval: VaultApproval, keyAlias: String, hostName: String, accountName: String): Ticket? {
        if (!approval.isActive) return null
        val ticket = Ticket(approval, keyAlias, hostName, accountName)
        if (!pending.compareAndSet(null, ticket)) return null
        approval.cancelled.invokeOnCompletion { release(ticket) }
        return ticket.takeIf { approval.isActive }
    }

    fun claim(token: String): Ticket? = pending.get()?.takeIf {
        it.token == token && it.approval.isActive && it.claimed.compareAndSet(false, true)
    }

    fun release(ticket: Ticket) { pending.compareAndSet(ticket, null) }
}
