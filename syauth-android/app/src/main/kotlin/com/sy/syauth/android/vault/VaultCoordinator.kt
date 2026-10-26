package com.sy.syauth.android.vault

import com.sy.syauth.android.bg.VaultGattListener
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import uniffi.syauth_mobile.VaultBleSession

/** One enrolled BLE channel. The session factory must load this enrollment's pinned identity. */
class VaultCoordinator(
    private val binding: VaultBinding,
    private val openSession: (ByteArray, Int) -> VaultBleSession,
    private val writePackets: (List<ByteArray>) -> Boolean,
    private val showApproval: (VaultApproval) -> Boolean,
    private val isEnrollmentCurrent: () -> Boolean = { true },
) : VaultGattListener, AutoCloseable {
    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Default)
    private var deadline: Job? = null
    private var session: VaultBleSession? = null
    private var pending: VaultApproval? = null
    private var valueLimit = 0
    private var closed = false

    @Synchronized override fun onReady(valueLimit: Int) {
        reset(false)
        this.valueLimit = if (!closed && valueLimit in MIN_VALUE_SIZE..MAX_VALUE_SIZE) valueLimit else 0
    }

    @Synchronized override fun onPacket(packet: ByteArray) {
        if (closed || valueLimit == 0) return
        try {
            check(isEnrollmentCurrent()) { "Vault enrollment unavailable" }
            require(packet.size in PACKET_HEADER_SIZE..valueLimit)
            val existing = session
            val current = existing ?: openSession(packet, valueLimit).also { fresh ->
                session = fresh
                deadline = scope.launch {
                    delay(TRANSACTION_MILLIS)
                    synchronized(this@VaultCoordinator) { if (session === fresh) reset(true) }
                }
            }
            val request = if (existing == null) null else current.receive(packet)
            if (request != null) {
                try {
                    flush(current)
                    check(binding.matches(request.binding)) { "Vault enrollment mismatch" }
                    check(isEnrollmentCurrent()) { "Vault enrollment unavailable" }
                    check(pending == null) { "Vault approval already pending" }
                    lateinit var approval: VaultApproval
                    approval = VaultApproval(request) { payload -> respond(approval, payload) }
                    pending = approval
                    check(showApproval(approval)) { "Vault approval unavailable" }
                } finally {
                    request.binding.fill(0)
                    request.payload.fill(0)
                }
            } else flush(current)
        } catch (_: Exception) {
            reset(true)
        } finally {
            packet.fill(0)
        }
    }

    @Synchronized private fun respond(approval: VaultApproval, payload: ByteArray): Boolean {
        val current = session ?: return false
        if (pending !== approval || closed) return false
        return try {
            check(isEnrollmentCurrent()) { "Vault enrollment unavailable" }
            current.respond(payload)
            flush(current)
            true
        } catch (_: Exception) {
            false
        } finally {
            reset(false)
        }
    }

    private fun flush(current: VaultBleSession) {
        val packets = current.takeOutgoing()
        if (packets.isNotEmpty()) check(writePackets(packets)) { "Vault radio unavailable" }
    }

    private fun reset(sendCancel: Boolean) {
        val previous = session
        session = null
        deadline?.cancel()
        deadline = null
        pending?.cancel()
        pending = null
        if (previous != null) {
            try {
                val cancel = previous.cancel()
                if (sendCancel && valueLimit != 0) writePackets(listOf(cancel))
            } catch (_: Exception) {
                // Routing cancellation is best effort; the peer has its own fixed deadline.
            } finally {
                previous.close()
            }
        }
    }

    @Synchronized override fun onDisconnected() { reset(false); valueLimit = 0 }
    @Synchronized override fun close() { closed = true; reset(false); valueLimit = 0; scope.cancel() }

    private companion object {
        const val PACKET_HEADER_SIZE = 22
        const val MIN_VALUE_SIZE = 61
        const val MAX_VALUE_SIZE = 512
        const val TRANSACTION_MILLIS = 60_000L
    }
}
