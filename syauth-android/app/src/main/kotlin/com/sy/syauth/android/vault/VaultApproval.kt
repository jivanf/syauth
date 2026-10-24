package com.sy.syauth.android.vault

import uniffi.syauth_mobile.VaultRequest
import java.util.concurrent.atomic.AtomicBoolean

/** One pending hardware authorization; never put its contents into an Intent. */
class VaultApproval(request: VaultRequest, private val sink: (ByteArray) -> Boolean) {
    val cancelled = kotlinx.coroutines.CompletableDeferred<Unit>()
    private val active = AtomicBoolean(true)
    val isActive: Boolean get() = active.get()
    private val owned = VaultRequest(request.kind, request.binding.copyOf(), request.payload.copyOf())
    @Synchronized fun snapshot(): VaultRequest? = if (active.get()) VaultRequest(owned.kind, owned.binding.copyOf(), owned.payload.copyOf()) else null
    fun complete(payload: ByteArray): Boolean = try {
        active.compareAndSet(true, false) && runCatching { sink(payload) }.getOrDefault(false)
    } finally { payload.fill(0); wipe() }
    fun cancel() { if (active.getAndSet(false)) { wipe(); cancelled.complete(Unit) } }
    @Synchronized private fun wipe() { owned.binding.fill(0); owned.payload.fill(0) }
}
