package com.sy.syauth.android.bg

/** S-022: one outstanding Android GATT operation, shared by PAM and vault traffic. */
internal class GattOperationQueue(
    private val onFailure: () -> Unit,
    private val onActiveChanged: (Long?) -> Unit,
) {
    private data class Operation(val key: String, val start: () -> Boolean, val finished: () -> Unit)
    private val pending = ArrayDeque<Operation>()
    private var active: Operation? = null
    private var closed = false
    private var generation = 0L
    private var activeToken: Long? = null

    @Synchronized
    fun shutdown() { closed = true; active = null; activeToken = null; pending.clear(); onActiveChanged(null) }

    @Synchronized
    fun reset() { shutdown(); closed = false }

    @Synchronized
    fun timeout(expected: Long? = activeToken) {
        if (active == null || expected != activeToken) return
        shutdown()
        onFailure()
    }

    @Synchronized
    fun submit(key: String, start: () -> Boolean, finished: () -> Unit = {}): Boolean {
        return enqueue(listOf(Operation(key, start, finished)))
    }

    @Synchronized
    fun submitBatch(key: String, starts: List<() -> Boolean>): Boolean =
        enqueue(starts.map { Operation(key, it, {}) })

    private fun enqueue(operations: List<Operation>): Boolean {
        if (closed) return false
        if (operations.size + pending.size + (if (active == null) 0 else 1) > 512) {
            shutdown(); onFailure(); return false
        }
        pending.addAll(operations)
        pump()
        return !closed
    }

    @Synchronized
    fun complete(key: String, success: Boolean) {
        val current = active ?: return
        if (current.key != key) return
        active = null
        activeToken = null
        onActiveChanged(null)
        if (!success) { closed = true; pending.clear(); onFailure(); return }
        try { current.finished() } catch (_: Exception) { shutdown(); onFailure(); return }
        pump()
    }

    private fun pump() {
        if (active != null || pending.isEmpty()) return
        val next = pending.removeFirst()
        active = next
        activeToken = ++generation
        onActiveChanged(activeToken)
        val accepted = try { next.start() } catch (_: Exception) { false }
        if (!accepted) complete(next.key, false)
    }
}
