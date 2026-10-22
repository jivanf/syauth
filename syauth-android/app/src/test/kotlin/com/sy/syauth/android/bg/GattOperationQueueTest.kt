package com.sy.syauth.android.bg

import org.junit.Assert.*
import org.junit.Test

class GattOperationQueueTest {
    @Test
    fun failingCompletionCannotStartQueuedWork() {
        var failures = 0
        var started = false
        val queue = GattOperationQueue({ failures++ }, {})
        queue.submit("first", { true }, { throw IllegalStateException("synthetic") })
        queue.submit("second", { started = true; true })
        queue.complete("first", true)
        assertEquals(1, failures)
        assertFalse(started)
    }
    @Test
    fun oversizedBatchIsRejectedBeforeStartingAnyWrite() {
        var started = 0
        val queue = GattOperationQueue({}, {})
        assertFalse(queue.submitBatch("data", List(513) { { started++; true } }))
        assertEquals(0, started)
        assertFalse(queue.submit("late", { true }))
    }
    @Test
    fun stackExceptionClosesQueueWithoutEscapingCallback() {
        var failures = 0
        val queue = GattOperationQueue({ failures++ }, {})
        assertFalse(queue.submit("throwing", { throw SecurityException("synthetic") }))
        assertEquals(1, failures)
        assertFalse(queue.submit("late", { true }))
    }
    @Test
    fun oldTimerCannotCancelNextOperationOnSameCharacteristic() {
        var token: Long? = null
        var failures = 0
        val queue = GattOperationQueue({ failures++ }, { token = it })
        queue.submit("same", { true })
        val old = token!!
        queue.submit("same", { true })
        queue.complete("same", true)
        queue.timeout(old)
        assertEquals(0, failures)
        queue.timeout(token!!)
        assertEquals(1, failures)
    }
    @Test
    fun timeoutRequiresResetAndLateCompletionCannotReviveQueue() {
        var failures = 0
        val queue = GattOperationQueue({ failures++ }, {})
        queue.submit("first", { true })
        queue.timeout()
        queue.complete("first", true)
        assertFalse(queue.submit("blocked", { true }))
        assertEquals(1, failures)
        queue.reset()
        assertTrue(queue.submit("new", { true }))
        queue.shutdown()
        assertFalse(queue.submit("stopped", { true }))
    }
    @Test
    fun failedOperationDiscardsPendingWritesAndRejectsNewWrites() {
        var failures = 0
        var secondStarted = false
        val queue = GattOperationQueue({ failures++ }, {})
        queue.submit("first", { true })
        queue.submit("second", { secondStarted = true; true })
        queue.complete("first", false)
        assertFalse(secondStarted)
        assertFalse(queue.submit("third", { true }))
        assertEquals(1, failures)
    }
    @Test
    fun waitsForMatchingCompletionBeforeStartingNextOperation() {
        val started = mutableListOf<String>()
        val queue = GattOperationQueue({}, {})
        assertTrue(queue.submit("first", { started.add("first"); true }))
        assertTrue(queue.submit("second", { started.add("second"); true }))
        assertEquals(listOf("first"), started)
        queue.complete("unrelated", true)
        assertEquals(listOf("first"), started)
        queue.complete("first", true)
        assertEquals(listOf("first", "second"), started)
    }
}
