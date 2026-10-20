package com.sy.syauth.android

import org.junit.Assert.assertEquals
import org.junit.Test

class BluetoothStatusTest {
    @Test
    fun disabled_status_explains_that_approval_requests_are_unavailable() {
        assertEquals(BLUETOOTH_OFF_MESSAGE, bluetoothStatusMessage(enabled = false))
    }

    @Test
    fun enabled_status_reports_readiness() {
        assertEquals(BLUETOOTH_ON_MESSAGE, bluetoothStatusMessage(enabled = true))
    }
}
