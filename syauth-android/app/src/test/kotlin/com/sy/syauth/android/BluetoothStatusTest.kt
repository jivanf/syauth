package com.sy.syauth.android

import com.sy.syauth.android.bg.GattReadiness
import org.junit.Assert.assertEquals
import org.junit.Test

class BluetoothStatusTest {
    @Test
    fun disabled_status_explains_that_approval_requests_are_unavailable() {
        assertEquals(BLUETOOTH_OFF_MESSAGE, bluetoothStatusMessage(enabled = false))
    }

    @Test
    fun enabled_but_disconnected_does_not_report_readiness() {
        assertEquals(
            BLUETOOTH_DISCONNECTED_MESSAGE,
            bluetoothStatusMessage(enabled = true, readiness = GattReadiness.DISCONNECTED),
        )
    }

    @Test
    fun subscribed_vault_channel_reports_readiness() {
        assertEquals(
            BLUETOOTH_READY_MESSAGE,
            bluetoothStatusMessage(enabled = true, readiness = GattReadiness.READY),
        )
    }
}
