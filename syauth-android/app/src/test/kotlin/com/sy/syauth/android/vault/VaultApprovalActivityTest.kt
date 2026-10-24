// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
package com.sy.syauth.android.vault

import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Robolectric
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import android.content.Intent
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import uniffi.syauth_mobile.VaultRequest

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class VaultApprovalActivityTest {
    @Test fun staleTokenFinishesWithoutAuthentication() {
        val intent = Intent(ApplicationProvider.getApplicationContext(), VaultApprovalActivity::class.java)
            .putExtra(VaultApprovalActivity.EXTRA_TOKEN, "stale")
        val controller = Robolectric.buildActivity(VaultApprovalActivity::class.java, intent).create()
        assertTrue(controller.get().isFinishing)
        controller.destroy()
    }

    @Test fun unavailableHardwareRejectsAndCloses() {
        var responses = 0
        val approval = VaultApproval(VaultRequest(1u, ByteArray(108), ByteArray(32))) {
            assertTrue(it.isEmpty()); responses++; true
        }
        val ticket = VaultApprovalActivity.registry.offer(approval, "invalid", "host", "account")!!
        val intent = Intent(ApplicationProvider.getApplicationContext(), VaultApprovalActivity::class.java)
            .putExtra(VaultApprovalActivity.EXTRA_TOKEN, ticket.token)
        val controller = Robolectric.buildActivity(VaultApprovalActivity::class.java, intent).create().start().resume()
        org.robolectric.Shadows.shadowOf(android.os.Looper.getMainLooper()).idle()
        assertEquals(1, responses)
        assertFalse(approval.isActive)
        assertTrue(controller.get().isFinishing)
        controller.pause().stop().destroy()
        assertEquals(1, responses)
    }

    @Test fun missingRequestFinishesWithoutAuthentication() {
        val controller = Robolectric.buildActivity(VaultApprovalActivity::class.java).create()
        assertTrue(controller.get().isFinishing)
        controller.destroy()
    }
}
