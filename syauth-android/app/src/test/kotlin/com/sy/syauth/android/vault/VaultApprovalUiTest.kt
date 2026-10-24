// Journey: specs/journeys/JOURNEY-S-022-persistent-vault.md
package com.sy.syauth.android.vault

import android.app.NotificationManager
import android.content.Context
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.Shadows.shadowOf
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import uniffi.syauth_mobile.VaultRequest

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class VaultApprovalUiTest {
    @Test fun notificationCarriesOnlyTokenAndCancellationRemovesIt() {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val approval = VaultApproval(VaultRequest(1u, ByteArray(108), ByteArray(32))) { true }
        try {
            assertTrue(VaultApprovalUi.launch(context, approval, "syauth.vault.test", "host", "account"))
            val notifications = shadowOf(context.getSystemService(NotificationManager::class.java))
            val notification = notifications.allNotifications.single()
            val intent = shadowOf(notification.contentIntent).savedIntent
            assertEquals(setOf(VaultApprovalActivity.EXTRA_TOKEN), intent.extras!!.keySet())
            assertFalse(VaultApprovalUi.launch(context, approval, "syauth.vault.test", "host", "account"))
            approval.cancel()
            assertTrue(notifications.allNotifications.isEmpty())
        } finally { approval.cancel() }
    }
}
