package com.sy.syauth.android.vault

import android.app.ActivityOptions
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.os.Build
import com.sy.syauth.android.bg.ApproveNotification

/** OS-mediated foreground request; the Intent contains only a single-use token. */
object VaultApprovalUi {
    fun launch(context: Context, approval: VaultApproval, keyAlias: String, hostName: String, accountName: String): Boolean {
        val ticket = VaultApprovalActivity.registry.offer(approval, keyAlias, hostName, accountName) ?: return false
        val intent = Intent(context, VaultApprovalActivity::class.java)
            .setAction("syauth.vault.${ticket.token}")
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK or Intent.FLAG_ACTIVITY_EXCLUDE_FROM_RECENTS)
            .putExtra(VaultApprovalActivity.EXTRA_TOKEN, ticket.token)
        approval.cancelled.invokeOnCompletion { dismiss(context, ticket.token) }
        return try {
            ApproveNotification.showApprovalActivity(context, intent, hostName, notificationKey(ticket.token))
            if (!approval.isActive) {
                dismiss(context, ticket.token)
                VaultApprovalActivity.registry.release(ticket)
                return false
            }
            val pending = PendingIntent.getActivity(context, ticket.token.hashCode(), intent, PendingIntent.FLAG_IMMUTABLE)
            val options = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
                ActivityOptions.makeBasic().apply {
                    setPendingIntentBackgroundActivityStartMode(ActivityOptions.MODE_BACKGROUND_ACTIVITY_START_ALLOWED)
                }.toBundle()
            } else null
            // A posted notification remains usable if Android suppresses the direct launch.
            runCatching { pending.send(context, 0, null, null, null, null, options) }
            true
        } catch (_: Exception) {
            VaultApprovalActivity.registry.release(ticket)
            dismiss(context, ticket.token)
            false
        }
    }

    internal fun dismiss(context: Context, token: String) {
        context.getSystemService(NotificationManager::class.java)?.cancel(notificationKey(token).hashCode())
    }

    private fun notificationKey(token: String) = "vault:$token"
}
