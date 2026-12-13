package com.sy.syauth.android.bg

import android.content.Context
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

public enum class WifiReadiness {
    DISCONNECTED,
    DISCOVERING,
    CONNECTING,
    READY,
}

public data class WifiStatusSnapshot(
    val readiness: WifiReadiness = WifiReadiness.DISCONNECTED,
    val endpoint: String? = null,
)

public object WifiReadinessMonitor {
    private val mutableState = MutableStateFlow(WifiStatusSnapshot())

    public val state: StateFlow<WifiStatusSnapshot> = mutableState.asStateFlow()

    public fun update(readiness: WifiReadiness, endpoint: String? = null) {
        mutableState.value = WifiStatusSnapshot(readiness = readiness, endpoint = endpoint)
    }

    public fun resetForTest() {
        mutableState.value = WifiStatusSnapshot()
    }
}

public object WifiSettingsStore {
    private const val PREFS_NAME = "syauth_wifi"
    private const val KEY_MANUAL_HOST = "manual_host"

    public fun getManualHost(context: Context): String =
        runCatching {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .getString(KEY_MANUAL_HOST, "")
                .orEmpty()
                .trim()
        }.getOrDefault("")

    public fun setManualHost(context: Context, host: String) {
        runCatching {
            context.getSharedPreferences(PREFS_NAME, Context.MODE_PRIVATE)
                .edit()
                .putString(KEY_MANUAL_HOST, host.trim())
                .apply()
        }
    }
}
