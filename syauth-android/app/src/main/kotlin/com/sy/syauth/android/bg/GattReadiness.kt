package com.sy.syauth.android.bg

import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/** Live, process-wide readiness of the phone's persistent desktop GATT link. */
public enum class GattReadiness {
    DISCONNECTED,
    CONNECTING,
    DISCOVERING,
    SUBSCRIBING,
    READY,
}

/**
 * Replays the latest link state to the UI even when the foreground service
 * established the connection before MainActivity was opened.
 */
public object GattReadinessMonitor {
    private val mutableState = MutableStateFlow(GattReadiness.DISCONNECTED)
    public val state: StateFlow<GattReadiness> = mutableState.asStateFlow()

    internal fun update(readiness: GattReadiness) {
        mutableState.value = readiness
    }
}
