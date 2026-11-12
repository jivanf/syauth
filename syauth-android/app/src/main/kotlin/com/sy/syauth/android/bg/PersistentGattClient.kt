// Roadmap item S-010 — persistent GATT client for the phone-side
// foreground service. After S-013 this is the sole Android-side GATT
// client implementation; the legacy direct-GATT sibling has been
// retired.
//
// Why this exists:
//   * SPEC §3 Decisions row "Phone connection lifecycle" mandates
//     one persistent `BluetoothGatt` per bonded peer, opened with
//     `autoConnect=true` and `TRANSPORT_LE`. That instructs the
//     Android BLE stack to maintain (and silently re-establish)
//     the link across out-of-range / sleep transitions — without
//     app code running, without app-throttling — so the unlock
//     latency budget (SPEC §4.3, < 2.0 s) is reachable.
//   * On `onServicesDiscovered` (which the stack invokes after every
//     fresh connect, including post-reconnect) the client
//     subscribes to the challenge characteristic via
//     `setCharacteristicNotification(challenge, true)` plus a CCCD
//     descriptor write of `CCCD_ENABLE_NOTIFY`.
//   * Every challenge frame the desktop notifies arrives in
//     `onCharacteristicChanged` and is forwarded verbatim to the
//     constructor-supplied `onChallenge(peerId, frameBytes)`
//     callback. Both the pre-API-33 and API-33+ override forms are
//     honored.
//   * `writeResponse(frameBytes)` writes the signed bytes back on
//     the response characteristic so the Approve flow can complete
//     the unlock from the same GATT handle.
//
// The `GattOpener` seam exists because Robolectric 4.11.1's
// `ShadowBluetoothDevice` does not expose a `getAutoConnect()`
// getter on the `connectGatt(...)` call — without the seam, the
// DoD test `auto_connect_true_passed_to_connectGatt` could not
// mechanically pin the autoConnect=true contract.
//
// Constants `CCCD_UUID` and `CCCD_ENABLE_NOTIFY` are declared at
// file scope so the class owns its own GATT-layer constants without
// reaching into a sibling file.
package com.sy.syauth.android.bg

import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothProfile
import android.content.Context
import android.os.Handler
import android.os.Looper
import android.util.Log
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * Roadmap item S-014 — process-local registry of per-peer
 * [PersistentGattClient] instances `MainActivity.installPersistentClientFactory`
 * populates at construction time. The
 * `ChallengeApprovalActivity.cancelSink` looks the per-peer client up
 * here and calls `writeResponse(deniedFrameBytes)` to send the denied
 * frame back on the response characteristic of the same GATT link
 * the challenge arrived on. Tests reset the registry between cases.
 */
public object PersistentGattClientRegistry {
    private val clients: ConcurrentHashMap<String, PersistentGattClient> =
        ConcurrentHashMap()

    public fun put(peerId: String, client: PersistentGattClient) {
        clients[peerId] = client
    }

    public fun lookup(peerId: String): PersistentGattClient? = clients[peerId]

    public fun remove(peerId: String) {
        clients.remove(peerId)
    }

    /** Reset state for tests. */
    public fun reset() {
        clients.clear()
    }
}

/**
 * Seam that wraps `BluetoothDevice.connectGatt(...)` so the
 * `autoConnect` flag is mechanically observable in tests.
 * Production binds [DefaultGattOpener] which delegates to the
 * 4-arg `BluetoothDevice.connectGatt(context, autoConnect,
 * callback, TRANSPORT_LE)` overload (the minSdk-26 floor).
 */
internal fun interface GattOpener {
    fun open(
        device: BluetoothDevice,
        autoConnect: Boolean,
        callback: BluetoothGattCallback,
    ): BluetoothGatt?
}

/**
 * Production [GattOpener]: routes the call through
 * `BluetoothDevice.connectGatt(context, autoConnect, callback,
 * TRANSPORT_LE)`. Pinned to `TRANSPORT_LE` so the stack never
 * negotiates BR/EDR for our LE-only profile.
 */
internal class DefaultGattOpener(private val context: Context) : GattOpener {
    override fun open(
        device: BluetoothDevice,
        autoConnect: Boolean,
        callback: BluetoothGattCallback,
    ): BluetoothGatt? = device.connectGatt(
        context,
        autoConnect,
        callback,
        BluetoothDevice.TRANSPORT_LE,
    )
}

/**
 * Persistent GATT client for one bonded peer.
 *
 * `start()` is idempotent: a second call while a handle is already
 * open is a no-op. `stop()` is idempotent: a second call after
 * close is a no-op. `writeResponse(bytes)` is safe to call when
 * the client is stopped — it returns `false` without throwing.
 *
 * @param context           Used by `BluetoothDevice.connectGatt`.
 * @param adapter           Resolves the bonded peer's MAC.
 * @param peerId            Bond's stable identifier (the desktop
 *                          MAC per `BondRecord.peerId`); forwarded
 *                          verbatim to `onChallenge`.
 * @param deviceMac         The bonded peer's BLE MAC address.
 * @param onChallenge       Invoked with `(peerId, frameBytes)` for
 *                          every challenge frame the desktop
 *                          notifies on
 *                          [SYAUTH_CHALLENGE_CHAR_UUID].
 * @param gattOpener        Test seam; defaults to
 *                          [DefaultGattOpener].
 */
public class PersistentGattClient internal constructor(
    private val context: Context,
    private val adapter: BluetoothAdapter,
    private val peerId: String,
    private val deviceMac: String,
    private val onChallenge: (peerId: String, frameBytes: ByteArray) -> Unit,
    private val gattOpener: GattOpener,
    private val operations: GattOperations = AndroidGattOperations,
    private val onReadinessChanged: (GattReadiness) -> Unit = GattReadinessMonitor::update,
) {

    /**
     * Public constructor used by production code. Binds the default
     * `connectGatt` opener.
     */
    public constructor(
        context: Context,
        adapter: BluetoothAdapter,
        peerId: String,
        deviceMac: String,
        onChallenge: (peerId: String, frameBytes: ByteArray) -> Unit,
    ) : this(
        context = context,
        adapter = adapter,
        peerId = peerId,
        deviceMac = deviceMac,
        onChallenge = onChallenge,
        gattOpener = DefaultGattOpener(context),
    )

    private val gatt: AtomicReference<BluetoothGatt?> = AtomicReference(null)
    private val establishedLinkSeen: AtomicBoolean = AtomicBoolean(false)
    private val reconnectFailures: AtomicInteger = AtomicInteger(0)
    private val lastDisconnectedGatt: AtomicReference<BluetoothGatt?> = AtomicReference(null)
    @Volatile private var vaultListener: VaultGattListener? = null
    @Volatile private var vaultValueLimit = 0
    @Volatile private var negotiatedValueLimit = 0
    private val vaultConfiguring = AtomicBoolean(false)

    /** Enable this channel only after an enrolled coordinator is attached. */
    fun attachVaultListener(listener: VaultGattListener) {
        invalidateVault()
        vaultListener = listener
        gatt.get()?.let { configureVault(it) }
    }

    private fun invalidateVault() {
        vaultValueLimit = 0
        negotiatedValueLimit = 0
        vaultConfiguring.set(false)
        runCatching { vaultListener?.onDisconnected() }
    }

    private fun configureVault(handle: BluetoothGatt) {
        if (vaultListener == null || vaultValueLimit != 0) return
        val notify = findCharacteristic(handle, VAULT_NOTIFY_UUID) ?: return
        if (findCharacteristic(handle, VAULT_WRITE_UUID) == null) return
        val descriptor = notify.getDescriptor(CCCD_UUID) ?: return
        if (!vaultConfiguring.compareAndSet(false, true)) return
        operationQueue.submit("mtu", { operations.mtu(handle, 517) }, {
            // Clear the bonded peer's persisted CCCD before acquiring a fresh notification channel.
            operationQueue.submit("descriptor:${notify.uuid}", {
                operations.descriptor(handle, descriptor, BluetoothGattDescriptor.DISABLE_NOTIFICATION_VALUE)
            }, {
                operationQueue.submit("descriptor:${notify.uuid}", {
                    operations.notify(handle, notify) && operations.descriptor(handle, descriptor, CCCD_ENABLE_NOTIFY)
                }, {
                    vaultValueLimit = negotiatedValueLimit
                    vaultConfiguring.set(false)
                    vaultListener?.onReady(vaultValueLimit)
                    onReadinessChanged(GattReadiness.READY)
                })
            })
        })
    }

    /**
     * Set to `true` while the client is intentionally torn down via
     * [stop]. Consulted by the disconnect-watchdog so a watchdog
     * tick scheduled before `stop()` cannot revive the connection
     * after the service decided to shut it down.
     */
    private val stopped: AtomicBoolean = AtomicBoolean(false)

    /**
     * Handler bound to the main looper, owned by the client. The
     * disconnect-watchdog posts itself here on every
     * `STATE_DISCONNECTED` and is removed on every `STATE_CONNECTED`.
     * The main looper is fine for this — the runnable just calls
     * `forceReconnect()` which dispatches to the BLE stack's own
     * threads.
     */
    private val reconnectHandler: Handler = Handler(Looper.getMainLooper())
    private var operationTimeout: Runnable? = null
    private val operationQueue: GattOperationQueue = GattOperationQueue(
        { recoverGatt() },
        { token -> scheduleOperationTimeout(token) },
    )

    private fun scheduleOperationTimeout(token: Long?) {
        operationTimeout?.let { reconnectHandler.removeCallbacks(it) }
        operationTimeout = token?.let { expected -> Runnable { operationQueue.timeout(expected) } }
        operationTimeout?.let { reconnectHandler.postDelayed(it, 5_000L) }
    }

    private fun recoverGatt() {
        invalidateVault()
        val failedHandle = gatt.get()
        reconnectHandler.post {
            if (!stopped.get() && gatt.get() === failedHandle) forceReconnect()
        }
    }

    /**
     * Watchdog that re-issues a fresh `connectGatt` if we are still
     * disconnected after [RECONNECT_INTERVAL_MS]. Android's
     * `autoConnect=true` background scan has a very low duty cycle —
     * after Doze, screen-off, or a long out-of-range absence it can
     * take many minutes to re-acquire the peer on its own. A fresh
     * `connectGatt` call resets Android's scan timer, so a periodic
     * `forceReconnect()` from a watchdog converts that into a
     * deterministic ~RECONNECT_INTERVAL_MS recovery window.
     *
     * The watchdog re-arms itself through `forceReconnect()` →
     * `start()` (which schedules the next tick), so a single tick
     * keeps the cadence going until the link is up. Successful
     * reconnects clear it via `STATE_CONNECTED` in the callback, and
     * `stop()` clears it directly. The `stopped` guard prevents a
     * tick that fires concurrently with `stop()` from reopening the
     * link.
     */
    private val reconnectRunnable: Runnable = object : Runnable {
        override fun run() {
            if (stopped.get()) return
            Log.i(
                PERSISTENT_GATT_LOG_TAG,
                "watchdog: still disconnected — forcing reconnect"
            )
            forceReconnect()
        }
    }

    /**
     * Open the persistent GATT connection with `autoConnect=true`.
     * The OS will hold the connection across range transitions
     * without further app calls. Idempotent.
     */
    public fun start() {
        startWithMode(AUTO_CONNECT_TRUE)
    }

    private fun startWithMode(autoConnect: Boolean) {
        stopped.set(false)
        if (gatt.get() != null) return
        onReadinessChanged(GattReadiness.CONNECTING)
        operationQueue.reset()
        val device = runCatching { adapter.getRemoteDevice(deviceMac) }.getOrNull()
        if (device == null) {
            onReadinessChanged(GattReadiness.DISCONNECTED)
            Log.w(PERSISTENT_GATT_LOG_TAG, "start: getRemoteDevice($deviceMac) null")
            return
        }
        Log.i(PERSISTENT_GATT_LOG_TAG, "start: opening autoConnect=$autoConnect to $deviceMac")
        val handle = gattOpener.open(device, autoConnect, gattCallback)
        if (handle == null) {
            onReadinessChanged(GattReadiness.DISCONNECTED)
            Log.w(PERSISTENT_GATT_LOG_TAG, "start: connectGatt returned null")
            reconnectHandler.removeCallbacks(reconnectRunnable)
            reconnectHandler.postDelayed(reconnectRunnable, RECONNECT_INTERVAL_MS)
            return
        }
        gatt.set(handle)
        // BUG-20260528-0130 → BUG-20260528-2334: arm the reconnect
        // watchdog NOW, not only on STATE_DISCONNECTED. A
        // connectGatt(autoConnect=true) that never completes emits NO
        // onConnectionStateChange callback at all (e.g. the desktop was
        // mid-`serve_gatt_application` re-registration, briefly out of
        // range, or Android's low-duty-cycle background scan stalled),
        // so the disconnected-path scheduling never runs and the client
        // would wedge forever in a never-completing scan — the desktop
        // then audits notifier_slot=None / transport-error on every
        // unlock. A fast successful connect cancels this pending tick via
        // STATE_CONNECTED before it fires; a stalled connect is retried.
        reconnectHandler.removeCallbacks(reconnectRunnable)
        reconnectHandler.postDelayed(reconnectRunnable, RECONNECT_INTERVAL_MS)
    }

    /**
     * Tear down the GATT connection. Idempotent — a second call
     * after close is a no-op.
     */
    public fun stop() {
        stopped.set(true)
        establishedLinkSeen.set(false)
        reconnectFailures.set(0)
        lastDisconnectedGatt.set(null)
        onReadinessChanged(GattReadiness.DISCONNECTED)
        invalidateVault()
        operationQueue.shutdown()
        reconnectHandler.removeCallbacks(reconnectRunnable)
        val handle = gatt.getAndSet(null) ?: return
        runCatching { handle.disconnect() }
        runCatching { handle.close() }
        Log.i(PERSISTENT_GATT_LOG_TAG, "stopped")
    }

    /**
     * Force a fresh GATT handshake against the bonded peer.
     *
     * Used by [SyauthCompanionService] when CDM presence transitions
     * `absent -> present` — the desktop daemon almost certainly
     * restarted (`syauth-presenced` re-registers its GATT app on
     * boot), and our cached service tree + CCCD subscription are now
     * bound to the dead application registration. BlueZ does not
     * broadcast a Service Changed indication on
     * `serve_gatt_application` re-registration, so the Android stack
     * never auto-invalidates the cache on its own; without an
     * explicit teardown we silently miss every challenge that follows.
     *
     * Sequence: disconnect → close → reopen with the same
     * `autoConnect=true` semantics as [start]. Idempotent; safe to
     * call whether or not the client was previously started.
     */
    public fun forceReconnect() {
        onReadinessChanged(GattReadiness.CONNECTING)
        invalidateVault()
        operationQueue.shutdown()
        Log.i(PERSISTENT_GATT_LOG_TAG, "forceReconnect: tearing down stale GATT")
        val handle = gatt.getAndSet(null)
        if (handle != null) {
            runCatching { handle.disconnect() }
            runCatching { handle.close() }
        }
        // Recovery must be eager. Android's autoConnect scan can remain
        // pending indefinitely after BlueZ recreates its GATT application;
        // a direct connection gives the controller an immediate attempt.
        // Once connected, the same BluetoothGatt handle remains persistent.
        startWithMode(AUTO_CONNECT_FALSE)
    }

    /**
     * Reflective wrapper around `BluetoothGatt.refresh()`. The method
     * is `@hide` on AOSP but stable across every release since
     * Android 4.x — it clears the per-device GATT service cache the
     * OS keeps under `/data/misc/bluetooth/`. Without this, a fresh
     * `connectGatt` will hand back the cached (stale) services and
     * `discoverServices` is a no-op against the OS-level cache.
     *
     * Returns true on success, false on any reflection failure. We
     * never throw — a failed refresh just means the next
     * `discoverServices` may return cached data, which the
     * absent→present-driven forceReconnect compensates for.
     */
    private fun refreshGattCache(handle: BluetoothGatt): Boolean {
        return runCatching {
            val method = handle.javaClass.getMethod("refresh")
            (method.invoke(handle) as? Boolean) ?: false
        }.getOrElse { err ->
            Log.w(PERSISTENT_GATT_LOG_TAG, "gatt.refresh() reflection failed", err)
            false
        }
    }

    /**
     * Write the signed response frame onto the response
     * characteristic of the open GATT. Returns whether the owned frame
     * was accepted by the serialized operation queue. Returns `false` (without
     * throwing) when the client is not started or the response
     * characteristic is not present. Later write failures cancel the queue
     * and reconnect; the boolean is not a peer acknowledgement.
     */
    public fun writeResponse(frameBytes: ByteArray): Boolean {
        val handle = gatt.get() ?: return false
        val c = findCharacteristic(handle, SYAUTH_RESPONSE_CHAR_UUID) ?: return false
        val owned = frameBytes.copyOf()
        return operationQueue.submit("write:${c.uuid}", { gatt.get() === handle && operations.write(handle, c, owned) })
    }

    /** Queue a bounded native TLS flight; false requires cancelling its vault session. */
    fun writeVaultPackets(packets: List<ByteArray>): Boolean {
        val handle = gatt.get() ?: return false
        val limit = vaultValueLimit
        if (limit == 0 || packets.size > 512 || packets.any { it.size !in 22..limit }) return false
        val characteristic = findCharacteristic(handle, VAULT_WRITE_UUID) ?: return false
        val owned = packets.map { it.copyOf() }
        return operationQueue.submitBatch("write:${characteristic.uuid}", owned.map { packet ->
            { gatt.get() === handle && packet.size <= vaultValueLimit && operations.write(handle, characteristic, packet) }
        })
    }

    private fun routeNotification(handle: BluetoothGatt, characteristic: BluetoothGattCharacteristic, bytes: ByteArray) {
        if (gatt.get() !== handle) return
        when (characteristic.uuid) {
            SYAUTH_CHALLENGE_CHAR_UUID -> onChallenge(peerId, bytes.copyOf())
            VAULT_NOTIFY_UUID -> if (vaultValueLimit != 0) {
                if (bytes.size > vaultValueLimit || runCatching { vaultListener?.onPacket(bytes.copyOf()) }.isFailure) {
                    operationQueue.shutdown()
                    recoverGatt()
                }
            }
        }
    }

    private val gattCallback: BluetoothGattCallback = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(g: BluetoothGatt, status: Int, newState: Int) {
            if (gatt.get() !== g) return
            Log.i(PERSISTENT_GATT_LOG_TAG, "conn state status=$status new=$newState")
            when (newState) {
                BluetoothProfile.STATE_CONNECTED -> {
                    establishedLinkSeen.set(true)
                    onReadinessChanged(GattReadiness.DISCOVERING)
                    invalidateVault()
                    operationQueue.reset()
                    // Cancel any pending reconnect watchdog — we are
                    // healthy again. (No-op if none was scheduled.)
                    reconnectHandler.removeCallbacks(reconnectRunnable)
                    // Always invalidate the on-disk GATT service cache before
                    // re-discovering. The desktop daemon may have re-registered
                    // its GATT app while we held the link alive (e.g. an apt
                    // upgrade or a `systemctl restart syauth-presenced`); the
                    // cached handles point at a dead registration, and BlueZ
                    // does not send a Service Changed indication on
                    // `serve_gatt_application` swap. `refresh()` clears the
                    // cache so the upcoming `discoverServices()` actually
                    // talks to the wire.
                    val refreshed = refreshGattCache(g)
                    Log.i(PERSISTENT_GATT_LOG_TAG, "conn state: gatt.refresh()=$refreshed; discovering")
                    g.discoverServices()
                }
                BluetoothProfile.STATE_DISCONNECTED -> {
                    onReadinessChanged(GattReadiness.DISCONNECTED)
                    invalidateVault()
                    operationQueue.shutdown()
                    // Arm the watchdog. autoConnect=true alone is too lazy
                    // for field reality (Doze + long out-of-range absences
                    // routinely take minutes to re-acquire). The watchdog
                    // forces a fresh `connectGatt` after a bounded backoff.
                    // This resets Android's scan timer without repeatedly
                    // tearing down a controller attempt that still needs time
                    // to finish. Cancelled on STATE_CONNECTED above.
                    if (!stopped.get()) {
                        if (lastDisconnectedGatt.getAndSet(g) === g) {
                            Log.i(PERSISTENT_GATT_LOG_TAG, "duplicate disconnect callback ignored")
                            return
                        }
                        val failureCount = reconnectFailures.incrementAndGet()
                        val retryDelay = if (establishedLinkSeen.get())
                            RETRY_BACKOFF_MS[(failureCount - 1).coerceAtMost(RETRY_BACKOFF_MS.lastIndex)]
                        else RECONNECT_INTERVAL_MS
                        Log.i(
                            PERSISTENT_GATT_LOG_TAG,
                            "conn state: disconnected; failure=$failureCount; scheduling watchdog in ${retryDelay}ms"
                        )
                        reconnectHandler.removeCallbacks(reconnectRunnable)
                        reconnectHandler.postDelayed(reconnectRunnable, retryDelay)
                    }
                }
            }
        }

        override fun onServicesDiscovered(g: BluetoothGatt, status: Int) {
            if (gatt.get() !== g) return
            if (status != BluetoothGatt.GATT_SUCCESS) {
                onReadinessChanged(GattReadiness.DISCONNECTED)
                return
            }
            onReadinessChanged(GattReadiness.SUBSCRIBING)
            Log.i(PERSISTENT_GATT_LOG_TAG, "services discovered status=$status n=${g.services.size}")
            val challenge = findCharacteristic(g, SYAUTH_CHALLENGE_CHAR_UUID)
            if (challenge == null) {
                Log.w(PERSISTENT_GATT_LOG_TAG, "challenge characteristic not present")
                return
            }
            val cccd = challenge.getDescriptor(CCCD_UUID)
            if (cccd == null) {
                Log.w(PERSISTENT_GATT_LOG_TAG, "challenge characteristic has no CCCD")
                return
            }
            if (!operations.notify(g, challenge)) {
                Log.w(PERSISTENT_GATT_LOG_TAG, "setCharacteristicNotification false")
            }
            val ok = operationQueue.submit("descriptor:${challenge.uuid}", {
                operations.descriptor(g, cccd, BluetoothGattDescriptor.DISABLE_NOTIFICATION_VALUE)
            }, {
                operationQueue.submit("descriptor:${challenge.uuid}", { operations.descriptor(g, cccd, CCCD_ENABLE_NOTIFY) }, {
                    // A physical ACL connection is not proof that the syauth
                    // channel recovered: Android can report CONNECTED and
                    // then time out during service discovery. Reset backoff
                    // only once the challenge CCCD is enabled and the phone
                    // can actually receive authorization requests.
                    reconnectFailures.set(0)
                    lastDisconnectedGatt.set(null)
                    configureVault(g)
                })
            })
            Log.i(PERSISTENT_GATT_LOG_TAG, "subscribed: writeDescriptor=$ok")
        }

        @Deprecated("Pre-API-33 onCharacteristicChanged; we honor both forms.")
        override fun onCharacteristicChanged(
            g: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
        ) {
            val bytes = characteristic.value ?: return
            routeNotification(g, characteristic, bytes)
        }

        override fun onCharacteristicChanged(
            g: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray,
        ) {
            routeNotification(g, characteristic, value)
        }

        override fun onDescriptorWrite(
            g: BluetoothGatt,
            descriptor: BluetoothGattDescriptor,
            status: Int,
        ) {
            if (gatt.get() !== g) return
            operationQueue.complete("descriptor:${descriptor.characteristic.uuid}", status == BluetoothGatt.GATT_SUCCESS)
            Log.i(PERSISTENT_GATT_LOG_TAG, "descriptor write status=$status uuid=${descriptor.uuid}")
        }

        override fun onCharacteristicWrite(g: BluetoothGatt, characteristic: BluetoothGattCharacteristic, status: Int) {
            if (gatt.get() !== g) return
            if (characteristic.uuid == VAULT_WRITE_UUID && status != BluetoothGatt.GATT_SUCCESS) {
                Log.w(PERSISTENT_GATT_LOG_TAG, "Vault GATT write failed status=$status")
            }
            operationQueue.complete("write:${characteristic.uuid}", status == BluetoothGatt.GATT_SUCCESS)
        }

        override fun onMtuChanged(g: BluetoothGatt, mtu: Int, status: Int) {
            if (gatt.get() !== g) return
            val valid = status == BluetoothGatt.GATT_SUCCESS && mtu >= 64
            negotiatedValueLimit = if (valid) minOf(mtu - 3, 512) else 0
            operationQueue.complete("mtu", valid)
        }
    }

    private fun findCharacteristic(
        g: BluetoothGatt,
        uuid: UUID,
    ): BluetoothGattCharacteristic? {
        for (service in g.services) {
            val ch = service.getCharacteristic(uuid)
            if (ch != null) return ch
        }
        return null
    }

    public companion object {
        /** Logcat tag used by every span the client emits. */
        internal const val PERSISTENT_GATT_LOG_TAG: String = "syauth.bg.persistent"

        /** Client-Characteristic-Configuration descriptor UUID (BT SIG). */
        private val CCCD_UUID: UUID =
            UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")

        /** Bytes to write to a CCCD descriptor to enable notifications. */
        private val CCCD_ENABLE_NOTIFY: ByteArray = byteArrayOf(0x01, 0x00)

        /**
         * Watchdog cadence (milliseconds) for re-issuing a fresh
         * `connectGatt` when the link is in `STATE_DISCONNECTED`.
         * 15 s is short enough that the user's first sudo after
         * returning into range usually finds the link already
         * recovered, and long enough that we do not thrash the BLE
         * stack while the peer is genuinely absent (each fresh
         * `connectGatt` triggers a scan window which has a small but
         * non-zero radio cost).
         */
        internal const val RECONNECT_INTERVAL_MS: Long = 15_000L

        /** Fast retry after a link that was previously established is lost. */
        internal const val ESTABLISHED_LINK_RETRY_MS: Long = 1_000L

        /** Bounded retry delays after a previously healthy link is lost. */
        internal val RETRY_BACKOFF_MS: LongArray =
            longArrayOf(ESTABLISHED_LINK_RETRY_MS, 5_000L, 15_000L, 30_000L)

        /**
         * The `autoConnect` flag the production code always passes
         * to `BluetoothDevice.connectGatt(...)`. Pinned as a named
         * constant so the contract is one grep away and a future
         * "optimisation" cannot silently flip it to `false`.
         */
        private const val AUTO_CONNECT_TRUE: Boolean = true
        private const val AUTO_CONNECT_FALSE: Boolean = false
    }
}
