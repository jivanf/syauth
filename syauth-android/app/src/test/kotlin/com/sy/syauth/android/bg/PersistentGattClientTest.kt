// Roadmap item S-010 — Robolectric JVM tests for [PersistentGattClient].
//
// The four cases pin the DoD bullets from
// `specs/unlock-proximity/ROADMAP.md` Step S-010 verbatim:
//
//   1. `auto_connect_true_passed_to_connectGatt` — captures the
//      `autoConnect` argument the client passes through the
//      `GattOpener` seam. The seam exists because Robolectric 4.11.1
//      `ShadowBluetoothDevice` does not expose a `getAutoConnect()`
//      getter, so direct argument capture is the only mechanical
//      way to assert the contract.
//   2. `on_services_discovered_subscribes_via_cccd` — drives
//      `BluetoothGattCallback.onServicesDiscovered` and asserts the
//      challenge characteristic's CCCD descriptor's `value` equals
//      `CCCD_ENABLE_NOTIFY` after the production code has run.
//   3. `on_characteristic_changed_invokes_onChallenge` — pushes a
//      notify frame through the API-33+ override and asserts the
//      constructor's `onChallenge` lambda is invoked exactly once
//      with the constructor's `peerId` and the byte-for-byte
//      payload; a notify on a non-challenge UUID does NOT invoke
//      the callback.
//   4. `write_response_targets_response_characteristic` — calls
//      `writeResponse(bytes)` and asserts the response
//      characteristic's `value` was set to `bytes`. (The boolean
//      return is the result of `gatt.writeCharacteristic(c)`,
//      which under Robolectric returns false because no shadow
//      implements the call; the production code still returns the
//      stack's verdict verbatim.)
//
// Journey: specs/journeys/JOURNEY-S-010-persistent-gatt-client.md
package com.sy.syauth.android.bg

import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothProfile
import android.content.Context
import android.os.Looper
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.util.UUID
import java.util.concurrent.TimeUnit

private const val TEST_PEER_ID: String = "alex-desktop"
private const val TEST_DEVICE_MAC: String = "AA:BB:CC:DD:EE:FF"
private val TEST_CCCD_UUID: UUID =
    UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
private val TEST_CCCD_ENABLE_NOTIFY: ByteArray = byteArrayOf(0x01, 0x00)
private val TEST_SERVICE_UUID: UUID =
    UUID.fromString("5a4e8e3c-1c4c-4a17-9c81-d518a55a0001")

private class RecordingOpener(
    private val handle: BluetoothGatt?,
) : GattOpener {
    var openCalls: Int = 0
        private set
    var lastDevice: BluetoothDevice? = null
        private set
    var lastAutoConnect: Boolean? = null
        private set
    val autoConnectCalls: MutableList<Boolean> = mutableListOf()
    var lastCallback: BluetoothGattCallback? = null
        private set

    override fun open(
        device: BluetoothDevice,
        autoConnect: Boolean,
        callback: BluetoothGattCallback,
    ): BluetoothGatt? {
        openCalls += 1
        lastDevice = device
        lastAutoConnect = autoConnect
        autoConnectCalls += autoConnect
        lastCallback = callback
        return handle
    }

}

private class SequenceOpener(
    private val handles: ArrayDeque<BluetoothGatt>,
) : GattOpener {
    val openedHandles: MutableList<BluetoothGatt> = mutableListOf()
    var callback: BluetoothGattCallback? = null
        private set

    override fun open(
        device: BluetoothDevice,
        autoConnect: Boolean,
        callback: BluetoothGattCallback,
    ): BluetoothGatt? {
        this.callback = callback
        return handles.removeFirst().also(openedHandles::add)
    }
}

private fun ctx(): Context = ApplicationProvider.getApplicationContext()

private class RecordingGattOperations : GattOperations {
    var acceptWrites = true
    val writes = mutableListOf<ByteArray>()
    val descriptors = mutableListOf<UUID>()
    val mtus = mutableListOf<Int>()
    override fun write(g: BluetoothGatt, c: BluetoothGattCharacteristic, bytes: ByteArray): Boolean {
        writes.add(bytes.copyOf()); c.value = bytes; return acceptWrites
    }
    override fun descriptor(g: BluetoothGatt, d: BluetoothGattDescriptor, bytes: ByteArray): Boolean {
        descriptors.add(d.characteristic.uuid); d.value = bytes; return true
    }
    override fun mtu(g: BluetoothGatt, size: Int): Boolean { mtus.add(size); return true }
    override fun notify(g: BluetoothGatt, c: BluetoothGattCharacteristic): Boolean = true
}

private fun makeChallengeChar(): BluetoothGattCharacteristic {
    val c = BluetoothGattCharacteristic(
        SYAUTH_CHALLENGE_CHAR_UUID,
        BluetoothGattCharacteristic.PROPERTY_NOTIFY,
        BluetoothGattCharacteristic.PERMISSION_READ,
    )
    c.addDescriptor(
        BluetoothGattDescriptor(
            TEST_CCCD_UUID,
            BluetoothGattDescriptor.PERMISSION_READ
                or BluetoothGattDescriptor.PERMISSION_WRITE,
        )
    )
    return c
}

private fun makeResponseChar(): BluetoothGattCharacteristic =
    BluetoothGattCharacteristic(
        SYAUTH_RESPONSE_CHAR_UUID,
        BluetoothGattCharacteristic.PROPERTY_WRITE,
        BluetoothGattCharacteristic.PERMISSION_WRITE,
    )

private fun makeServiceWithBothChars(): BluetoothGattService {
    val service = BluetoothGattService(
        TEST_SERVICE_UUID,
        BluetoothGattService.SERVICE_TYPE_PRIMARY,
    )
    service.addCharacteristic(makeChallengeChar())
    service.addCharacteristic(makeResponseChar())
    return service
}

private fun newShadowGatt(): BluetoothGatt {
    val device = BluetoothAdapter.getDefaultAdapter()
        .getRemoteDevice(TEST_DEVICE_MAC)
    return org.robolectric.shadows.ShadowBluetoothGatt.newInstance(device)
}

private fun shadowGattAddService(
    gatt: BluetoothGatt,
    service: BluetoothGattService,
) {
    shadowOf(gatt).addDiscoverableService(service)
    // The shadow's `getServices()` reflects the `services` list, not
    // `discoverableServices`. Drive the shadow's `discoverServices`
    // so subsequent `gatt.services` returns the same list our
    // production code will inspect inside `onServicesDiscovered`.
    gatt.discoverServices()
}

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class PersistentGattClientTest {
    @Test
    fun failedCccdResetCannotEnableVault() {
        val rig = VaultRig()
        rig.callback.onMtuChanged(rig.handle, 247, BluetoothGatt.GATT_SUCCESS)
        rig.callback.onDescriptorWrite(rig.handle, rig.notify.getDescriptor(TEST_CCCD_UUID), BluetoothGatt.GATT_FAILURE)
        assertEquals(0, rig.valueLimit)
        assertEquals(listOf(VAULT_NOTIFY_UUID), rig.operations.descriptors)
        assertEquals(false, rig.client.writeVaultPackets(listOf(ByteArray(23))))
    }
    @Test
    fun vaultSubscriptionClearsPersistedCccdBeforeEnabling() {
        val rig = VaultRig()
        rig.callback.onMtuChanged(rig.handle, 247, BluetoothGatt.GATT_SUCCESS)
        val descriptor = rig.notify.getDescriptor(TEST_CCCD_UUID)
        assertArrayEquals(BluetoothGattDescriptor.DISABLE_NOTIFICATION_VALUE, descriptor.value)
        rig.callback.onDescriptorWrite(rig.handle, descriptor, BluetoothGatt.GATT_SUCCESS)
        assertArrayEquals(TEST_CCCD_ENABLE_NOTIFY, descriptor.value)
        assertEquals(0, rig.valueLimit)
        rig.callback.onDescriptorWrite(rig.handle, descriptor, BluetoothGatt.GATT_SUCCESS)
        assertEquals(244, rig.valueLimit)
    }
    @Test
    fun tooSmallMtuCannotEnableVaultOrAcceptPackets() {
        val rig = VaultRig()
        rig.ready(23)
        assertEquals(0, rig.valueLimit)
        rig.callback.onCharacteristicChanged(rig.handle, rig.notify, ByteArray(23))
        assertEquals(0, rig.packets.size)
        assertEquals(false, rig.client.writeVaultPackets(listOf(ByteArray(23))))
    }

    @Test
    fun legacyNotificationCallbackUsesTheSameVaultGate() {
        val rig = VaultRig()
        rig.ready()
        rig.notify.value = ByteArray(23) { 4 }
        rig.callback.onCharacteristicChanged(rig.handle, rig.notify)
        assertArrayEquals(ByteArray(23) { 4 }, rig.packets.single())
        rig.client.stop()
        rig.callback.onCharacteristicChanged(rig.handle, rig.notify)
        assertEquals(1, rig.packets.size)
    }
    @Test
    fun failedWriteImmediatelyDisablesVaultBeforeReconnectRuns() {
        val rig = VaultRig()
        rig.ready()
        rig.operations.acceptWrites = false
        assertEquals(false, rig.client.writeVaultPackets(listOf(ByteArray(23))))
        rig.callback.onCharacteristicChanged(rig.handle, rig.notify, ByteArray(23))
        assertEquals(0, rig.packets.size)
        assertEquals(0, rig.valueLimit)
    }
    @Test
    fun sameHandleReconnectRenegotiatesVaultAfterPamSubscription() {
        val rig = VaultRig()
        rig.ready()
        rig.callback.onConnectionStateChange(rig.handle, 0, BluetoothProfile.STATE_DISCONNECTED)
        rig.callback.onConnectionStateChange(rig.handle, 0, BluetoothProfile.STATE_CONNECTED)
        rig.callback.onServicesDiscovered(rig.handle, BluetoothGatt.GATT_SUCCESS)
        val challenge = rig.service.getCharacteristic(SYAUTH_CHALLENGE_CHAR_UUID)
        assertArrayEquals(BluetoothGattDescriptor.DISABLE_NOTIFICATION_VALUE, challenge.getDescriptor(TEST_CCCD_UUID).value)
        rig.callback.onDescriptorWrite(rig.handle, challenge.getDescriptor(TEST_CCCD_UUID), BluetoothGatt.GATT_SUCCESS)
        assertEquals(listOf(517), rig.operations.mtus)
        assertArrayEquals(TEST_CCCD_ENABLE_NOTIFY, challenge.getDescriptor(TEST_CCCD_UUID).value)
        rig.callback.onDescriptorWrite(rig.handle, challenge.getDescriptor(TEST_CCCD_UUID), BluetoothGatt.GATT_SUCCESS)
        assertEquals(listOf(517,517), rig.operations.mtus)
        rig.ready()
        assertEquals(244, rig.valueLimit)
    }
    @Test
    fun vaultWritesAreBoundedCopiedAndAcknowledgedOneAtATime() {
        val rig = VaultRig()
        assertEquals(false, rig.client.writeVaultPackets(listOf(byteArrayOf(1))))
        rig.ready()
        val first = ByteArray(23) { 1 }
        val second = ByteArray(23) { 2 }
        assertEquals(true, rig.client.writeVaultPackets(listOf(first, second)))
        second[0] = 9
        assertEquals(1, rig.operations.writes.size)
        val write = rig.service.getCharacteristic(VAULT_WRITE_UUID)
        rig.callback.onCharacteristicWrite(rig.handle, write, BluetoothGatt.GATT_SUCCESS)
        assertArrayEquals(ByteArray(23) { 2 }, rig.operations.writes[1])
        assertEquals(false, rig.client.writeVaultPackets(listOf(ByteArray(245))))
    }
    @Test
    fun vaultPacketsRequireReadyCurrentConnectionAndAreCopied() {
        val rig = VaultRig()
        val bytes = byteArrayOf(1,2,3)
        rig.callback.onCharacteristicChanged(rig.handle, rig.notify, bytes)
        assertEquals(0, rig.packets.size)
        rig.ready()
        rig.callback.onCharacteristicChanged(newShadowGatt(), rig.notify, bytes)
        assertEquals(0, rig.packets.size)
        rig.callback.onCharacteristicChanged(rig.handle, rig.notify, bytes)
        bytes[0] = 9
        assertArrayEquals(byteArrayOf(1,2,3), rig.packets.single())
        rig.callback.onConnectionStateChange(rig.handle, 0, BluetoothProfile.STATE_DISCONNECTED)
        rig.callback.onCharacteristicChanged(rig.handle, rig.notify, bytes)
        assertEquals(1, rig.packets.size)
        assertEquals(1, rig.disconnections)
    }
    @Test
    fun vaultSubscriptionWaitsForMtuAndDescriptorAcknowledgement() {
        val handle = newShadowGatt()
        val opener = RecordingOpener(handle)
        val operations = RecordingGattOperations()
        val service = makeServiceWithBothChars()
        val notify = BluetoothGattCharacteristic(VAULT_NOTIFY_UUID, BluetoothGattCharacteristic.PROPERTY_NOTIFY, 0)
        notify.addDescriptor(BluetoothGattDescriptor(TEST_CCCD_UUID, BluetoothGattDescriptor.PERMISSION_WRITE))
        service.addCharacteristic(notify)
        service.addCharacteristic(BluetoothGattCharacteristic(VAULT_WRITE_UUID, BluetoothGattCharacteristic.PROPERTY_WRITE, 0))
        shadowGattAddService(handle, service)
        var ready = 0
        val client = PersistentGattClient(ctx(), BluetoothAdapter.getDefaultAdapter(), TEST_PEER_ID,
            TEST_DEVICE_MAC, { _, _ -> }, opener, operations)
        client.start()
        client.attachVaultListener(object : VaultGattListener {
            override fun onReady(valueLimit: Int) { ready = valueLimit }
            override fun onPacket(packet: ByteArray) {}
            override fun onDisconnected() {}
        })
        assertEquals(listOf(517), operations.mtus)
        assertEquals(0, ready)
        opener.lastCallback!!.onMtuChanged(handle, 247, BluetoothGatt.GATT_SUCCESS)
        assertEquals(listOf(VAULT_NOTIFY_UUID), operations.descriptors)
        assertEquals(0, ready)
        opener.lastCallback!!.onDescriptorWrite(handle, notify.getDescriptor(TEST_CCCD_UUID), BluetoothGatt.GATT_SUCCESS)
        assertEquals(0, ready)
        opener.lastCallback!!.onDescriptorWrite(handle, notify.getDescriptor(TEST_CCCD_UUID), BluetoothGatt.GATT_SUCCESS)
        assertEquals(244, ready)
    }
    @Test
    fun responseWritesSerializeAndStaleConnectionCallbacksAreIgnored() {
        val handle = newShadowGatt()
        val opener = RecordingOpener(handle)
        val operations = RecordingGattOperations()
        val service = makeServiceWithBothChars()
        shadowGattAddService(handle, service)
        val client = PersistentGattClient(ctx(), BluetoothAdapter.getDefaultAdapter(), TEST_PEER_ID,
            TEST_DEVICE_MAC, { _, _ -> }, opener, operations)
        client.start()
        client.writeResponse(byteArrayOf(1))
        client.writeResponse(byteArrayOf(2))
        assertEquals(1, operations.writes.size)
        val characteristic = service.getCharacteristic(SYAUTH_RESPONSE_CHAR_UUID)
        opener.lastCallback!!.onCharacteristicWrite(newShadowGatt(), characteristic, BluetoothGatt.GATT_SUCCESS)
        assertEquals(1, operations.writes.size)
        opener.lastCallback!!.onCharacteristicWrite(handle, characteristic, BluetoothGatt.GATT_SUCCESS)
        assertEquals(2, operations.writes.size)
    }

    @Test
    fun null_gatt_handle_retries_after_bluetooth_is_reenabled() {
        val opener = RecordingOpener(handle = null)
        val client = PersistentGattClient(
            context = ctx(),
            adapter = BluetoothAdapter.getDefaultAdapter(),
            peerId = TEST_PEER_ID,
            deviceMac = TEST_DEVICE_MAC,
            onChallenge = { _, _ -> },
            gattOpener = opener,
        )

        client.start()
        assertEquals(1, opener.openCalls)
        shadowOf(Looper.getMainLooper())
            .idleFor(PersistentGattClient.RECONNECT_INTERVAL_MS, TimeUnit.MILLISECONDS)

        assertEquals("a null handle must not permanently wedge reconnect", 2, opener.openCalls)
        assertEquals(listOf(true, false), opener.autoConnectCalls)
    }

    @Test
    fun auto_connect_true_passed_to_connectGatt() {
        val handle = newShadowGatt()
        val opener = RecordingOpener(handle)
        val client = PersistentGattClient(
            context = ctx(),
            adapter = BluetoothAdapter.getDefaultAdapter(),
            peerId = TEST_PEER_ID,
            deviceMac = TEST_DEVICE_MAC,
            onChallenge = { _, _ -> },
            gattOpener = opener,
        )

        client.start()

        assertEquals(1, opener.openCalls)
        assertEquals(true, opener.lastAutoConnect)
        assertEquals(TEST_DEVICE_MAC, opener.lastDevice?.address)
        assertNotNull(opener.lastCallback)
    }

    @Test
    fun start_arms_reconnect_watchdog_without_state_callback() {
        // BUG-20260528-2334: a connectGatt(autoConnect=true) that never
        // completes emits NO onConnectionStateChange callback, so the
        // reconnect watchdog — which used to be armed only on
        // STATE_DISCONNECTED — was never scheduled and the client
        // wedged forever in a never-completing background scan. The
        // desktop then saw notifier_slot=None on every unlock. start()
        // must arm the watchdog itself so a stalled initial connect is
        // retried after RECONNECT_INTERVAL_MS with no user action.
        val handle = newShadowGatt()
        val opener = RecordingOpener(handle)
        val client = PersistentGattClient(
            context = ctx(),
            adapter = BluetoothAdapter.getDefaultAdapter(),
            peerId = TEST_PEER_ID,
            deviceMac = TEST_DEVICE_MAC,
            onChallenge = { _, _ -> },
            gattOpener = opener,
        )

        client.start()
        assertEquals("initial connectGatt issued", 1, opener.openCalls)

        // No connection callback fires (the autoConnect scan never
        // matches the peer). Advance the main looper past the watchdog
        // cadence — the watchdog must re-issue connectGatt on its own.
        shadowOf(Looper.getMainLooper())
            .idleFor(PersistentGattClient.RECONNECT_INTERVAL_MS, TimeUnit.MILLISECONDS)

        assertEquals(
            "watchdog re-issues connectGatt when the initial autoConnect never completes",
            2,
            opener.openCalls,
        )
        assertEquals(listOf(true, false), opener.autoConnectCalls)
    }

    @Test
    fun established_link_loss_retries_before_periodic_watchdog() {
        val handle = newShadowGatt()
        val opener = RecordingOpener(handle)
        val client = PersistentGattClient(
            context = ctx(),
            adapter = BluetoothAdapter.getDefaultAdapter(),
            peerId = TEST_PEER_ID,
            deviceMac = TEST_DEVICE_MAC,
            onChallenge = { _, _ -> },
            gattOpener = opener,
        )

        client.start()
        val callback = opener.lastCallback!!
        callback.onConnectionStateChange(handle, 0, BluetoothProfile.STATE_CONNECTED)
        callback.onConnectionStateChange(handle, 0, BluetoothProfile.STATE_DISCONNECTED)

        shadowOf(Looper.getMainLooper()).idleFor(
            PersistentGattClient.ESTABLISHED_LINK_RETRY_MS,
            TimeUnit.MILLISECONDS,
        )

        assertEquals("an established link loss retries immediately", 2, opener.openCalls)
        assertEquals(listOf(true, false), opener.autoConnectCalls)
    }

    @Test
    fun repeated_failures_back_off_deduplicate_and_reset_after_success() {
        val handles = ArrayDeque((1..8).map { newShadowGatt() })
        val opener = SequenceOpener(handles)
        val client = PersistentGattClient(
            context = ctx(),
            adapter = BluetoothAdapter.getDefaultAdapter(),
            peerId = TEST_PEER_ID,
            deviceMac = TEST_DEVICE_MAC,
            onChallenge = { _, _ -> },
            gattOpener = opener,
        )
        val looper = shadowOf(Looper.getMainLooper())

        client.start()
        val callback = opener.callback!!
        val healthy = opener.openedHandles.last()
        callback.onConnectionStateChange(healthy, 0, BluetoothProfile.STATE_CONNECTED)
        callback.onConnectionStateChange(healthy, 8, BluetoothProfile.STATE_DISCONNECTED)
        looper.idleFor(PersistentGattClient.ESTABLISHED_LINK_RETRY_MS, TimeUnit.MILLISECONDS)
        assertEquals(2, opener.openedHandles.size)

        val firstFailure = opener.openedHandles.last()
        callback.onConnectionStateChange(firstFailure, 147, BluetoothProfile.STATE_DISCONNECTED)
        callback.onConnectionStateChange(firstFailure, 133, BluetoothProfile.STATE_DISCONNECTED)
        looper.idleFor(PersistentGattClient.RETRY_BACKOFF_MS[1] - 1, TimeUnit.MILLISECONDS)
        assertEquals(2, opener.openedHandles.size)
        looper.idleFor(1, TimeUnit.MILLISECONDS)
        assertEquals(3, opener.openedHandles.size)

        val secondFailure = opener.openedHandles.last()
        callback.onConnectionStateChange(secondFailure, 147, BluetoothProfile.STATE_DISCONNECTED)
        looper.idleFor(PersistentGattClient.RETRY_BACKOFF_MS[2], TimeUnit.MILLISECONDS)
        assertEquals(4, opener.openedHandles.size)

        val thirdFailure = opener.openedHandles.last()
        callback.onConnectionStateChange(thirdFailure, 147, BluetoothProfile.STATE_DISCONNECTED)
        looper.idleFor(PersistentGattClient.RETRY_BACKOFF_MS[3], TimeUnit.MILLISECONDS)
        assertEquals(5, opener.openedHandles.size)

        val cappedFailure = opener.openedHandles.last()
        callback.onConnectionStateChange(cappedFailure, 147, BluetoothProfile.STATE_DISCONNECTED)
        looper.idleFor(PersistentGattClient.RETRY_BACKOFF_MS.last(), TimeUnit.MILLISECONDS)
        assertEquals(6, opener.openedHandles.size)

        val halfConnected = opener.openedHandles.last()
        callback.onConnectionStateChange(halfConnected, 0, BluetoothProfile.STATE_CONNECTED)
        callback.onConnectionStateChange(halfConnected, 8, BluetoothProfile.STATE_DISCONNECTED)
        looper.idleFor(PersistentGattClient.ESTABLISHED_LINK_RETRY_MS, TimeUnit.MILLISECONDS)
        assertEquals(
            "physical connection without subscription must preserve backoff",
            6,
            opener.openedHandles.size,
        )
        looper.idleFor(
            PersistentGattClient.RETRY_BACKOFF_MS.last() - PersistentGattClient.ESTABLISHED_LINK_RETRY_MS,
            TimeUnit.MILLISECONDS,
        )
        assertEquals(7, opener.openedHandles.size)

        val recovered = opener.openedHandles.last()
        val service = makeServiceWithBothChars()
        shadowGattAddService(recovered, service)
        callback.onConnectionStateChange(recovered, 0, BluetoothProfile.STATE_CONNECTED)
        callback.onServicesDiscovered(recovered, BluetoothGatt.GATT_SUCCESS)
        val challengeCccd = service.getCharacteristic(SYAUTH_CHALLENGE_CHAR_UUID)
            .getDescriptor(TEST_CCCD_UUID)
        callback.onDescriptorWrite(recovered, challengeCccd, BluetoothGatt.GATT_SUCCESS)
        callback.onDescriptorWrite(recovered, challengeCccd, BluetoothGatt.GATT_SUCCESS)
        callback.onConnectionStateChange(recovered, 8, BluetoothProfile.STATE_DISCONNECTED)
        looper.idleFor(PersistentGattClient.ESTABLISHED_LINK_RETRY_MS, TimeUnit.MILLISECONDS)
        assertEquals("completed subscription resets fast retry", 8, opener.openedHandles.size)
    }

    @Test
    fun on_services_discovered_subscribes_via_cccd() {
        val handle = newShadowGatt()
        val opener = RecordingOpener(handle)
        val service = makeServiceWithBothChars()
        shadowGattAddService(handle, service)

        val client = PersistentGattClient(
            context = ctx(),
            adapter = BluetoothAdapter.getDefaultAdapter(),
            peerId = TEST_PEER_ID,
            deviceMac = TEST_DEVICE_MAC,
            onChallenge = { _, _ -> },
            gattOpener = opener,
            operations = RecordingGattOperations(),
        )
        client.start()

        val callback = opener.lastCallback!!
        callback.onConnectionStateChange(
            handle,
            BluetoothGatt.GATT_SUCCESS,
            BluetoothProfile.STATE_CONNECTED,
        )
        callback.onServicesDiscovered(handle, BluetoothGatt.GATT_SUCCESS)

        val challenge = service.getCharacteristic(SYAUTH_CHALLENGE_CHAR_UUID)
        val cccd = challenge.getDescriptor(TEST_CCCD_UUID)
        assertNotNull("CCCD descriptor present", cccd)
        assertArrayEquals(BluetoothGattDescriptor.DISABLE_NOTIFICATION_VALUE, cccd.value)
        callback.onDescriptorWrite(handle, cccd, BluetoothGatt.GATT_SUCCESS)
        assertArrayEquals(TEST_CCCD_ENABLE_NOTIFY, cccd.value)
    }

    @Test
    fun on_characteristic_changed_invokes_onChallenge() {
        val handle = newShadowGatt()
        val opener = RecordingOpener(handle)
        val service = makeServiceWithBothChars()
        shadowGattAddService(handle, service)
        val payload = byteArrayOf(0x10, 0x20, 0x30, 0x40)
        var received: Pair<String, ByteArray>? = null

        val client = PersistentGattClient(
            context = ctx(),
            adapter = BluetoothAdapter.getDefaultAdapter(),
            peerId = TEST_PEER_ID,
            deviceMac = TEST_DEVICE_MAC,
            onChallenge = { peer, bytes -> received = peer to bytes },
            gattOpener = opener,
        )
        client.start()
        val callback = opener.lastCallback!!
        val challenge = service.getCharacteristic(SYAUTH_CHALLENGE_CHAR_UUID)

        callback.onCharacteristicChanged(handle, challenge, payload)

        assertNotNull("onChallenge fired", received)
        assertEquals(TEST_PEER_ID, received?.first)
        assertArrayEquals(payload, received?.second)

        // A notify on a non-challenge UUID must NOT invoke the callback.
        val resp = service.getCharacteristic(SYAUTH_RESPONSE_CHAR_UUID)
        received = null
        callback.onCharacteristicChanged(handle, resp, byteArrayOf(0x99.toByte()))
        assertEquals(null, received)
    }

    @Test
    fun write_response_targets_response_characteristic() {
        val handle = newShadowGatt()
        val opener = RecordingOpener(handle)
        val service = makeServiceWithBothChars()
        shadowGattAddService(handle, service)
        val payload = byteArrayOf(0x55, 0x66, 0x77, 0x77.toByte())

        val client = PersistentGattClient(
            context = ctx(),
            adapter = BluetoothAdapter.getDefaultAdapter(),
            peerId = TEST_PEER_ID,
            deviceMac = TEST_DEVICE_MAC,
            onChallenge = { _, _ -> },
            gattOpener = opener,
        )
        client.start()

        client.writeResponse(payload)

        val resp = service.getCharacteristic(SYAUTH_RESPONSE_CHAR_UUID)
        // The production code sets the characteristic value and
        // then calls `gatt.writeCharacteristic(c)`. Under
        // Robolectric the write itself is a no-op (no shadow), but
        // the `.value` assignment is observable here.
        assertArrayEquals(
            "response characteristic contains an owned copy of payload",
            payload,
            resp.value,
        )
    }
}

private class VaultRig {
    val handle = newShadowGatt()
    val opener = RecordingOpener(handle)
    val operations = RecordingGattOperations()
    val service = makeServiceWithBothChars()
    val notify = BluetoothGattCharacteristic(VAULT_NOTIFY_UUID, BluetoothGattCharacteristic.PROPERTY_NOTIFY, 0)
    val packets = mutableListOf<ByteArray>()
    var disconnections = 0
    var valueLimit = 0
    val client = PersistentGattClient(ctx(), BluetoothAdapter.getDefaultAdapter(), TEST_PEER_ID,
        TEST_DEVICE_MAC, { _, _ -> }, opener, operations)
    val callback get() = opener.lastCallback!!
    init {
        notify.addDescriptor(BluetoothGattDescriptor(TEST_CCCD_UUID, BluetoothGattDescriptor.PERMISSION_WRITE))
        service.addCharacteristic(notify)
        service.addCharacteristic(BluetoothGattCharacteristic(VAULT_WRITE_UUID, BluetoothGattCharacteristic.PROPERTY_WRITE, 0))
        shadowGattAddService(handle, service)
        client.start()
        client.attachVaultListener(object : VaultGattListener {
            override fun onReady(valueLimit: Int) { this@VaultRig.valueLimit = valueLimit }
            override fun onPacket(packet: ByteArray) { packets.add(packet) }
            override fun onDisconnected() { disconnections++; valueLimit = 0 }
        })
    }
    fun ready(mtu: Int = 247) {
        callback.onMtuChanged(handle, mtu, BluetoothGatt.GATT_SUCCESS)
        callback.onDescriptorWrite(handle, notify.getDescriptor(TEST_CCCD_UUID), BluetoothGatt.GATT_SUCCESS)
        callback.onDescriptorWrite(handle, notify.getDescriptor(TEST_CCCD_UUID), BluetoothGatt.GATT_SUCCESS)
    }
}
