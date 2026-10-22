package com.sy.syauth.android.bg

import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor

/** Platform boundary for serialized operations; tests replace only the radio. */
internal interface GattOperations {
    fun write(g: BluetoothGatt, c: BluetoothGattCharacteristic, bytes: ByteArray): Boolean
    fun descriptor(g: BluetoothGatt, d: BluetoothGattDescriptor, bytes: ByteArray): Boolean
    fun mtu(g: BluetoothGatt, size: Int): Boolean
    fun notify(g: BluetoothGatt, c: BluetoothGattCharacteristic): Boolean
}

internal object AndroidGattOperations : GattOperations {
    override fun write(g: BluetoothGatt, c: BluetoothGattCharacteristic, bytes: ByteArray): Boolean {
        c.writeType = BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
        c.value = bytes
        return g.writeCharacteristic(c)
    }
    override fun descriptor(g: BluetoothGatt, d: BluetoothGattDescriptor, bytes: ByteArray): Boolean {
        d.value = bytes
        return g.writeDescriptor(d)
    }
    override fun mtu(g: BluetoothGatt, size: Int): Boolean = g.requestMtu(size)
    override fun notify(g: BluetoothGatt, c: BluetoothGattCharacteristic): Boolean = g.setCharacteristicNotification(c, true)
}
