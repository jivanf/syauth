package com.sy.syauth.android.bg

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest
import android.util.Log
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.DatagramPacket
import java.net.DatagramSocket
import java.net.Inet4Address
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.NetworkInterface
import java.net.Socket
import java.security.MessageDigest
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.atomic.AtomicBoolean
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec
import kotlin.concurrent.thread

public const val DEFAULT_WIFI_PORT: Int = 47291

internal object WifiProtocol {
    val MAGIC: ByteArray = byteArrayOf('S'.code.toByte(), 'Y'.code.toByte(), 'W'.code.toByte(), '1'.code.toByte())
    const val DISCOVER_REQ_TYPE: Byte = 0x01
    const val DISCOVER_RESP_TYPE: Byte = 0x02
    const val DISCOVER_NONCE_LEN: Int = 16
    const val HMAC_TAG_LEN: Int = 32
    const val DISCOVER_REQ_LEN: Int = 4 + 1 + DISCOVER_NONCE_LEN + HMAC_TAG_LEN
    const val DISCOVER_RESP_LEN: Int = 4 + 1 + DISCOVER_NONCE_LEN + 2 + HMAC_TAG_LEN

    val DISCOVER_REQ_DOMAIN: ByteArray = "syauth-wifi-discover-req-v1".toByteArray(Charsets.UTF_8)
    val DISCOVER_RESP_DOMAIN: ByteArray = "syauth-wifi-discover-resp-v1".toByteArray(Charsets.UTF_8)
    val CLIENT_AUTH_DOMAIN: ByteArray = "syauth-wifi-client-auth-v1".toByteArray(Charsets.UTF_8)
    val SERVER_AUTH_DOMAIN: ByteArray = "syauth-wifi-server-auth-v1".toByteArray(Charsets.UTF_8)

    const val MSG_SERVER_HELLO: Int = 0x01
    const val MSG_CLIENT_AUTH: Int = 0x02
    const val MSG_SERVER_AUTH: Int = 0x03
    const val MSG_PAM_CHALLENGE: Int = 0x10
    const val MSG_PAM_RESPONSE: Int = 0x11
    const val MSG_VAULT_PACKET: Int = 0x20
    const val MSG_PING: Int = 0x30
    const val MSG_PONG: Int = 0x31

    const val HANDSHAKE_NONCE_LEN: Int = 32
    const val MAX_WIFI_PAYLOAD: Int = 4096
    const val VAULT_VALUE_LIMIT: Int = 512

    fun hmacSha256(key: ByteArray, vararg parts: ByteArray): ByteArray {
        val mac = Mac.getInstance("HmacSHA256")
        mac.init(SecretKeySpec(key, "HmacSHA256"))
        for (part in parts) {
            mac.update(part)
        }
        return mac.doFinal()
    }

    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean = MessageDigest.isEqual(a, b)

    fun parseHostPort(spec: String, defaultPort: Int = DEFAULT_WIFI_PORT): Pair<String, Int>? {
        val trimmed = spec.trim()
        if (trimmed.isEmpty()) return null
        // Bracketed IPv6: [::1]:47291 or [::1]
        if (trimmed.startsWith("[")) {
            val close = trimmed.indexOf(']')
            if (close <= 1) return null
            val host = trimmed.substring(1, close)
            val rest = trimmed.substring(close + 1)
            if (rest.isEmpty()) return host to defaultPort
            if (!rest.startsWith(":")) return null
            val port = rest.substring(1).toIntOrNull() ?: return null
            if (port !in 1..65535) return null
            return host to port
        }
        val colon = trimmed.lastIndexOf(':')
        if (colon > 0 && trimmed.indexOf(':') == colon) {
            val host = trimmed.substring(0, colon).trim()
            val port = trimmed.substring(colon + 1).toIntOrNull() ?: return null
            if (host.isEmpty() || port !in 1..65535) return null
            return host to port
        }
        return trimmed to defaultPort
    }
}

public object WifiTransportClientRegistry {
    private val clients = ConcurrentHashMap<String, WifiTransportClient>()

    public fun put(peerId: String, client: WifiTransportClient) {
        clients[peerId] = client
    }

    public fun lookup(peerId: String): WifiTransportClient? = clients[peerId]

    public fun remove(peerId: String) {
        clients.remove(peerId)
    }

    public fun clear() {
        clients.clear()
    }
}

/**
 * Persistent mutually-authenticated Wi-Fi TCP transport for one bonded peer.
 *
 * Runs alongside [PersistentGattClient] inside [SyauthCompanionService] so
 * both PAM unlock and Bitwarden vault unlock work over Wi-Fi without requiring
 * Bluetooth to be connected.
 */
public class WifiTransportClient(
    private val context: Context?,
    private val peerId: String,
    private val bondKey: ByteArray,
    private val onChallenge: (peerId: String, frameBytes: ByteArray) -> Unit,
    private val manualHostProvider: () -> String = {
        context?.let { WifiSettingsStore.getManualHost(it) }.orEmpty()
    },
    private val onReadinessChanged: (WifiReadiness, String?) -> Unit = WifiReadinessMonitor::update,
) {
    private val running = AtomicBoolean(false)
    private val connected = AtomicBoolean(false)
    private val writeLock = Any()
    private val wakeLock = Object()
    private val random = SecureRandom()

    @Volatile private var activeSocket: Socket? = null
    @Volatile private var outboundQueue: LinkedBlockingQueue<Pair<Int, ByteArray>>? = null
    @Volatile private var workerThread: Thread? = null
    @Volatile private var writerThread: Thread? = null
    @Volatile private var pingThread: Thread? = null
    @Volatile private var vaultListener: VaultGattListener? = null
    @Volatile private var lastEndpoint: Pair<String, Int>? = null
    @Volatile private var networkCallback: ConnectivityManager.NetworkCallback? = null

    public fun attachVaultListener(listener: VaultGattListener?) {
        vaultListener = listener
    }

    public fun isConnected(): Boolean = connected.get()

    public fun start() {
        if (!running.compareAndSet(false, true)) return
        registerNetworkCallback()
        workerThread = thread(start = true, isDaemon = true, name = "syauth-wifi-$peerId") {
            runLoop()
        }
    }

    public fun reconnectNow() {
        lastEndpoint = null
        closeActiveSocket()
        synchronized(wakeLock) { wakeLock.notifyAll() }
    }

    public fun stop() {
        if (!running.compareAndSet(true, false)) return
        unregisterNetworkCallback()
        closeActiveSocket()
        synchronized(wakeLock) { wakeLock.notifyAll() }
        workerThread?.interrupt()
        workerThread = null
        writerThread?.interrupt()
        writerThread = null
        pingThread?.interrupt()
        pingThread = null
        connected.set(false)
        onReadinessChanged(WifiReadiness.DISCONNECTED, null)
    }

    public fun writeResponse(responseBytes: ByteArray): Boolean =
        writeFrame(WifiProtocol.MSG_PAM_RESPONSE, responseBytes)

    public fun writeVaultPackets(packets: List<ByteArray>): Boolean {
        for (packet in packets) {
            if (!writeFrame(WifiProtocol.MSG_VAULT_PACKET, packet)) return false
        }
        return true
    }

    private fun writeFrame(msgType: Int, payload: ByteArray): Boolean {
        if (!connected.get() || payload.size > WifiProtocol.MAX_WIFI_PAYLOAD) return false
        val queue = outboundQueue ?: return false
        return queue.offer(msgType to payload.copyOf())
    }

    private fun runLoop() {
        var backoffMs = INITIAL_BACKOFF_MS
        while (running.get()) {
            try {
                val target = resolveTarget()
                if (target == null) {
                    onReadinessChanged(WifiReadiness.DISCONNECTED, null)
                    sleepInterruptible(backoffMs)
                    backoffMs = (backoffMs * 2).coerceAtMost(MAX_BACKOFF_MS)
                    continue
                }
                val (host, port) = target
                onReadinessChanged(WifiReadiness.CONNECTING, "$host:$port")
                val ok = connectAndServe(host, port)
                if (ok) {
                    backoffMs = INITIAL_BACKOFF_MS
                } else {
                    lastEndpoint = null
                    sleepInterruptible(backoffMs)
                    backoffMs = (backoffMs * 2).coerceAtMost(MAX_BACKOFF_MS)
                }
            } catch (_: InterruptedException) {
                if (!running.get()) break
            } catch (e: Exception) {
                Log.w(SYAUTH_BG_LOG_TAG, "wifi loop error peer=$peerId: ${e.message}")
                lastEndpoint = null
                onReadinessChanged(WifiReadiness.DISCONNECTED, null)
                sleepInterruptible(backoffMs)
                backoffMs = (backoffMs * 2).coerceAtMost(MAX_BACKOFF_MS)
            }
        }
        onReadinessChanged(WifiReadiness.DISCONNECTED, null)
    }

    private fun resolveTarget(): Pair<String, Int>? {
        val manual = manualHostProvider().trim()
        if (manual.isNotEmpty()) {
            return WifiProtocol.parseHostPort(manual, DEFAULT_WIFI_PORT)
        }
        lastEndpoint?.let { return it }
        onReadinessChanged(WifiReadiness.DISCOVERING, null)
        return discoverOnLan()
    }

    private fun discoverOnLan(): Pair<String, Int>? {
        val nonce = ByteArray(WifiProtocol.DISCOVER_NONCE_LEN).also { random.nextBytes(it) }
        val tag = WifiProtocol.hmacSha256(bondKey, WifiProtocol.DISCOVER_REQ_DOMAIN, nonce)
        val req = ByteArray(WifiProtocol.DISCOVER_REQ_LEN)
        System.arraycopy(WifiProtocol.MAGIC, 0, req, 0, 4)
        req[4] = WifiProtocol.DISCOVER_REQ_TYPE
        System.arraycopy(nonce, 0, req, 5, WifiProtocol.DISCOVER_NONCE_LEN)
        System.arraycopy(tag, 0, req, 5 + WifiProtocol.DISCOVER_NONCE_LEN, WifiProtocol.HMAC_TAG_LEN)

        val targets = linkedSetOf<InetAddress>()
        runCatching { targets.add(InetAddress.getByName("255.255.255.255")) }
        runCatching {
            val ifaces = NetworkInterface.getNetworkInterfaces()
            while (ifaces != null && ifaces.hasMoreElements()) {
                val iface = ifaces.nextElement()
                if (!iface.isUp || iface.isLoopback) continue
                for (addr in iface.interfaceAddresses) {
                    if (addr.address is Inet4Address) {
                        addr.broadcast?.let { targets.add(it) }
                    }
                }
            }
        }

        DatagramSocket().use { sock ->
            sock.broadcast = true
            sock.soTimeout = DISCOVER_TIMEOUT_MS
            for (dest in targets) {
                runCatching {
                    sock.send(DatagramPacket(req, req.size, dest, DEFAULT_WIFI_PORT))
                }
            }
            val deadline = System.currentTimeMillis() + DISCOVER_TIMEOUT_MS
            val buf = ByteArray(128)
            while (running.get()) {
                val remaining = (deadline - System.currentTimeMillis()).toInt()
                if (remaining <= 0) break
                sock.soTimeout = remaining
                val packet = DatagramPacket(buf, buf.size)
                try {
                    sock.receive(packet)
                } catch (_: Exception) {
                    break
                }
                if (packet.length != WifiProtocol.DISCOVER_RESP_LEN) continue
                if (!buf.copyOfRange(0, 4).contentEquals(WifiProtocol.MAGIC)) continue
                if (buf[4] != WifiProtocol.DISCOVER_RESP_TYPE) continue
                val respNonce = buf.copyOfRange(5, 5 + WifiProtocol.DISCOVER_NONCE_LEN)
                if (!respNonce.contentEquals(nonce)) continue
                val portBytes = buf.copyOfRange(5 + WifiProtocol.DISCOVER_NONCE_LEN, 5 + WifiProtocol.DISCOVER_NONCE_LEN + 2)
                val port = ((portBytes[0].toInt() and 0xFF) shl 8) or (portBytes[1].toInt() and 0xFF)
                val respTag = buf.copyOfRange(5 + WifiProtocol.DISCOVER_NONCE_LEN + 2, WifiProtocol.DISCOVER_RESP_LEN)
                val expected = WifiProtocol.hmacSha256(bondKey, WifiProtocol.DISCOVER_RESP_DOMAIN, nonce, portBytes)
                if (!WifiProtocol.constantTimeEquals(expected, respTag)) continue
                val host = packet.address.hostAddress ?: continue
                return host to port
            }
        }
        return null
    }

    private fun connectAndServe(host: String, port: Int): Boolean {
        val socket = Socket()
        var sessionEstablished = false
        try {
            socket.tcpNoDelay = true
            socket.keepAlive = true
            socket.connect(InetSocketAddress(host, port), CONNECT_TIMEOUT_MS)
            socket.soTimeout = HANDSHAKE_TIMEOUT_MS

            val input = DataInputStream(BufferedInputStream(socket.getInputStream()))
            val output = DataOutputStream(BufferedOutputStream(socket.getOutputStream()))

            // 1. Read SERVER_HELLO
            val (helloType, serverNonce) = readFrame(input)
            if (helloType != WifiProtocol.MSG_SERVER_HELLO || serverNonce.size != WifiProtocol.HANDSHAKE_NONCE_LEN) {
                return false
            }

            // 2. Send CLIENT_AUTH
            val clientNonce = ByteArray(WifiProtocol.HANDSHAKE_NONCE_LEN).also { random.nextBytes(it) }
            val peerBytes = peerId.toByteArray(Charsets.UTF_8)
            val clientTag = WifiProtocol.hmacSha256(
                bondKey,
                WifiProtocol.CLIENT_AUTH_DOMAIN,
                serverNonce,
                clientNonce,
                peerBytes,
            )
            val authPayload = ByteArray(WifiProtocol.HANDSHAKE_NONCE_LEN + 1 + peerBytes.size + WifiProtocol.HMAC_TAG_LEN)
            System.arraycopy(clientNonce, 0, authPayload, 0, WifiProtocol.HANDSHAKE_NONCE_LEN)
            authPayload[WifiProtocol.HANDSHAKE_NONCE_LEN] = peerBytes.size.toByte()
            System.arraycopy(peerBytes, 0, authPayload, WifiProtocol.HANDSHAKE_NONCE_LEN + 1, peerBytes.size)
            System.arraycopy(clientTag, 0, authPayload, WifiProtocol.HANDSHAKE_NONCE_LEN + 1 + peerBytes.size, WifiProtocol.HMAC_TAG_LEN)

            output.writeByte(WifiProtocol.MSG_CLIENT_AUTH)
            output.writeShort(authPayload.size)
            output.write(authPayload)
            output.flush()

            // 3. Read SERVER_AUTH
            val (authType, serverAuth) = readFrame(input)
            if (authType != WifiProtocol.MSG_SERVER_AUTH || serverAuth.size != WifiProtocol.HMAC_TAG_LEN + 1) {
                return false
            }
            val serverTag = serverAuth.copyOfRange(0, WifiProtocol.HMAC_TAG_LEN)
            val expectedServerTag = WifiProtocol.hmacSha256(
                bondKey,
                WifiProtocol.SERVER_AUTH_DOMAIN,
                serverNonce,
                clientNonce,
                peerBytes,
            )
            if (!WifiProtocol.constantTimeEquals(expectedServerTag, serverTag)) {
                return false
            }
            val vaultEnabled = serverAuth[WifiProtocol.HMAC_TAG_LEN].toInt() == 1

            socket.soTimeout = IDLE_READ_TIMEOUT_MS
            val queue = LinkedBlockingQueue<Pair<Int, ByteArray>>(OUTBOUND_QUEUE_CAPACITY)
            synchronized(writeLock) {
                activeSocket = socket
                outboundQueue = queue
                connected.set(true)
            }
            sessionEstablished = true
            lastEndpoint = host to port
            onReadinessChanged(WifiReadiness.READY, "$host:$port")
            Log.i(SYAUTH_BG_LOG_TAG, "wifi connected peer=$peerId endpoint=$host:$port vault=$vaultEnabled")

            val writer = thread(start = true, isDaemon = true, name = "syauth-wifi-write-$peerId") {
                try {
                    while (running.get() && connected.get() && activeSocket === socket) {
                        val (msgType, payload) = queue.take()
                        output.writeByte(msgType)
                        output.writeShort(payload.size)
                        if (payload.isNotEmpty()) output.write(payload)
                        output.flush()
                    }
                } catch (_: InterruptedException) {
                    // Normal shutdown
                } catch (e: Exception) {
                    Log.w(SYAUTH_BG_LOG_TAG, "wifi write failed peer=$peerId: ${e.javaClass.simpleName}: ${e.message}")
                    closeActiveSocket()
                }
            }
            writerThread = writer

            if (vaultEnabled) {
                runCatching { vaultListener?.onReady(WifiProtocol.VAULT_VALUE_LIMIT) }
            }

            val pinger = thread(start = true, isDaemon = true, name = "syauth-wifi-ping-$peerId") {
                try {
                    while (running.get() && connected.get() && activeSocket === socket) {
                        Thread.sleep(PING_INTERVAL_MS)
                        if (!writeFrame(WifiProtocol.MSG_PING, ByteArray(0))) break
                    }
                } catch (_: InterruptedException) {
                    // Normal shutdown
                }
            }
            pingThread = pinger

            while (running.get()) {
                val (msgType, payload) = readFrame(input)
                when (msgType) {
                    WifiProtocol.MSG_PAM_CHALLENGE -> {
                        runCatching { onChallenge(peerId, payload) }
                            .onFailure { Log.w(SYAUTH_BG_LOG_TAG, "wifi onChallenge failed: ${it.message}") }
                    }
                    WifiProtocol.MSG_VAULT_PACKET -> {
                        runCatching { vaultListener?.onPacket(payload) }
                    }
                    WifiProtocol.MSG_PING -> {
                        writeFrame(WifiProtocol.MSG_PONG, payload)
                    }
                    WifiProtocol.MSG_PONG -> Unit
                }
            }
            return true
        } catch (e: Exception) {
            Log.d(SYAUTH_BG_LOG_TAG, "wifi connection closed peer=$peerId: ${e.message}")
            return sessionEstablished
        } finally {
            connected.set(false)
            pingThread?.interrupt()
            pingThread = null
            writerThread?.interrupt()
            writerThread = null
            synchronized(writeLock) {
                if (activeSocket === socket) {
                    activeSocket = null
                    outboundQueue = null
                }
            }
            runCatching { socket.close() }
            if (sessionEstablished) {
                runCatching { vaultListener?.onDisconnected() }
                onReadinessChanged(WifiReadiness.DISCONNECTED, null)
            }
        }
    }

    private fun readFrame(input: DataInputStream): Pair<Int, ByteArray> {
        val msgType = input.readUnsignedByte()
        val len = input.readUnsignedShort()
        require(len <= WifiProtocol.MAX_WIFI_PAYLOAD) { "wifi frame too large: $len" }
        val payload = ByteArray(len)
        if (len > 0) input.readFully(payload)
        return msgType to payload
    }

    private fun closeActiveSocket() {
        val sock = synchronized(writeLock) {
            connected.set(false)
            outboundQueue = null
            activeSocket.also { activeSocket = null }
        }
        writerThread?.interrupt()
        runCatching { sock?.close() }
    }

    private fun sleepInterruptible(ms: Long) {
        synchronized(wakeLock) {
            if (!running.get()) return
            try {
                wakeLock.wait(ms)
            } catch (_: InterruptedException) {
                // Woken up
            }
        }
    }

    private fun registerNetworkCallback() {
        val ctx = context ?: return
        runCatching {
            val cm = ctx.getSystemService(ConnectivityManager::class.java) ?: return
            val request = NetworkRequest.Builder()
                .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
                .build()
            val cb = object : ConnectivityManager.NetworkCallback() {
                override fun onAvailable(network: Network) {
                    synchronized(wakeLock) { wakeLock.notifyAll() }
                }

                override fun onLost(network: Network) {
                    closeActiveSocket()
                }
            }
            cm.registerNetworkCallback(request, cb)
            networkCallback = cb
        }
    }

    private fun unregisterNetworkCallback() {
        val ctx = context ?: return
        val cb = networkCallback ?: return
        networkCallback = null
        runCatching {
            val cm = ctx.getSystemService(ConnectivityManager::class.java)
            cm?.unregisterNetworkCallback(cb)
        }
    }

    private companion object {
        const val CONNECT_TIMEOUT_MS = 4_000
        const val HANDSHAKE_TIMEOUT_MS = 5_000
        const val IDLE_READ_TIMEOUT_MS = 45_000
        const val PING_INTERVAL_MS = 15_000L
        const val DISCOVER_TIMEOUT_MS = 2_000
        const val INITIAL_BACKOFF_MS = 1_000L
        const val MAX_BACKOFF_MS = 15_000L
        const val OUTBOUND_QUEUE_CAPACITY = 128
    }
}
