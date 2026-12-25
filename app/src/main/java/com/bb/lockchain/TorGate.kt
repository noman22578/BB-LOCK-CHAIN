
package com.bb.lockchain

import android.content.Context
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import org.json.JSONObject
import java.net.URL
import java.util.concurrent.Executors
import java.util.concurrent.RejectedExecutionException
import java.util.concurrent.ThreadLocalRandom
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicLong
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.HttpsURLConnection

class TorGate(context: Context) {

    interface Listener {
        fun onTorVerified()
        fun onTorLost(reason: String)
    }

    companion object {
        private const val CHECK_URL =
            "https://check.torproject.org/api/ip"

        private const val CHECK_INTERVAL_MS = 30_000L
        private const val CHECK_JITTER_MS = 5_000L
        private const val VERIFICATION_TTL_MS = 40_000L

        private const val CONNECT_TIMEOUT_MS = 7_000
        private const val READ_TIMEOUT_MS = 7_000
        private const val MAX_RESPONSE_BYTES = 4096

        private const val MAX_FAILURES = 5
        private const val COOLDOWN_MS = 60_000L

        private const val INITIAL_BACKOFF_MS = 5_000L
        private const val MAX_BACKOFF_MS = 60_000L
    }

    private val appContext = context.applicationContext

    private val connectivity =
        appContext.getSystemService(
            Context.CONNECTIVITY_SERVICE
        ) as ConnectivityManager

    private val executor = Executors.newSingleThreadExecutor()
    private val handler = Handler(Looper.getMainLooper())

    private val started = AtomicBoolean(false)
    private val checking = AtomicBoolean(false)
    private val callbackRegistered = AtomicBoolean(false)

    // Invalidates results from older verification attempts.
    private val generation = AtomicLong(0L)

    // Allows stop/network changes to cancel the active HTTPS request.
    private val activeConnection =
        AtomicReference<HttpsURLConnection?>(null)

    @Volatile
    private var listener: Listener? = null

    @Volatile
    private var verifiedNetwork: Network? = null

    @Volatile
    private var checkingNetwork: Network? = null

    @Volatile
    private var verifiedAt = 0L

    @Volatile
    private var closed = false

    @Volatile
    private var failureCount = 0

    @Volatile
    private var cooldownUntil = 0L

    @Volatile
    private var nextRetryDelay = INITIAL_BACKOFF_MS

    // Accessed only on the main thread.
    private var announcedVerified = false

    private val periodicCheck = object : Runnable {
        override fun run() {
            if (closed || !started.get()) return
            verifyNow()
        }
    }

    private val networkMonitor =
        object : ConnectivityManager.NetworkCallback() {

            override fun onAvailable(network: Network) {
                invalidate("Network changed")
                scheduleImmediateVerification()
            }

            override fun onLost(network: Network) {
                if (
                    verifiedNetwork == network ||
                    checkingNetwork == network
                ) {
                    invalidate("VPN network disconnected")
                }

                scheduleImmediateVerification()
            }

            override fun onCapabilitiesChanged(
                network: Network,
                capabilities: NetworkCapabilities
            ) {
                val isRelevant =
                    verifiedNetwork == network ||
                    checkingNetwork == network

                if (isRelevant) {
                    val valid =
                        capabilities.hasTransport(
                            NetworkCapabilities.TRANSPORT_VPN
                        ) &&
                        capabilities.hasCapability(
                            NetworkCapabilities.NET_CAPABILITY_INTERNET
                        )

                    if (!valid) {
                        invalidate("VPN capability lost")
                    }
                }

                scheduleImmediateVerification()
            }

            override fun onUnavailable() {
                invalidate("No usable network")
            }
        }

    /**
     * Starts Tor verification.
     * The app must remain locked until onTorVerified().
     */
    fun start(listener: Listener) {
        if (closed) return

        this.listener = listener

        if (!started.compareAndSet(false, true)) {
            return
        }

        // Always notify the UI to remain locked initially.
        handler.post {
            if (closed || !started.get()) return@post

            announcedVerified = false
            this.listener?.onTorLost(
                "Waiting for Tor verification"
            )
        }

        try {
            connectivity.registerDefaultNetworkCallback(
                networkMonitor
            )

            callbackRegistered.set(true)

            verifyNow()

        } catch (_: SecurityException) {
            invalidate("Network permission unavailable")
            scheduleNextCheck(INITIAL_BACKOFF_MS)

        } catch (_: Exception) {
            invalidate("Network monitoring failed")
            scheduleNextCheck(INITIAL_BACKOFF_MS)
        }
    }

    /**
     * Returns true only if the previously verified VPN network
     * is still active and its verification has not expired.
     */
    fun isVerified(): Boolean {
        if (closed || !started.get()) return false

        val now = SystemClock.elapsedRealtime()

        if (now < cooldownUntil) return false

        val network = verifiedNetwork ?: return false

        if (now - verifiedAt > VERIFICATION_TTL_MS) {
            return false
        }

        return isCurrentVpn(network)
    }

    /**
     * State check only.
     * This does NOT intercept or block network requests.
     */
    fun isRequestAllowed(): Boolean {
        return isVerified()
    }

    private fun scheduleImmediateVerification() {
        if (closed || !started.get()) return

        handler.post {
            if (closed || !started.get()) return@post

            handler.removeCallbacks(periodicCheck)
            verifyNow()
        }
    }

    private fun verifyNow() {
        if (closed || !started.get()) return

        val now = SystemClock.elapsedRealtime()

        if (now < cooldownUntil) {
            invalidate("Tor verification cooldown active")
            scheduleNextCheck(cooldownUntil - now)
            return
        }

        if (!checking.compareAndSet(false, true)) {
            return
        }

        val attemptGeneration = generation.get()

        try {
            executor.execute {
                var result: Network? = null

                try {
                    result = verifyTorNetwork()
                } catch (_: Exception) {
                    result = null
                } finally {
                    checkingNetwork = null
                    checking.set(false)
                }

                val verifiedResult = result

                handler.post {
                    if (closed || !started.get()) return@post

                    // Reject stale results from older attempts.
                    if (generation.get() != attemptGeneration) {
                        return@post
                    }

                    if (verifiedResult == null) {
                        registerFailure()
                        invalidate("Tor verification failed")
                        scheduleNextCheck(nextRetryDelay)
                        return@post
                    }

                    if (!isCurrentVpn(verifiedResult)) {
                        registerFailure()
                        invalidate(
                            "VPN changed during verification"
                        )
                        scheduleNextCheck(nextRetryDelay)
                        return@post
                    }

                    failureCount = 0
                    nextRetryDelay = INITIAL_BACKOFF_MS
                    cooldownUntil = 0L

                    verifiedNetwork = verifiedResult
                    verifiedAt = SystemClock.elapsedRealtime()

                    if (!announcedVerified) {
                        announcedVerified = true
                        listener?.onTorVerified()
                    }

                    scheduleNextCheck(randomizedInterval())
                }
            }

        } catch (_: RejectedExecutionException) {
            checkingNetwork = null
            checking.set(false)

            handler.post {
                if (closed || !started.get()) return@post

                registerFailure()
                invalidate("Verification service unavailable")
                scheduleNextCheck(nextRetryDelay)
            }
        }
    }

    private fun randomizedInterval(): Long {
        val jitter = ThreadLocalRandom.current().nextLong(
            -CHECK_JITTER_MS,
            CHECK_JITTER_MS + 1
        )

        return (CHECK_INTERVAL_MS + jitter).coerceAtLeast(
            10_000L
        )
    }

    private fun scheduleNextCheck(delay: Long) {
        if (closed || !started.get()) return

        handler.removeCallbacks(periodicCheck)

        handler.postDelayed(
            periodicCheck,
            delay.coerceAtLeast(1_000L)
        )
    }

    private fun registerFailure() {
        if (closed) return

        failureCount++

        nextRetryDelay =
            (nextRetryDelay * 2).coerceAtMost(
                MAX_BACKOFF_MS
            )

        if (failureCount >= MAX_FAILURES) {
            cooldownUntil =
                SystemClock.elapsedRealtime() + COOLDOWN_MS

            verifiedNetwork = null
            verifiedAt = 0L

            nextRetryDelay = COOLDOWN_MS
        }
    }

    /**
     * Uses only the active VPN Network.
     * Never falls back to the default direct network.
     */
    private fun verifyTorNetwork(): Network? {
        if (closed) return null

        val network = connectivity.activeNetwork ?: return null

        if (!isVpnNetwork(network)) return null

        checkingNetwork = network

        if (!performTorCheck(network)) return null

        if (!isCurrentVpn(network)) return null

        return network
    }

    private fun performTorCheck(network: Network): Boolean {
        if (closed || !isCurrentVpn(network)) return false

        val url = URL(CHECK_URL)

        if (
            url.protocol != "https" ||
            !url.host.equals(
                "check.torproject.org",
                ignoreCase = true
            ) ||
            url.port != -1 ||
            url.userInfo != null ||
            url.query != null ||
            url.ref != null ||
            url.path != "/api/ip"
        ) {
            return false
        }

        val connection =
            network.openConnection(url) as? HttpsURLConnection
                ?: return false

        if (!activeConnection.compareAndSet(null, connection)) {
            connection.disconnect()
            return false
        }

        try {
            if (closed || !isCurrentVpn(network)) return false

            connection.requestMethod = "GET"
            connection.connectTimeout = CONNECT_TIMEOUT_MS
            connection.readTimeout = READ_TIMEOUT_MS

            connection.instanceFollowRedirects = false
            connection.useCaches = false
            connection.doInput = true

            connection.setRequestProperty(
                "Accept",
                "application/json"
            )

            connection.setRequestProperty(
                "Accept-Encoding",
                "identity"
            )

            connection.setRequestProperty(
                "Cache-Control",
                "no-store"
            )

            connection.setRequestProperty(
                "Pragma",
                "no-cache"
            )

            connection.connect()

            if (closed || !isCurrentVpn(network)) return false

            if (connection.responseCode != 200) return false

            val contentType =
                connection.contentType ?: return false

            if (
                !contentType.substringBefore(";")
                    .trim()
                    .equals(
                        "application/json",
                        ignoreCase = true
                    )
            ) {
                return false
            }

            val contentLength = connection.contentLengthLong

            if (
                contentLength > MAX_RESPONSE_BYTES ||
                contentLength == 0L
            ) {
                return false
            }

            val body = connection.inputStream.use { input ->
                val output = ByteArray(MAX_RESPONSE_BYTES + 1)
                var total = 0

                while (total < output.size) {
                    if (closed || !isCurrentVpn(network)) {
                        output.fill(0)
                        return false
                    }

                    val count = input.read(
                        output,
                        total,
                        output.size - total
                    )

                    if (count == -1) break

                    total += count
                }

                if (
                    total == 0 ||
                    total > MAX_RESPONSE_BYTES
                ) {
                    output.fill(0)
                    return false
                }

                output.copyOf(total).also {
                    output.fill(0)
                }
            }

            try {
                if (closed || !isCurrentVpn(network)) {
                    return false
                }

                val json = JSONObject(
                    String(body, Charsets.UTF_8)
                )

                return json.optBoolean("IsTor", false) &&
                    isCurrentVpn(network)

            } finally {
                body.fill(0)
            }

        } finally {
            connection.disconnect()
            activeConnection.compareAndSet(connection, null)
        }
    }

    private fun isVpnNetwork(network: Network): Boolean {
        return try {
            val capabilities =
                connectivity.getNetworkCapabilities(network)
                    ?: return false

            capabilities.hasTransport(
                NetworkCapabilities.TRANSPORT_VPN
            ) &&
            capabilities.hasCapability(
                NetworkCapabilities.NET_CAPABILITY_INTERNET
            )

        } catch (_: Exception) {
            false
        }
    }

    private fun isCurrentVpn(network: Network): Boolean {
        if (closed) return false

        return try {
            connectivity.activeNetwork == network &&
                isVpnNetwork(network)
        } catch (_: Exception) {
            false
        }
    }

    /**
     * Revokes authorization and cancels any active check.
     */
    private fun invalidate(reason: String) {
        if (closed) return

        generation.incrementAndGet()

        verifiedNetwork = null
        verifiedAt = 0L

        cancelActiveConnection()

        handler.post {
            if (closed) return@post

            if (announcedVerified) {
                announcedVerified = false
                listener?.onTorLost(reason)
            }
        }
    }

    private fun cancelActiveConnection() {
        val connection = activeConnection.getAndSet(null)

        try {
            connection?.disconnect()
        } catch (_: Exception) {
        }
    }

    /**
     * Stops monitoring, cancels active requests and closes the executor.
     * This instance cannot be restarted after stop().
     */
    fun stop() {
        if (closed) return

        closed = true
        started.set(false)

        generation.incrementAndGet()

        verifiedNetwork = null
        verifiedAt = 0L

        handler.removeCallbacksAndMessages(null)

        cancelActiveConnection()

        if (callbackRegistered.compareAndSet(true, false)) {
            try {
                connectivity.unregisterNetworkCallback(
                    networkMonitor
                )
            } catch (_: Exception) {
            }
        }

        executor.shutdownNow()
        listener = null
    }
}
