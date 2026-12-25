
package com.bb.lockchain.security

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.os.SystemClock
import android.provider.Settings
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.util.Base64
import com.bb.lockchain.TorGate
import org.json.JSONObject
import java.nio.ByteBuffer
import java.security.KeyStore
import java.security.MessageDigest
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

class DeviceIdentityManager(
    context: Context,
    private val torGate: TorGate
) {

    companion object {
        private const val KEYSTORE = "AndroidKeyStore"

        private const val PREFS = "bb_lock_chain_secure_state"
        private const val STATE_BLOB = "encrypted_state"

        private const val STORAGE_ALIAS =
            "bb_lock_chain_storage_aes_v1"

        private const val ROOT_PREFIX =
            "bb_lock_chain_root_"

        private const val AES = "AES/GCM/NoPadding"
        private const val HMAC = "HmacSHA256"

        private const val NONCE_BYTES = 32
        private const val SALT_BYTES = 32
        private const val ID_BYTES = 16
        private const val GCM_IV_BYTES = 12
        private const val GCM_TAG_BITS = 128

        private const val SESSION_TTL_MS =
            15L * 60L * 1000L

        private const val ONE_HOUR_MS =
            60L * 60L * 1000L

        private const val ONE_DAY_MS =
            24L * ONE_HOUR_MS

        private const val MAX_LOCK_CYCLES = 3
        private const val MAX_BACKOFF_MS = 5L * 60L * 1000L
        private const val CLOCK_TOLERANCE_MS = 5L * 60L * 1000L

        private const val PIN_DOMAIN = "BBLC|PIN|V2|"
        private const val SESSION_DOMAIN = "BBLC|SESSION|V6|ANDROID|"
        private const val CONVERSATION_DOMAIN =
            "BBLC|CONVERSATION|V6|ANDROID|"

        private const val STATE_VERSION = 2
    }

    private val appContext = context.applicationContext

    private val prefs = appContext.getSharedPreferences(
        PREFS,
        Context.MODE_PRIVATE
    )

    private val random = SecureRandom()

    @Volatile
    private var hardwareKey: SecretKey? = null

    @Volatile
    private var pinUnlocked = false

    private val activeSessions =
        mutableSetOf<SessionHandle>()

    private data class SecureState(
        var version: Int = STATE_VERSION,
        var epoch: Long = 1L,
        var rootAlias: String = "",
        var pinSalt: String = "",
        var pinVerifier: String = "",
        var failures: Int = 0,
        var lockCycles: Int = 0,
        var lockUntil: Long = 0L,
        var nextAttempt: Long = 0L,
        var requireReset: Boolean = false,
        var lastWall: Long = 0L,
        var lastElapsed: Long = 0L,
        var bootCount: Int = -1
    ) {
        fun toJson(): ByteArray {
            val json = JSONObject()
                .put("version", version)
                .put("epoch", epoch)
                .put("rootAlias", rootAlias)
                .put("pinSalt", pinSalt)
                .put("pinVerifier", pinVerifier)
                .put("failures", failures)
                .put("lockCycles", lockCycles)
                .put("lockUntil", lockUntil)
                .put("nextAttempt", nextAttempt)
                .put("requireReset", requireReset)
                .put("lastWall", lastWall)
                .put("lastElapsed", lastElapsed)
                .put("bootCount", bootCount)

            return json.toString().toByteArray(Charsets.UTF_8)
        }

        companion object {
            fun fromJson(bytes: ByteArray): SecureState {
                val j = JSONObject(
                    String(bytes, Charsets.UTF_8)
                )

                require(j.optInt("version") == STATE_VERSION) {
                    "STATE_VERSION_INVALID"
                }

                return SecureState(
                    version = j.getInt("version"),
                    epoch = j.getLong("epoch"),
                    rootAlias = j.optString("rootAlias"),
                    pinSalt = j.optString("pinSalt"),
                    pinVerifier = j.optString("pinVerifier"),
                    failures = j.optInt("failures"),
                    lockCycles = j.optInt("lockCycles"),
                    lockUntil = j.optLong("lockUntil"),
                    nextAttempt = j.optLong("nextAttempt"),
                    requireReset = j.optBoolean("requireReset"),
                    lastWall = j.optLong("lastWall"),
                    lastElapsed = j.optLong("lastElapsed"),
                    bootCount = j.optInt("bootCount", -1)
                )
            }
        }
    }

    class SessionHandle internal constructor(
        internal val nonce: ByteArray,
        internal val idBytes: ByteArray,
        internal val createdAt: Long,
        internal val epoch: Long
    ) {
        @Volatile
        internal var closed = false
    }

    private fun requireTor() {
        check(torGate.isVerified()) {
            "TOR_NOT_VERIFIED"
        }
    }

    private fun strongBoxAvailable(): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
            return false
        }

        return appContext.packageManager.hasSystemFeature(
            PackageManager.FEATURE_STRONGBOX_KEYSTORE
        )
    }

    private fun verifyStrongBoxKey(key: SecretKey): Boolean {
        return try {
            if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) {
                return false
            }

            val factory = SecretKeyFactory.getInstance(
                key.algorithm,
                KEYSTORE
            )

            val info = factory.getKeySpec(
                key,
                KeyInfo::class.java
            ) as KeyInfo

            info.securityLevel ==
                KeyProperties.SECURITY_LEVEL_STRONGBOX

        } catch (_: Exception) {
            false
        }
    }

    private fun randomBytes(size: Int): ByteArray {
        return ByteArray(size).also {
            random.nextBytes(it)
        }
    }

    private fun encode(data: ByteArray): String {
        return Base64.encodeToString(
            data,
            Base64.NO_WRAP or Base64.NO_PADDING
        )
    }

    private fun decode(value: String): ByteArray {
        return Base64.decode(value, Base64.NO_WRAP)
    }

    private fun combine(vararg arrays: ByteArray): ByteArray {
        val total = arrays.sumOf { it.size }
        val result = ByteArray(total)
        val buffer = ByteBuffer.wrap(result)

        arrays.forEach {
            buffer.put(it)
        }

        return result
    }

    private fun currentBootCount(): Int {
        return try {
            Settings.Global.getInt(
                appContext.contentResolver,
                "boot_count",
                -1
            )
        } catch (_: Exception) {
            -1
        }
    }

    private fun generateAlias(): String {
        val bytes = randomBytes(16)

        return try {
            ROOT_PREFIX + bytes.joinToString("") {
                "%02x".format(it)
            }
        } finally {
            bytes.fill(0)
        }
    }

    private fun getKeyStore(): KeyStore {
        return KeyStore.getInstance(KEYSTORE).apply {
            load(null)
        }
    }

    private fun createAesKey(): SecretKey {
        requireTor()
        check(strongBoxAvailable()) {
            "STRONGBOX_UNAVAILABLE"
        }

        val store = getKeyStore()

        if (store.containsAlias(STORAGE_ALIAS)) {
            val existing = store.getKey(
                STORAGE_ALIAS,
                null
            ) as? SecretKey
                ?: throw IllegalStateException(
                    "STORAGE_KEY_MISSING"
                )

            check(verifyStrongBoxKey(existing)) {
                "STORAGE_KEY_NOT_STRONGBOX"
            }

            return existing
        }

        val generator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_AES,
            KEYSTORE
        )

        val spec = KeyGenParameterSpec.Builder(
            STORAGE_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or
                KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(
                KeyProperties.ENCRYPTION_PADDING_NONE
            )
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .setIsStrongBoxBacked(true)
            .build()

        generator.init(spec)

        val key = generator.generateKey()

        check(verifyStrongBoxKey(key)) {
            "STORAGE_KEY_STRONGBOX_VERIFICATION_FAILED"
        }

        requireTor()

        return key
    }

    private fun loadAesKey(): SecretKey {
        val store = getKeyStore()

        val key = store.getKey(
            STORAGE_ALIAS,
            null
        ) as? SecretKey
            ?: throw IllegalStateException(
                "STORAGE_KEY_MISSING"
            )

        check(verifyStrongBoxKey(key)) {
            "STORAGE_KEY_NOT_STRONGBOX"
        }

        return key
    }

    private fun encryptState(data: ByteArray): String {
        requireTor()

        val key = try {
            loadAesKey()
        } catch (_: Exception) {
            createAesKey()
        }

        val cipher = Cipher.getInstance(AES)

        cipher.init(
            Cipher.ENCRYPT_MODE,
            key
        )

        val iv = cipher.iv
        val encrypted = cipher.doFinal(data)

        try {
            val result = combine(iv, encrypted)
            return try {
                encode(result)
            } finally {
                result.fill(0)
            }
        } finally {
            iv.fill(0)
            encrypted.fill(0)
        }
    }

    private fun decryptState(blob: String): ByteArray {
        requireTor()

        val packed = decode(blob)

        try {
            require(packed.size > GCM_IV_BYTES) {
                "STATE_BLOB_INVALID"
            }

            val iv = packed.copyOfRange(
                0,
                GCM_IV_BYTES
            )

            val ciphertext = packed.copyOfRange(
                GCM_IV_BYTES,
                packed.size
            )

            try {
                val cipher = Cipher.getInstance(AES)

                cipher.init(
                    Cipher.DECRYPT_MODE,
                    loadAesKey(),
                    GCMParameterSpec(
                        GCM_TAG_BITS,
                        iv
                    )
                )

                return cipher.doFinal(ciphertext)

            } finally {
                iv.fill(0)
                ciphertext.fill(0)
            }
        } finally {
            packed.fill(0)
        }
    }

    private fun saveState(state: SecureState) {
        requireTor()

        state.lastWall = System.currentTimeMillis()
        state.lastElapsed = SystemClock.elapsedRealtime()
        state.bootCount = currentBootCount()

        val plain = state.toJson()

        try {
            val encrypted = encryptState(plain)

            check(
                prefs.edit()
                    .putString(STATE_BLOB, encrypted)
                    .commit()
            ) {
                "SECURE_STATE_SAVE_FAILED"
            }

        } finally {
            plain.fill(0)
        }
    }

    private fun readState(): SecureState {
        requireTor()

        val blob = prefs.getString(STATE_BLOB, null)

        if (blob.isNullOrBlank()) {
            return SecureState(
                lastWall = System.currentTimeMillis(),
                lastElapsed = SystemClock.elapsedRealtime(),
                bootCount = currentBootCount()
            )
        }

        val plain = decryptState(blob)

        try {
            return SecureState.fromJson(plain)
        } finally {
            plain.fill(0)
        }
    }

    private fun clockIsSafe(state: SecureState): Boolean {
        val wall = System.currentTimeMillis()
        val elapsed = SystemClock.elapsedRealtime()
        val boot = currentBootCount()

        if (state.lastWall <= 0L ||
            state.lastElapsed < 0L
        ) {
            return false
        }

        if (wall < state.lastWall) {
            return false
        }

        if (boot >= 0 &&
            state.bootCount >= 0 &&
            boot != state.bootCount
        ) {
            // A reboot occurred. Wall clock must not move backwards.
            state.lastWall = wall
            state.lastElapsed = elapsed
            state.bootCount = boot
            return true
        }

        val wallDelta = wall - state.lastWall
        val elapsedDelta = elapsed - state.lastElapsed

        if (elapsedDelta < 0L || wallDelta < 0L) {
            return false
        }

        val difference = kotlin.math.abs(
            wallDelta - elapsedDelta
        )

        if (difference > CLOCK_TOLERANCE_MS) {
            return false
        }

        state.lastWall = wall
        state.lastElapsed = elapsed
        state.bootCount = boot

        return true
    }

    private fun loadOrCreateRootKey(
        state: SecureState
    ): SecretKey {
        requireTor()
        check(strongBoxAvailable()) {
            "STRONGBOX_UNAVAILABLE"
        }

        val store = getKeyStore()

        if (state.rootAlias.isNotBlank() &&
            store.containsAlias(state.rootAlias)
        ) {
            val existing = store.getKey(
                state.rootAlias,
                null
            ) as? SecretKey
                ?: throw IllegalStateException(
                    "ROOT_KEY_MISSING"
                )

            check(verifyStrongBoxKey(existing)) {
                "ROOT_KEY_NOT_STRONGBOX"
            }

            hardwareKey = existing
            return existing
        }

        check(state.rootAlias.isBlank()) {
            "ROOT_KEY_STATE_MISMATCH"
        }

        val alias = generateAlias()

        val generator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_HMAC_SHA256,
            KEYSTORE
        )

        val spec = KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_SIGN
        )
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setIsStrongBoxBacked(true)
            .build()

        generator.init(spec)

        val generated = generator.generateKey()

        try {
            check(verifyStrongBoxKey(generated)) {
                "ROOT_KEY_STRONGBOX_VERIFICATION_FAILED"
            }

            requireTor()

            state.rootAlias = alias
            saveState(state)

            hardwareKey = generated
            return generated

        } catch (error: Exception) {
            try {
                store.deleteEntry(alias)
            } catch (_: Exception) {
            }

            throw error
        }
    }

    @Synchronized
    fun initializeHardwareKey(): Boolean {
        return try {
            requireTor()
            check(strongBoxAvailable()) {
                "STRONGBOX_UNAVAILABLE"
            }

            createAesKey()

            val state = readState()
            loadOrCreateRootKey(state)

            true
        } catch (_: Exception) {
            hardwareKey = null
            pinUnlocked = false
            false
        }
    }

    private fun calculateHmac(
        input: ByteArray,
        state: SecureState
    ): ByteArray {
        requireTor()

        val key = hardwareKey
            ?: loadOrCreateRootKey(state)

        val mac = Mac.getInstance(HMAC)
        mac.init(key)

        val output = mac.doFinal(input)

        try {
            requireTor()
            return output
        } catch (error: Exception) {
            output.fill(0)
            throw error
        }
    }

    private fun makePinVerifier(
        pin: String,
        salt: ByteArray,
        state: SecureState
    ): ByteArray {
        val domain = PIN_DOMAIN.toByteArray(
            Charsets.US_ASCII
        )

        val pinBytes = pin.toByteArray(
            Charsets.US_ASCII
        )

        val epochBytes = ByteBuffer.allocate(8)
            .putLong(state.epoch)
            .array()

        val input = combine(
            domain,
            epochBytes,
            salt,
            pinBytes
        )

        try {
            return calculateHmac(input, state)
        } finally {
            domain.fill(0)
            pinBytes.fill(0)
            epochBytes.fill(0)
            input.fill(0)
        }
    }

    private fun validPinFormat(pin: String): Boolean {
        return pin.length == 8 &&
            pin.all { it in '0'..'9' }
    }

    @Synchronized
    fun hasPin(): Boolean {
        return try {
            requireTor()

            val state = readState()

            state.pinSalt.isNotBlank() &&
                state.pinVerifier.isNotBlank() &&
                state.rootAlias.isNotBlank() &&
                !state.requireReset
        } catch (_: Exception) {
            false
        }
    }

    @Synchronized
    fun setupPin(pin: String): Boolean {
        pinUnlocked = false

        return try {
            requireTor()

            check(validPinFormat(pin)) {
                "PIN_MUST_BE_EXACTLY_8_ASCII_DIGITS"
            }

            val state = readState()

            check(state.pinVerifier.isBlank()) {
                "PIN_ALREADY_EXISTS"
            }

            check(!state.requireReset) {
                "FULL_RESET_REQUIRED"
            }

            loadOrCreateRootKey(state)

            val salt = randomBytes(SALT_BYTES)
            val verifier = makePinVerifier(
                pin,
                salt,
                state
            )

            try {
                requireTor()

                state.pinSalt = encode(salt)
                state.pinVerifier = encode(verifier)
                state.failures = 0
                state.lockCycles = 0
                state.lockUntil = 0L
                state.nextAttempt = 0L
                state.requireReset = false

                saveState(state)

                pinUnlocked = true
                true

            } finally {
                salt.fill(0)
                verifier.fill(0)
            }

        } catch (_: Exception) {
            pinUnlocked = false
            false
        }
    }

    private fun registerPinFailure(
        state: SecureState
    ) {
        state.failures++

        val now = System.currentTimeMillis()

        if (state.failures >= 7) {
            state.lockCycles++
            state.failures = 0
            state.nextAttempt = 0L

            when (state.lockCycles) {
                1 -> state.lockUntil = now + ONE_HOUR_MS
                2 -> state.lockUntil = now + ONE_DAY_MS
                else -> {
                    state.requireReset = true
                    state.lockUntil = Long.MAX_VALUE
                }
            }

            saveState(state)
            return
        }

        // Exponential backoff: 2, 4, 8 ... seconds.
        val exponent = state.failures.coerceAtMost(8)
        val delay = (1000L shl exponent)
            .coerceAtMost(MAX_BACKOFF_MS)

        state.nextAttempt = now + delay

        saveState(state)
    }

    private fun isLockoutActive(
        state: SecureState
    ): Boolean {
        val now = System.currentTimeMillis()

        if (state.requireReset) return true
        if (state.lockUntil > now) return true
        if (state.nextAttempt > now) return true

        if (state.lockUntil != 0L) {
            state.lockUntil = 0L
        }

        if (state.nextAttempt != 0L) {
            state.nextAttempt = 0L
        }

        return false
    }

    @Synchronized
    fun verifyPin(pin: String): Boolean {
        pinUnlocked = false

        return try {
            requireTor()

            val state = readState()

            check(clockIsSafe(state)) {
                "CLOCK_TAMPERING_SUSPECTED"
            }

            check(!isLockoutActive(state)) {
                "PIN_LOCKED_OR_RESET_REQUIRED"
            }

            check(state.pinSalt.isNotBlank()) {
                "PIN_NOT_CONFIGURED"
            }

            check(state.pinVerifier.isNotBlank()) {
                "PIN_VERIFIER_MISSING"
            }

            if (!validPinFormat(pin)) {
                registerPinFailure(state)
                return false
            }

            loadOrCreateRootKey(state)

            val salt = decode(state.pinSalt)
            val stored = decode(state.pinVerifier)

            val calculated = try {
                makePinVerifier(pin, salt, state)
            } finally {
                salt.fill(0)
            }

            val valid = try {
                MessageDigest.isEqual(
                    stored,
                    calculated
                )
            } finally {
                stored.fill(0)
                calculated.fill(0)
            }

            requireTor()

            if (!valid) {
                registerPinFailure(state)
                return false
            }

            state.failures = 0
            state.lockUntil = 0L
            state.nextAttempt = 0L
            state.lockCycles = 0

            saveState(state)

            pinUnlocked = true
            true

        } catch (_: Exception) {
            pinUnlocked = false
            false
        }
    }

    private fun purgeExpiredInternal(): Int {
        val now = SystemClock.elapsedRealtime()

        val expired = activeSessions.filter { session ->
            val age = now - session.createdAt

            session.closed ||
                age < 0L ||
                age >= SESSION_TTL_MS
        }

        expired.forEach {
            closeSessionInternal(it)
        }

        return expired.size
    }

    private fun requireValidSession(
        session: SessionHandle
    ) {
        purgeExpiredInternal()

        check(pinUnlocked) {
            "PIN_AUTHENTICATION_REQUIRED"
        }

        check(!session.closed) {
            "SESSION_CLOSED"
        }

        check(activeSessions.contains(session)) {
            "UNKNOWN_SESSION"
        }

        val elapsed =
            SystemClock.elapsedRealtime() - session.createdAt

        check(
            elapsed >= 0L &&
                elapsed < SESSION_TTL_MS
        ) {
            "SESSION_EXPIRED"
        }

        check(session.nonce.size == NONCE_BYTES) {
            "SESSION_NONCE_INVALID"
        }

        check(session.idBytes.size == ID_BYTES) {
            "SESSION_ID_INVALID"
        }
    }

    @Synchronized
    fun createSession(): SessionHandle {
        requireTor()

        check(pinUnlocked) {
            "PIN_AUTHENTICATION_REQUIRED"
        }

        purgeExpiredInternal()

        val state = readState()
        check(state.pinVerifier.isNotBlank()) {
            "PIN_NOT_CONFIGURED"
        }

        val key = loadOrCreateRootKey(state)
        hardwareKey = key

        val nonce = randomBytes(NONCE_BYTES)

        val domain = SESSION_DOMAIN.toByteArray(
            Charsets.US_ASCII
        )

        val epochBytes = ByteBuffer.allocate(8)
            .putLong(state.epoch)
            .array()

        val input = combine(
            domain,
            epochBytes,
            nonce
        )

        try {
            val output = calculateHmac(input, state)

            try {
                requireTor()

                check(pinUnlocked) {
                    "PIN_AUTHENTICATION_REQUIRED"
                }

                val session = SessionHandle(
                    nonce = nonce,
                    idBytes = output.copyOf(ID_BYTES),
                    createdAt = SystemClock.elapsedRealtime(),
                    epoch = state.epoch
                )

                activeSessions.add(session)
                return session

            } finally {
                output.fill(0)
            }

        } catch (error: Exception) {
            nonce.fill(0)
            throw error
        } finally {
            domain.fill(0)
            epochBytes.fill(0)
            input.fill(0)
        }
    }

    @Synchronized
    fun getSessionId(
        session: SessionHandle
    ): String {
        requireTor()
        requireValidSession(session)

        val state = readState()

        check(session.epoch == state.epoch) {
            "SESSION_EPOCH_MISMATCH"
        }

        val copy = session.idBytes.copyOf()

        try {
            val result = encode(copy)

            requireTor()
            requireValidSession(session)

            return result
        } finally {
            copy.fill(0)
        }
    }

    @Synchronized
    fun createConversationId(
        session: SessionHandle
    ): String {
        requireTor()
        requireValidSession(session)

        val state = readState()

        check(session.epoch == state.epoch) {
            "SESSION_EPOCH_MISMATCH"
        }

        val conversationNonce = randomBytes(NONCE_BYTES)

        val domain = CONVERSATION_DOMAIN.toByteArray(
            Charsets.US_ASCII
        )

        val epochBytes = ByteBuffer.allocate(8)
            .putLong(state.epoch)
            .array()

        val input = combine(
            domain,
            epochBytes,
            session.nonce,
            conversationNonce
        )

        try {
            val output = calculateHmac(input, state)

            try {
                requireTor()
                requireValidSession(session)

                val id = output.copyOf(ID_BYTES)

                try {
                    return encode(id)
                } finally {
                    id.fill(0)
                }

            } finally {
                output.fill(0)
            }

        } finally {
            domain.fill(0)
            epochBytes.fill(0)
            input.fill(0)
            conversationNonce.fill(0)
        }
    }

    @Synchronized
    fun purgeExpiredSessions(): Int {
        return purgeExpiredInternal()
    }

    @Synchronized
    fun endSession(session: SessionHandle) {
        closeSessionInternal(session)
    }

    @Synchronized
    fun endAllSessions() {
        activeSessions.toList().forEach {
            closeSessionInternal(it)
        }
    }

    private fun closeSessionInternal(
        session: SessionHandle
    ) {
        if (session.closed) return

        session.nonce.fill(0)
        session.idBytes.fill(0)
        session.closed = true

        activeSessions.remove(session)
    }

    @Synchronized
    fun isSessionValid(
        session: SessionHandle
    ): Boolean {
        return try {
            requireTor()
            requireValidSession(session)

            val state = readState()

            check(session.epoch == state.epoch) {
                "SESSION_EPOCH_MISMATCH"
            }

            true
        } catch (_: Exception) {
            closeSessionInternal(session)
            false
        }
    }

    /**
     * Must be called immediately by MainActivity
     * when TorGate reports onTorLost().
     */
    @Synchronized
    fun onTorLost() {
        pinUnlocked = false
        endAllSessions()
        hardwareKey = null
    }

    @Synchronized
    fun lock() {
        pinUnlocked = false
        endAllSessions()
        hardwareKey = null
    }

    /**
     * Rotation invalidates the old PIN and every old session.
     * A new PIN must be configured after rotation.
     */
    @Synchronized
    fun rotateHardwareKey(): Boolean {
        pinUnlocked = false
        endAllSessions()
        hardwareKey = null

        var newAlias: String? = null

        return try {
            requireTor()

            check(strongBoxAvailable()) {
                "STRONGBOX_UNAVAILABLE"
            }

            val state = readState()

            val oldAlias = state.rootAlias

            val store = getKeyStore()

            newAlias = generateAlias()

            val generator = KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_HMAC_SHA256,
                KEYSTORE
            )

            val spec = KeyGenParameterSpec.Builder(
                newAlias,
                KeyProperties.PURPOSE_SIGN
            )
                .setDigests(KeyProperties.DIGEST_SHA256)
                .setIsStrongBoxBacked(true)
                .build()

            generator.init(spec)

            val newKey = generator.generateKey()

            check(verifyStrongBoxKey(newKey)) {
                "ROTATED_KEY_NOT_STRONGBOX"
            }

            requireTor()

            state.epoch = Math.addExact(state.epoch, 1L)
            state.rootAlias = newAlias
            state.pinSalt = ""
            state.pinVerifier = ""
            state.failures = 0
            state.lockCycles = 0
            state.lockUntil = 0L
            state.nextAttempt = 0L
            state.requireReset = false

            // Commit new encrypted state before deleting old key.
            saveState(state)

            hardwareKey = newKey

            if (
                oldAlias.isNotBlank() &&
                oldAlias != newAlias &&
                store.containsAlias(oldAlias)
            ) {
                store.deleteEntry(oldAlias)
            }

            true

        } catch (_: Exception) {
            if (newAlias != null) {
                try {
                    getKeyStore().deleteEntry(newAlias)
                } catch (_: Exception) {
                }
            }

            hardwareKey = null
            pinUnlocked = false
            false
        }
    }
}
