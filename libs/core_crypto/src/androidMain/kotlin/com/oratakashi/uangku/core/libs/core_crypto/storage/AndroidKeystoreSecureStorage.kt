package com.oratakashi.uangku.core.libs.core_crypto.storage

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import com.oratakashi.uangku.core.libs.core_crypto.encoding.EncodingUtils
import com.oratakashi.uangku.core.libs.core_crypto.exception.SecureStorageException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.security.KeyStore
import java.security.ProviderException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/**
 * [SecureStorage] backed by a non-exportable AES-256-GCM key held in the AndroidKeyStore
 * (hardware-backed where available). Values are encrypted with that key and the resulting
 * `iv‖ciphertext` is stored, base64-encoded, in a private SharedPreferences file.
 *
 * Replaces the deprecated `EncryptedSharedPreferences`/`MasterKey` (androidx.security.crypto)
 * without pulling that library in. Disk I/O runs on [Dispatchers.IO].
 *
 * Hardening options; they only affect the key when it is first created under [keyAlias]:
 * - [preferStrongBox]: create the key in StrongBox (a dedicated secure element, API 28+) when the
 *   device has one, else fall back to the regular TEE. Slower per operation.
 * - [unlockedDeviceRequired]: the key is unusable while the device is locked (API 28+), so a
 *   stolen, locked phone cannot read stored values. Off by default because it breaks background
 *   work that reads tokens while the screen is locked; turn it on for an instance holding only
 *   foreground secrets (e.g. one that caches unlock material).
 *
 *   **Android 12–14 (API 31–34) caveats**, fixed by the platform in Android 15: generating the key
 *   fails (the first [put] throws `WriteFailure`) when the device has no secure lock screen, and
 *   removing the lock screen deletes the key. This class does not silently drop the protection.
 *   After such a deletion the next [put] creates a new key, and [get] of a value written under
 *   the old key throws `ReadFailure`: those values are gone. Only store material that can be
 *   recovered elsewhere (e.g. re-derived by logging in again) in an instance with this option,
 *   and on `ReadFailure` [remove] the entry and re-provision it.
 *
 * @since 17 July 2026
 */
class AndroidKeystoreSecureStorage(
    context: Context,
    private val prefsName: String = DEFAULT_PREFS_NAME,
    private val keyAlias: String = DEFAULT_KEY_ALIAS,
    private val preferStrongBox: Boolean = false,
    private val unlockedDeviceRequired: Boolean = false,
) : SecureStorage {

    private val appContext = context.applicationContext
    private val prefs = appContext.getSharedPreferences(prefsName, Context.MODE_PRIVATE)

    override suspend fun put(key: String, value: String) = withContext(Dispatchers.IO) {
        try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.ENCRYPT_MODE, getOrCreateKey())
            val ciphertext = cipher.doFinal(value.encodeToByteArray())
            val stored = EncodingUtils.encodeBase64(cipher.iv + ciphertext)
            if (!prefs.edit().putString(key, stored).commit()) {
                throw SecureStorageException.WriteFailure()
            }
        } catch (e: SecureStorageException) {
            throw e
        } catch (e: Throwable) {
            throw SecureStorageException.WriteFailure(e)
        }
    }

    override suspend fun get(key: String): String? = withContext(Dispatchers.IO) {
        val stored = prefs.getString(key, null) ?: return@withContext null
        try {
            val raw = EncodingUtils.decodeBase64(stored)
            val iv = raw.copyOfRange(0, IV_SIZE)
            val ciphertext = raw.copyOfRange(IV_SIZE, raw.size)
            val cipher = Cipher.getInstance(TRANSFORMATION)
            cipher.init(Cipher.DECRYPT_MODE, getOrCreateKey(), GCMParameterSpec(TAG_BITS, iv))
            cipher.doFinal(ciphertext).decodeToString()
        } catch (e: Throwable) {
            throw SecureStorageException.ReadFailure(e)
        }
    }

    override suspend fun remove(key: String) = withContext(Dispatchers.IO) {
        try {
            if (!prefs.edit().remove(key).commit()) throw SecureStorageException.DeleteFailure()
        } catch (e: SecureStorageException) {
            throw e
        } catch (e: Throwable) {
            throw SecureStorageException.DeleteFailure(e)
        }
    }

    override suspend fun clear() = withContext(Dispatchers.IO) {
        try {
            if (!prefs.edit().clear().commit()) throw SecureStorageException.DeleteFailure()
        } catch (e: SecureStorageException) {
            throw e
        } catch (e: Throwable) {
            throw SecureStorageException.DeleteFailure(e)
        }
    }

    override suspend fun contains(key: String): Boolean = withContext(Dispatchers.IO) {
        prefs.contains(key)
    }

    /**
     * Lookup, both generation attempts and the cleanup run under one process-wide lock (the
     * Keystore is shared by every instance), so the delete after a failed StrongBox attempt can
     * only ever remove what that attempt left: no other writer can create the key in between.
     */
    private fun getOrCreateKey(): SecretKey = synchronized(KEY_CREATION_LOCK) {
        val keyStore = KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
        (keyStore.getEntry(keyAlias, null) as? KeyStore.SecretKeyEntry)?.let { return@synchronized it.secretKey }

        val modern = Build.VERSION.SDK_INT >= Build.VERSION_CODES.P
        if (preferStrongBox && modern) {
            val strongBoxKey = try {
                generateKey(strongBox = true)
            } catch (_: StrongBoxUnavailableException) {
                null // No secure element on this device.
            } catch (_: ProviderException) {
                null // The secure element exists but failed to generate (seen on API 28-29 devices).
            }
            if (strongBoxKey != null) return@synchronized strongBoxKey
            // Clear anything this failed StrongBox attempt may have left under the alias (the
            // lookup above found nothing, and the lock keeps other writers out).
            KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }.deleteEntry(keyAlias)
        }
        // Outside the catch: a failure of the regular TEE key is a real error and propagates.
        generateKey(strongBox = false)
    }

    private fun generateKey(strongBox: Boolean): SecretKey {
        val builder = KeyGenParameterSpec.Builder(
            keyAlias,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            if (strongBox) builder.setIsStrongBoxBacked(true)
            if (unlockedDeviceRequired) builder.setUnlockedDeviceRequired(true)
        }
        val generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        generator.init(builder.build())
        return generator.generateKey()
    }

    private companion object {
        const val ANDROID_KEYSTORE = "AndroidKeyStore"
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val IV_SIZE = 12
        const val TAG_BITS = 128
        const val DEFAULT_PREFS_NAME = "uangku_core_crypto_secure_storage"
        const val DEFAULT_KEY_ALIAS = "uangku_core_crypto_secure_storage_key"

        /** Shared by every instance: the AndroidKeyStore is one store per app process. */
        val KEY_CREATION_LOCK = Any()
    }
}
