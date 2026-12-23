package se.mevoc.beacon.data

import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.util.AtomicFile
import java.io.File
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyStore
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

/** Something is stored, and it could not be read. Never the same as "nothing stored". */
class VaultException(message: String, cause: Throwable? = null) : Exception(message, cause)

/** Where the vault's key comes from. The app's is [KeystoreKey]; tests supply their own. */
interface VaultKey {
    /** The key, or null if it was never made or has been lost. */
    fun existing(): SecretKey?

    fun getOrCreate(): SecretKey
}

/**
 * Small encrypted files for the two seeds and the protocol state blob.
 *
 * AES-256-GCM. Each file's name is bound in as associated data, so one file
 * cannot be passed off as the other. Writes are atomic: a crash leaves the
 * previous version, never half of the new one.
 *
 * The state blob needs this and not only the platform's own disk encryption: its
 * outbox holds message bodies in the clear, because the core seals when it sends
 * rather than when it queues.
 */
class Vault(private val directory: File, private val key: VaultKey) {

    /** The contents, or null if [name] was never written. */
    fun read(name: String): ByteArray? {
        val file = AtomicFile(File(directory, name))
        // AtomicFile restores its own backup on open, so ask it, not the path.
        val stored = try {
            file.readFully()
        } catch (_: java.io.FileNotFoundException) {
            return null
        } catch (e: IOException) {
            throw VaultException("`$name` could not be read", e)
        }

        if (stored.size <= HEADER + TAG_BYTES || stored[0] != FORMAT) {
            throw VaultException("`$name` is not in a format this version reads")
        }
        // Not getOrCreate: a new key could never open an old file, and making one
        // here would hide that the old one is gone.
        val secret = key.existing()
            ?: throw VaultException("the key that protects `$name` is gone from this phone")
        return try {
            Cipher.getInstance(TRANSFORMATION).run {
                init(Cipher.DECRYPT_MODE, secret, GCMParameterSpec(TAG_BYTES * 8, stored, 1, IV_BYTES))
                updateAAD(associatedData(name))
                doFinal(stored, HEADER, stored.size - HEADER)
            }
        } catch (e: GeneralSecurityException) {
            throw VaultException("`$name` could not be decrypted", e)
        }
    }

    fun write(name: String, contents: ByteArray) {
        try {
            val sealed = Cipher.getInstance(TRANSFORMATION).run {
                // The IV is the provider's to choose; the Android keystore refuses
                // one supplied by the caller.
                init(Cipher.ENCRYPT_MODE, key.getOrCreate())
                updateAAD(associatedData(name))
                check(iv.size == IV_BYTES)
                byteArrayOf(FORMAT) + iv + doFinal(contents)
            }
            directory.mkdirs()
            val file = AtomicFile(File(directory, name))
            val out = file.startWrite()
            try {
                out.write(sealed)
                file.finishWrite(out)
            } catch (e: IOException) {
                file.failWrite(out)
                throw e
            }
        } catch (e: IOException) {
            throw VaultException("`$name` could not be saved", e)
        } catch (e: GeneralSecurityException) {
            throw VaultException("`$name` could not be encrypted", e)
        }
    }

    private fun associatedData(name: String) = "family-beacon/vault/$name/v1".toByteArray()

    private companion object {
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val FORMAT: Byte = 1
        const val IV_BYTES = 12
        const val TAG_BYTES = 16
        const val HEADER = 1 + IV_BYTES
    }
}

/**
 * An AES key that lives in the Android keystore and cannot be exported from it.
 *
 * The seeds themselves cannot live there: the core needs their bytes, and a
 * keystore key never gives its bytes up. So the keystore holds the key that
 * wraps them (docs/deviations.md).
 *
 * Usable while the phone is locked, on purpose. Later slices receive messages in
 * the background, and an SOS that waits for an unlock is no use.
 */
class KeystoreKey(private val alias: String = "family-beacon-vault") : VaultKey {
    private val keystore by lazy { KeyStore.getInstance(PROVIDER).apply { load(null) } }

    override fun existing(): SecretKey? = keystore.getKey(alias, null) as SecretKey?

    override fun getOrCreate(): SecretKey = existing() ?: KeyGenerator
        .getInstance(KeyProperties.KEY_ALGORITHM_AES, PROVIDER)
        .run {
            init(
                KeyGenParameterSpec.Builder(
                    alias,
                    KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                )
                    .setKeySize(256)
                    .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                    .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                    .build(),
            )
            generateKey()
        }

    private companion object {
        const val PROVIDER = "AndroidKeyStore"
    }
}
