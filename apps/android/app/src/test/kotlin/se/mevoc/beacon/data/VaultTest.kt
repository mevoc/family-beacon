package se.mevoc.beacon.data

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Before
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import java.io.File
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey

/** A key in memory. The Android keystore has no JVM stand-in. */
class MemoryKey : VaultKey {
    private var key: SecretKey? = null
    override fun existing() = key
    override fun getOrCreate() =
        key ?: KeyGenerator.getInstance("AES").apply { init(256) }.generateKey().also { key = it }

    fun lose() {
        key = null
    }
}

@RunWith(RobolectricTestRunner::class)
class VaultTest {
    @get:Rule val folder = TemporaryFolder()
    private val key = MemoryKey()
    private lateinit var directory: File
    private lateinit var vault: Vault

    @Before
    fun setUp() {
        directory = File(folder.root, "vault")
        vault = Vault(directory, key)
    }

    @Test
    fun `what is written comes back, also in a new process`() {
        vault.write("state", "one".toByteArray())
        vault.write("state", "two".toByteArray())
        assertArrayEquals("two".toByteArray(), Vault(directory, key).read("state"))
    }

    @Test
    fun `nothing stored is null and not an error`() {
        assertNull(vault.read("state"))
    }

    @Test
    fun `the contents are not on disk in the clear`() {
        val secret = "59.3293,18.0686"
        vault.write("state", secret.toByteArray())
        val onDisk = String(File(directory, "state").readBytes(), Charsets.ISO_8859_1)
        assertFalse(onDisk.contains(secret))
    }

    @Test
    fun `a changed byte anywhere is refused`() {
        vault.write("state", "abc".toByteArray())
        val file = File(directory, "state")
        val good = file.readBytes()
        for (i in good.indices) {
            file.writeBytes(good.copyOf().also { it[i] = (it[i] + 1).toByte() })
            assertThrows("byte $i", VaultException::class.java) { vault.read("state") }
        }
    }

    @Test
    fun `one file cannot stand in for the other`() {
        vault.write("seeds", "abc".toByteArray())
        File(directory, "seeds").copyTo(File(directory, "state"))
        assertThrows(VaultException::class.java) { vault.read("state") }
    }

    @Test
    fun `a truncated file is an error and never an empty one`() {
        vault.write("state", ByteArray(0).plus(1))
        val file = File(directory, "state")
        for (length in listOf(0, 1, 13, 29)) {
            file.writeBytes(file.readBytes().copyOf(length))
            assertThrows("$length bytes", VaultException::class.java) { vault.read("state") }
        }
    }

    @Test
    fun `a lost key is an error and is not replaced by reading`() {
        vault.write("state", "abc".toByteArray())
        key.lose()
        assertThrows(VaultException::class.java) { vault.read("state") }
        assertNull(key.existing())
    }
}
