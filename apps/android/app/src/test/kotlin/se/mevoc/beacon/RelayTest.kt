package se.mevoc.beacon

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeNotNull
import org.junit.Test
import se.mevoc.beacon.core.RustCore
import uniffi.beacon.ClientException
import uniffi.beacon.LedgerEventView
import uniffi.beacon.ProfileView
import java.time.Instant

/**
 * Slice 0 against a real relay, across the real FFI. Skipped unless a relay is
 * given, the way the Rust contract suite is:
 *
 *     SUND_PINNED_ADDRESS=sund://… SUND_PINNED_INVITATION=… ./gradlew test
 */
class RelayTest {
    private val address: String? = System.getenv("SUND_PINNED_ADDRESS")
    private val invitation: String? = System.getenv("SUND_PINNED_INVITATION")

    @Test
    fun `a phone enrolls, reopens from its snapshot, and knows a wrong server`() {
        assumeNotNull(address, invitation)
        val profile = ProfileView("phone", "Emma", "adult")

        // One hex digit off. First, because it must not spend the invitation.
        val last = address!!.last()
        val wrong = address.dropLast(1) + if (last == '0') '1' else '0'
        val refused = runCatching {
            RustCore.enroll(wrong, invitation!!, profile, RustCore.generateSeeds(), Instant.now())
        }.exceptionOrNull()
        assertTrue("$refused", refused is ClientException.ServerIdentity)

        val seeds = RustCore.generateSeeds()
        val founded = RustCore.enroll(address, invitation!!, profile, seeds, Instant.now())
        val id = founded.client.deviceId()
        assertEquals(listOf(LedgerEventView.DeviceJoined(id)), founded.ledger.map { it.event })

        val reopened = RustCore.open(founded.client.snapshot(), seeds)
        assertEquals(founded.client.roster(), reopened.roster())
        assertEquals(address, reopened.serverAddress())
        assertEquals(listOf(id to true), reopened.serverDevices().map { it.deviceId to it.vouched })
    }
}
