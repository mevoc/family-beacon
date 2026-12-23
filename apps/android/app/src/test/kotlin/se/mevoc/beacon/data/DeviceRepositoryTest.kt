package se.mevoc.beacon.data

import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.flowOf
import kotlinx.coroutines.test.UnconfinedTestDispatcher
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import se.mevoc.beacon.core.Core
import se.mevoc.beacon.core.Founded
import uniffi.beacon.BeaconClientInterface
import uniffi.beacon.ClientException
import uniffi.beacon.DirectionView
import uniffi.beacon.LedgerEntryView
import uniffi.beacon.LedgerEventView
import uniffi.beacon.MemberRowView
import uniffi.beacon.ProfileView
import uniffi.beacon.RemovalReasonView
import uniffi.beacon.SeedsView
import uniffi.beacon.ServerDeviceRowView
import java.time.Instant

@OptIn(ExperimentalCoroutinesApi::class)
@RunWith(RobolectricTestRunner::class)
class DeviceRepositoryTest {
    @get:Rule val folder = TemporaryFolder()

    private val profile = ProfileView("Emma’s phone", "Emma", "adult")
    private val key = MemoryKey()
    private val vault by lazy { Vault(folder.root, key) }
    private val rows = mutableListOf<LedgerRow>()
    private var beforeAppend: () -> Unit = {}
    private val ledger = Ledger(object : LedgerDao {
        override suspend fun append(rows: List<LedgerRow>) {
            beforeAppend()
            this@DeviceRepositoryTest.rows += rows
        }

        override fun newestFirst(): Flow<List<LedgerRow>> = flowOf(rows.reversed())
    })

    private var listed = emptyList<ServerDeviceRowView>()
    private var removed = emptyList<MemberRowView>()

    private inner class Client : BeaconClientInterface {
        private val me = MemberRowView(
            "dev_A", "pk", "Emma’s phone", "Emma", "adult", "2026-12-23T10:00:00Z", "dev_A",
            active = true, isSelf = true,
        )
        override fun accountId() = "acc"
        override fun deviceId() = "dev_A"
        override fun roster() = listOf(me) + removed
        override fun selfDescription() = me
        override fun serverAddress() = "sund://host:5870#pin"
        override fun serverDevices() = listed
        override fun snapshot() = "snapshot".toByteArray()

        // Nothing in the app sends or receives yet.
        override fun acknowledge() = error("not used")
        override fun approveAdmission(deviceId: String) = error("not used")
        override fun denyAdmission(deviceId: String) = error("not used")
        override fun drain(now: Instant) = error("not used")
        override fun hasUnsavedChanges() = error("not used")
        override fun heldAdmissions() = error("not used")
        override fun pumpOutbox(now: Instant, budget: UInt) = error("not used")
        override fun reconcile(now: Instant) = error("not used")
        override fun removeDevice(deviceId: String, reason: RemovalReasonView, now: Instant) = error("not used")
        override fun syncRoster(now: Instant) = error("not used")
    }

    private inner class FakeCore : Core {
        var drawn = 0
        var enrolled = 0
        var opened: Pair<ByteArray, SeedsView>? = null
        var refusal: ClientException? = null
        var seedsStoredFirst = false

        override fun generateSeeds(): SeedsView {
            drawn++
            return SeedsView(ByteArray(32) { drawn.toByte() }, ByteArray(32) { (drawn + 100).toByte() })
        }

        override fun enroll(
            address: String, invitation: String, profile: ProfileView, seeds: SeedsView, now: Instant,
        ): Founded {
            assertEquals("sund://host:5870#pin", address)
            assertEquals("inv", invitation)
            seedsStoredFirst = vault.read("seeds").contentEquals(seeds.device + seeds.identity)
            refusal?.let { throw it }
            enrolled++
            return Founded(
                Client(),
                listOf(LedgerEntryView(DirectionView.LOCAL, "dev_A", null, LedgerEventView.DeviceJoined("dev_A"))),
            )
        }

        override fun open(state: ByteArray, seeds: SeedsView): BeaconClientInterface {
            opened = state to seeds
            return Client()
        }
    }

    private val core = FakeCore()
    private fun repository() =
        DeviceRepository(core, vault, ledger, io = UnconfinedTestDispatcher())

    private suspend fun DeviceRepository.enrollAsUsual() =
        enroll(" sund://host:5870#pin\n", "inv ", profile)

    @Test
    fun `a new phone is not enrolled`() = runTest {
        val device = repository().apply { load() }
        assertEquals(DeviceState.NotEnrolled, device.state.value)
    }

    @Test
    fun `enrolling stores the seeds first, and founding is in the log`() = runTest {
        val device = repository().apply { load(); enrollAsUsual() }

        assertTrue("the server must not learn keys this phone has not saved", core.seedsStoredFirst)
        assertEquals(listOf("device_joined"), rows.map { it.kind })
        assertTrue(device.state.value is DeviceState.Enrolled)
    }

    @Test
    fun `a restarted app reopens the same device and does not enroll again`() = runTest {
        repository().apply { load(); enrollAsUsual() }

        val reopened = repository().apply { load() }

        assertEquals("dev_A", (reopened.state.value as DeviceState.Enrolled).deviceId)
        assertEquals(1, core.enrolled)
        val (state, seeds) = core.opened!!
        assertArrayEquals("snapshot".toByteArray(), state)
        assertArrayEquals("the two seeds must not swap places", ByteArray(32) { 1 }, seeds.device)
        assertArrayEquals(ByteArray(32) { 101 }, seeds.identity)
    }

    @Test
    fun `the log is written before the state, so no founding is ever unlogged`() = runTest {
        beforeAppend = { assertNull(vault.read("state")) }
        repository().apply { load(); enrollAsUsual() }
        assertNotNull(vault.read("state"))
    }

    @Test
    fun `a failed log write leaves the phone outside the family`() = runTest {
        beforeAppend = { error("disk full") }
        val device = repository().apply { load() }

        assertTrue(runCatching { device.enrollAsUsual() }.isFailure)

        assertEquals(DeviceState.NotEnrolled, device.state.value)
        assertNull(vault.read("state"))
    }

    @Test
    fun `a refused enrollment can be tried again, with new keys`() = runTest {
        core.refusal = ClientException.Unauthorized()
        val device = repository().apply { load() }
        assertTrue(runCatching { device.enrollAsUsual() }.exceptionOrNull() is ClientException.Unauthorized)
        val first = vault.read("seeds")
        assertTrue(rows.isEmpty())

        core.refusal = null
        device.enrollAsUsual()

        assertTrue(device.state.value is DeviceState.Enrolled)
        assertFalse(first.contentEquals(vault.read("seeds")))
    }

    @Test
    fun `a device nobody approved is reported, even once the server has revoked it`() = runTest {
        val device = repository().apply { load(); enrollAsUsual() }
        listed = listOf(
            ServerDeviceRowView("dev_A", revoked = false, vouched = true, lastSeen = null),
            ServerDeviceRowView("dev_X", revoked = false, vouched = false, lastSeen = null),
            ServerDeviceRowView("dev_Y", revoked = true, vouched = false, lastSeen = null),
        )
        assertEquals(listOf("dev_X", "dev_Y"), device.unapprovedDevices())
    }

    @Test
    fun `a phone the family approved and later removed is not a stranger`() = runTest {
        val device = repository().apply { load(); enrollAsUsual() }
        removed = listOf(
            MemberRowView(
                "dev_B", "pk", "Dad’s phone", "Dad", "adult", "2026-12-23T10:00:00Z", "dev_A",
                active = false, isSelf = false,
            ),
        )
        listed = listOf(ServerDeviceRowView("dev_B", revoked = true, vouched = false, lastSeen = null))
        assertEquals(emptyList<String>(), device.unapprovedDevices())
    }

    @Test
    fun `an enrolled phone cannot be enrolled over`() = runTest {
        val device = repository().apply { load(); enrollAsUsual() }
        val seeds = vault.read("seeds")

        assertTrue(runCatching { device.enrollAsUsual() }.isFailure)

        assertArrayEquals(seeds, vault.read("seeds"))
        assertEquals(1, core.enrolled)
    }

    @Test
    fun `state that will not open is not mistaken for a new phone`() = runTest {
        repository().apply { load(); enrollAsUsual() }
        key.lose()

        val device = repository().apply { load() }

        assertTrue(device.state.value is DeviceState.Unreadable)
        assertTrue("and setup cannot run over it", runCatching { device.enrollAsUsual() }.isFailure)
    }
}
