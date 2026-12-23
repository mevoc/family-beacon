package se.mevoc.beacon.data

import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.test.runTest
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import se.mevoc.beacon.Samples
import uniffi.beacon.DirectionView
import uniffi.beacon.LedgerEntryView
import uniffi.beacon.LedgerEventView
import java.time.Instant

@RunWith(RobolectricTestRunner::class)
class LedgerTest {
    private val database = Room
        .inMemoryDatabaseBuilder(ApplicationProvider.getApplicationContext(), BeaconDatabase::class.java)
        .build()
    private val ledger = Ledger(database.ledger())

    @After
    fun close() = database.close()

    @Test
    fun `the samples cover every kind of event the core can produce`() {
        // What makes the "every event" tests here and in LedgerTextTest true.
        val all = LedgerEventView::class.java.declaredClasses
            .filter { LedgerEventView::class.java.isAssignableFrom(it) }
            .map { it.simpleName }.toSet()
        assertEquals(all, Samples.events.map { it.javaClass.simpleName }.toSet())
    }

    @Test
    fun `every event survives being stored`() = runTest {
        val at = Instant.ofEpochMilli(1_766_500_000_123)
        ledger.append(
            Samples.events.mapIndexed { i, event ->
                LedgerEntryView(DirectionView.entries[i % 3], "dev_$i", "m$i", event)
            },
            at,
        )

        val lines = ledger.lines.first().reversed()
        assertEquals(Samples.events, lines.map { it.event })
        lines.forEachIndexed { i, line ->
            assertEquals(DirectionView.entries[i % 3], line.direction)
            assertEquals("dev_$i", line.peer)
            assertEquals(at, line.at)
        }
    }

    @Test
    fun `a line this version cannot read is still a line`() = runTest {
        database.ledger().append(
            listOf(
                LedgerRow(at = 1, direction = "in", peer = "dev_A", messageId = null, kind = "from_the_future", details = "{}"),
                LedgerRow(at = 2, direction = "in", peer = "dev_A", messageId = null, kind = "received", details = "{"),
                LedgerRow(at = 3, direction = "in", peer = "dev_A", messageId = null, kind = "device_removed", details = """{"by":"x","reason":"?"}"""),
            ),
        )
        val lines = ledger.lines.first()
        assertEquals(3, lines.size)
        lines.forEach { assertNull(it.event) }
    }
}
