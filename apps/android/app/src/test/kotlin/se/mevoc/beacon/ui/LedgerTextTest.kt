package se.mevoc.beacon.ui

import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import se.mevoc.beacon.Samples
import se.mevoc.beacon.data.LedgerLine
import uniffi.beacon.DirectionView
import uniffi.beacon.LedgerEventView
import java.time.Instant

@RunWith(RobolectricTestRunner::class)
class LedgerTextTest {
    private val text = LedgerText(
        ApplicationProvider.getApplicationContext<android.content.Context>().resources,
        selfId = "dev_A",
        names = mapOf("dev_A" to "Emma’s phone", "dev_B" to "Dad’s phone"),
    )

    private fun line(event: LedgerEventView?, peer: String = "dev_B") =
        LedgerLine(1, Instant.EPOCH, DirectionView.LOCAL, peer, event)

    private fun everyEventReads() {
        for (event in Samples.events) {
            val sentence = text.sentence(line(event))
            assertTrue("$event", sentence.length > 10)
            assertFalse("$event: $sentence", sentence.contains('%'))
        }
    }

    @Test
    fun `every event has a sentence`() = everyEventReads()

    @Test
    @Config(qualifiers = "sv")
    fun `every event has a sentence in Swedish`() {
        everyEventReads()
        assertEquals(
            "Du startade familjen på den här telefonen.",
            text.sentence(line(LedgerEventView.DeviceJoined("dev_A"), peer = "dev_A")),
        )
    }

    @Test
    fun `it names who, and who approved them`() {
        assertEquals(
            "Dad’s phone joined the family. Approved by this phone.",
            text.sentence(line(LedgerEventView.DeviceJoined("dev_A"))),
        )
    }

    @Test
    fun `a device with no name shows its id`() {
        assertTrue(text.sentence(line(LedgerEventView.UnvouchedDeviceListed, "dev_X")).contains("dev_X"))
    }

    @Test
    fun `an unreadable line says so`() {
        assertTrue(text.sentence(line(null)).isNotBlank())
    }
}
