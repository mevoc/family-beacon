package se.mevoc.beacon.ui

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Test
import se.mevoc.beacon.data.VaultException
import uniffi.beacon.ClientException

class FailureTest {
    private val others = listOf(
        ClientException.Network("d"), ClientException.Unauthorized(), ClientException.NotFound(),
        ClientException.ServerRefused("d"), ClientException.Protocol("d"), ClientException.Address("d"),
        ClientException.State("d"), ClientException.Session("d"), ClientException.Roster("d"),
        ClientException.Transport("d"), ClientException.Rng("d"), VaultException("d"),
        IllegalStateException("d"),
    )

    /** Sund-Pinning-Contract.md §8.3: an intercepted network must not look like an absent one. */
    @Test
    fun `a wrong server shares no words with any other failure and offers no retry`() {
        for (doing in Doing.entries) {
            val identity = Failure.of(ClientException.ServerIdentity("d"), doing)
            assertEquals(FailureKind.SERVER_IDENTITY, identity.kind)
            assertFalse(identity.retryable)
            for (other in others) {
                val failure = Failure.of(other, doing)
                assertNotEquals("$other", identity.title, failure.title)
                assertNotEquals("$other", identity.body, failure.body)
            }
        }
    }

    @Test
    fun `only a missing connection reads as one`() {
        val offline = others.filter { Failure.of(it, Doing.CHECKING).kind == FailureKind.OFFLINE }
        assertEquals(listOf(others.first()), offline)
    }
}
