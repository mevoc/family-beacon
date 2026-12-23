package se.mevoc.beacon.core

import uniffi.beacon.BeaconClientInterface
import uniffi.beacon.LedgerEntryView
import uniffi.beacon.ProfileView
import uniffi.beacon.SeedsView
import java.time.Instant

/** A freshly enrolled device, and the ledger entries that founding produced. */
data class Founded(val client: BeaconClientInterface, val ledger: List<LedgerEntryView>)

/**
 * The Rust core's free functions, behind an interface so the repository can be
 * tested without a relay.
 *
 * Every call here blocks. Only [se.mevoc.beacon.data.DeviceRepository] may hold
 * one, because it is what keeps them off the main thread.
 */
interface Core {
    fun generateSeeds(): SeedsView

    fun enroll(
        address: String,
        invitation: String,
        profile: ProfileView,
        seeds: SeedsView,
        now: Instant,
    ): Founded

    fun open(state: ByteArray, seeds: SeedsView): BeaconClientInterface
}

/** The real one. Nothing but forwarding: a decision here belongs in the core. */
object RustCore : Core {
    override fun generateSeeds(): SeedsView = uniffi.beacon.generateSeeds()

    override fun enroll(
        address: String,
        invitation: String,
        profile: ProfileView,
        seeds: SeedsView,
        now: Instant,
    ): Founded {
        val enrolled = uniffi.beacon.enroll(address, invitation, profile, seeds, now)
        return Founded(enrolled.client, enrolled.ledger)
    }

    override fun open(state: ByteArray, seeds: SeedsView): BeaconClientInterface =
        uniffi.beacon.open(state, seeds)
}
