package se.mevoc.beacon.data

import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import se.mevoc.beacon.core.Core
import uniffi.beacon.BeaconClientInterface
import uniffi.beacon.MemberRowView
import uniffi.beacon.ProfileView
import uniffi.beacon.SeedsView
import java.time.Clock

/** What this phone is, as far as Family Beacon is concerned. */
sealed interface DeviceState {
    data object Loading : DeviceState

    /** Nothing is stored. The only state that may lead to enrolling. */
    data object NotEnrolled : DeviceState

    data class Enrolled(
        val deviceId: String,
        val serverAddress: String,
        /** From the roster, never from the server's device list. */
        val family: List<MemberRowView>,
    ) : DeviceState

    /**
     * Something is stored and will not open. Kept apart from [NotEnrolled] so
     * that nobody is walked through setup over the top of a family they are in.
     */
    data class Unreadable(val cause: Exception) : DeviceState
}

/**
 * The one owner of the Rust client and of everything it needs stored.
 *
 * Every core call blocks, so all of them go through [io], one at a time.
 */
class DeviceRepository(
    private val core: Core,
    private val vault: Vault,
    private val ledger: Ledger,
    private val clock: Clock = Clock.systemUTC(),
    private val io: CoroutineDispatcher = Dispatchers.IO,
) {
    private val lock = Mutex()
    private var client: BeaconClientInterface? = null

    private val _state = MutableStateFlow<DeviceState>(DeviceState.Loading)
    val state: StateFlow<DeviceState> = _state.asStateFlow()

    /** Reopen the stored device, if there is one. Makes no request. */
    suspend fun load() = locked {
        if (client != null) return@locked
        _state.value = try {
            val blob = vault.read(STATE)
            if (blob == null) {
                DeviceState.NotEnrolled
            } else {
                val seeds = vault.read(SEEDS)?.let(::decodeSeeds)
                    ?: throw VaultException("the stored family has no keys next to it")
                core.open(blob, seeds).also { client = it }.describe()
            }
        } catch (e: Exception) {
            DeviceState.Unreadable(e)
        }
    }

    /**
     * Enroll this phone and found a family.
     *
     * The order matters, because the process can die between any two steps:
     *
     *  1. Seeds are stored before the server learns the keys they make.
     *  2. The ledger is written before the state. A crash in between leaves a
     *     log line for a founding that has to be redone, under a device id this
     *     phone no longer has. The other order would leave a family whose
     *     founding is in no log.
     *
     * Not cancellable: the invitation is spent once the server answers, so
     * leaving the screen must not abandon the rest.
     */
    suspend fun enroll(address: String, invitation: String, profile: ProfileView) =
        withContext(NonCancellable) {
            locked {
                check(vault.read(STATE) == null) { "this phone is already in a family" }

                // Fresh every attempt. Seeds left by a failed one belong to
                // nobody, and a public key the server has seen must not return.
                val seeds = core.generateSeeds()
                vault.write(SEEDS, encodeSeeds(seeds))

                val now = clock.instant()
                val founded = core.enroll(address.trim(), invitation.trim(), profile, seeds, now)
                ledger.append(founded.ledger, now)
                vault.write(STATE, founded.client.snapshot())

                client = founded.client
                _state.value = founded.client.describe()
            }
        }

    /**
     * Devices the server lists that this family has never approved.
     *
     * Revoked ones count too. Otherwise a host could add a device, let it look
     * around, revoke it, and be reported as clean. A phone the family approved
     * and later removed is not one of these: the roster still has its row.
     */
    suspend fun unapprovedDevices(): List<String> = locked {
        val client = checkNotNull(client) { "not enrolled" }
        val approved = client.roster().map { it.deviceId }.toSet()
        client.serverDevices().map { it.deviceId }.filterNot { it in approved }
    }

    private suspend fun <T> locked(block: suspend () -> T): T =
        withContext(io) { lock.withLock { block() } }

    private fun BeaconClientInterface.describe() = DeviceState.Enrolled(
        deviceId = deviceId(),
        serverAddress = serverAddress(),
        family = roster(),
    )

    private fun encodeSeeds(seeds: SeedsView) = seeds.device + seeds.identity

    private fun decodeSeeds(stored: ByteArray): SeedsView {
        if (stored.size != 2 * SEED_BYTES) throw VaultException("the stored keys are the wrong size")
        return SeedsView(
            device = stored.copyOfRange(0, SEED_BYTES),
            identity = stored.copyOfRange(SEED_BYTES, 2 * SEED_BYTES),
        )
    }

    internal companion object {
        const val SEEDS = "seeds"
        const val STATE = "state"
        const val SEED_BYTES = 32
    }
}
