package se.mevoc.beacon.ui

import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.viewModelScope
import androidx.lifecycle.viewmodel.initializer
import androidx.lifecycle.viewmodel.viewModelFactory
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.SharingStarted
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.stateIn
import kotlinx.coroutines.launch
import se.mevoc.beacon.BeaconApp
import se.mevoc.beacon.data.DeviceRepository
import se.mevoc.beacon.data.DeviceState
import se.mevoc.beacon.data.Ledger
import se.mevoc.beacon.data.LedgerLine
import uniffi.beacon.ProfileView

sealed interface EnrollState {
    data object Idle : EnrollState
    data object Running : EnrollState
    data class Failed(val failure: Failure) : EnrollState
}

/** The result of comparing the server's device list with the family. */
sealed interface CheckState {
    data object Idle : CheckState
    data object Running : CheckState

    /** [unapproved] are devices the server lists that nobody in the family vouched for. */
    data class Answered(val unapproved: List<String>) : CheckState
    data class Failed(val failure: Failure) : CheckState
}

class BeaconViewModel(
    private val device: DeviceRepository,
    ledger: Ledger,
) : ViewModel() {
    val state: StateFlow<DeviceState> = device.state

    /** Null until the log has been read, so an empty log is not shown too early. */
    val lines: StateFlow<List<LedgerLine>?> =
        ledger.lines.stateIn(viewModelScope, SharingStarted.WhileSubscribed(5_000), null)

    private val _enrolling = MutableStateFlow<EnrollState>(EnrollState.Idle)
    val enrolling: StateFlow<EnrollState> = _enrolling.asStateFlow()

    private val _check = MutableStateFlow<CheckState>(CheckState.Idle)
    val check: StateFlow<CheckState> = _check.asStateFlow()

    init {
        viewModelScope.launch { device.load() }
    }

    fun enroll(address: String, invitation: String, profile: ProfileView) {
        // Also what stops a double tap from spending the invitation twice.
        if (_enrolling.value is EnrollState.Running) return
        _enrolling.value = EnrollState.Running
        viewModelScope.launch {
            _enrolling.value = try {
                device.enroll(address, invitation, profile)
                EnrollState.Idle
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                EnrollState.Failed(Failure.of(e, Doing.ENROLLING))
            }
        }
    }

    fun forgetEnrollFailure() {
        if (_enrolling.value is EnrollState.Failed) _enrolling.value = EnrollState.Idle
    }

    fun checkServer() {
        if (_check.value is CheckState.Running) return
        _check.value = CheckState.Running
        viewModelScope.launch {
            _check.value = try {
                val listed = device.serverDevices()
                CheckState.Answered(listed.filter { !it.vouched && !it.revoked }.map { it.deviceId })
            } catch (e: CancellationException) {
                throw e
            } catch (e: Exception) {
                CheckState.Failed(Failure.of(e, Doing.CHECKING))
            }
        }
    }

    companion object {
        val Factory: ViewModelProvider.Factory = viewModelFactory {
            initializer {
                val app = this[ViewModelProvider.AndroidViewModelFactory.APPLICATION_KEY] as BeaconApp
                BeaconViewModel(app.device, app.ledger)
            }
        }
    }
}
