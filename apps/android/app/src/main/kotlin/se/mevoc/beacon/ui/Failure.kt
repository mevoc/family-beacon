package se.mevoc.beacon.ui

import androidx.annotation.StringRes
import se.mevoc.beacon.R
import se.mevoc.beacon.data.VaultException
import uniffi.beacon.ClientException

/** What went wrong, sorted by what the person holding the phone should do next. */
enum class FailureKind {
    /** Not the right server. Never shown as a connection problem, never retried. */
    SERVER_IDENTITY,
    OFFLINE,
    NOT_ACCEPTED,
    BAD_ADDRESS,
    SERVER_PROBLEM,
    STORAGE,
}

/** What the phone was doing, because the same failure needs different words. */
enum class Doing { ENROLLING, CHECKING }

data class Failure(val kind: FailureKind, val doing: Doing, val detail: String?) {

    /**
     * Trying again as is could help. False for an identity failure above all: a
     * button that repeats it teaches people to push past an interception.
     */
    val retryable: Boolean
        get() = kind == FailureKind.OFFLINE || kind == FailureKind.SERVER_PROBLEM

    @get:StringRes
    val title: Int
        get() = when (kind) {
            FailureKind.SERVER_IDENTITY -> when (doing) {
                Doing.ENROLLING -> R.string.failure_identity_enrolling_title
                Doing.CHECKING -> R.string.failure_identity_title
            }
            FailureKind.OFFLINE -> R.string.failure_offline_title
            FailureKind.NOT_ACCEPTED -> when (doing) {
                Doing.ENROLLING -> R.string.failure_invitation_title
                Doing.CHECKING -> R.string.failure_removed_title
            }
            FailureKind.BAD_ADDRESS -> R.string.failure_address_title
            FailureKind.SERVER_PROBLEM -> R.string.failure_server_title
            FailureKind.STORAGE -> R.string.failure_storage_title
        }

    @get:StringRes
    val body: Int
        get() = when (kind) {
            FailureKind.SERVER_IDENTITY -> when (doing) {
                Doing.ENROLLING -> R.string.failure_identity_enrolling_body
                Doing.CHECKING -> R.string.failure_identity_body
            }
            FailureKind.OFFLINE -> R.string.failure_offline_body
            FailureKind.NOT_ACCEPTED -> when (doing) {
                Doing.ENROLLING -> R.string.failure_invitation_body
                Doing.CHECKING -> R.string.failure_removed_body
            }
            FailureKind.BAD_ADDRESS -> R.string.failure_address_body
            FailureKind.SERVER_PROBLEM -> R.string.failure_server_body
            FailureKind.STORAGE -> when (doing) {
                Doing.ENROLLING -> R.string.failure_storage_enrolling_body
                Doing.CHECKING -> R.string.failure_storage_body
            }
        }

    companion object {
        fun of(error: Exception, doing: Doing): Failure = when (error) {
            is ClientException -> Failure(kindOf(error), doing, detailOf(error))
            is VaultException -> Failure(FailureKind.STORAGE, doing, error.message)
            // Room, or the keystore provider. Both mean this phone could not save.
            else -> Failure(FailureKind.STORAGE, doing, error.message ?: error.javaClass.simpleName)
        }

        // Dispatches on the variant and never on the text, and has no `else`: a
        // variant added to the core must be sorted here before the app compiles.
        private fun kindOf(error: ClientException): FailureKind = when (error) {
            is ClientException.ServerIdentity -> FailureKind.SERVER_IDENTITY
            is ClientException.Network -> FailureKind.OFFLINE
            is ClientException.Unauthorized -> FailureKind.NOT_ACCEPTED
            is ClientException.Address -> FailureKind.BAD_ADDRESS
            is ClientException.NotFound,
            is ClientException.ServerRefused,
            is ClientException.Protocol,
            is ClientException.Transport,
            -> FailureKind.SERVER_PROBLEM
            is ClientException.State,
            is ClientException.Session,
            is ClientException.Roster,
            is ClientException.Rng,
            -> FailureKind.STORAGE
        }

        private fun detailOf(error: ClientException): String? = when (error) {
            is ClientException.ServerIdentity -> error.detail
            is ClientException.Network -> error.detail
            is ClientException.Unauthorized -> null
            is ClientException.NotFound -> null
            is ClientException.ServerRefused -> error.detail
            is ClientException.Protocol -> error.detail
            is ClientException.Address -> error.detail
            is ClientException.State -> error.detail
            is ClientException.Session -> error.detail
            is ClientException.Roster -> error.detail
            is ClientException.Transport -> error.detail
            is ClientException.Rng -> error.detail
        }
    }
}
