package se.mevoc.beacon

import android.app.Application
import se.mevoc.beacon.core.RustCore
import se.mevoc.beacon.data.BeaconDatabase
import se.mevoc.beacon.data.DeviceRepository
import se.mevoc.beacon.data.KeystoreKey
import se.mevoc.beacon.data.Ledger
import se.mevoc.beacon.data.Vault

/** Builds the two objects everything else shares. */
class BeaconApp : Application() {
    val ledger by lazy { Ledger(BeaconDatabase.open(this).ledger()) }

    val device by lazy {
        // noBackupFilesDir and never cacheDir: the system may empty a cache, and
        // this is the only copy of the phone's place in the family.
        val directory = noBackupFilesDir.resolve("vault")
        DeviceRepository(RustCore, Vault(directory, KeystoreKey()), ledger)
    }
}
