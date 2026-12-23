package se.mevoc.beacon.data

import android.content.Context
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.Insert
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.Room
import androidx.room.RoomDatabase
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map
import uniffi.beacon.DirectionView
import uniffi.beacon.LedgerEntryView
import uniffi.beacon.LedgerEventView
import java.time.Instant

/**
 * One line of the activity log, as stored.
 *
 * The event is stored, not a sentence about it, so the log reads in whichever
 * language the phone is set to now.
 */
@Entity(tableName = "ledger")
data class LedgerRow(
    @PrimaryKey(autoGenerate = true) val id: Long = 0,
    /** When this phone recorded it, by this phone's clock. The core has none. */
    val at: Long,
    val direction: String,
    val peer: String,
    val messageId: String?,
    val kind: String,
    val details: String,
)

/** Append and read. There is deliberately no update and no delete. */
@Dao
interface LedgerDao {
    @Insert
    suspend fun append(rows: List<LedgerRow>)

    @Query("SELECT * FROM ledger ORDER BY id DESC")
    fun newestFirst(): Flow<List<LedgerRow>>
}

@Database(entities = [LedgerRow::class], version = 1)
abstract class BeaconDatabase : RoomDatabase() {
    abstract fun ledger(): LedgerDao

    companion object {
        // No destructive fallback. A log that empties itself on an upgrade is
        // not a transparency log.
        fun open(context: Context): BeaconDatabase =
            Room.databaseBuilder(context, BeaconDatabase::class.java, "beacon.db").build()
    }
}

/** A log line as the screen gets it. [event] is null if this version cannot read it. */
data class LedgerLine(
    val id: Long,
    val at: Instant,
    val direction: DirectionView,
    val peer: String,
    val event: LedgerEventView?,
)

class Ledger(private val dao: LedgerDao) {
    /** Every line, newest first. Paging arrives with slice 2's activity screen. */
    val lines: Flow<List<LedgerLine>> = dao.newestFirst().map { rows ->
        rows.map { row ->
            LedgerLine(
                id = row.id,
                at = Instant.ofEpochMilli(row.at),
                direction = LedgerCodec.direction(row.direction),
                peer = row.peer,
                // Never dropped: an unreadable line is still shown as a line.
                event = LedgerCodec.decode(row.kind, row.details),
            )
        }
    }

    /** All of [entries] or none of them, in the order the core produced them. */
    suspend fun append(entries: List<LedgerEntryView>, at: Instant) {
        dao.append(
            entries.map { entry ->
                val (kind, details) = LedgerCodec.encode(entry.event)
                LedgerRow(
                    at = at.toEpochMilli(),
                    direction = LedgerCodec.direction(entry.direction),
                    peer = entry.peer,
                    messageId = entry.messageId,
                    kind = kind,
                    details = details,
                )
            },
        )
    }
}
