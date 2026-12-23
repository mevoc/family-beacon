package se.mevoc.beacon.ui

import android.content.res.Resources
import se.mevoc.beacon.R
import se.mevoc.beacon.data.LedgerLine
import uniffi.beacon.DenyReasonView
import uniffi.beacon.FeatureView
import uniffi.beacon.LedgerEventView.*
import uniffi.beacon.MessageTypeView
import uniffi.beacon.RejectReasonView
import uniffi.beacon.RemovalReasonView

/**
 * One sentence per ledger event, in the phone's language.
 *
 * Every event has one and none are merged: if it changes who can reach you, you
 * get to read that it happened (docs/FamilyBeacon-Roster.md).
 */
class LedgerText(
    private val res: Resources,
    private val selfId: String,
    /** Display names by device id. */
    private val names: Map<String, String>,
) {
    fun sentence(line: LedgerLine): String {
        val peer = name(line.peer)
        return when (val e = line.event) {
            null -> s(R.string.ledger_unreadable)
            is Received -> s(R.string.ledger_received, peer, type(e.messageType))
            is ReceivedUnknownType -> s(R.string.ledger_received_unknown, peer, e.wireType)
            is Rejected -> s(R.string.ledger_rejected, peer, why(e.reason))
            is Sent -> s(R.string.ledger_sent, peer, type(e.messageType))
            is SendRefused -> s(R.string.ledger_send_refused, type(e.messageType), peer, why(e.reason))
            is SendDropped -> s(R.string.ledger_send_dropped, type(e.messageType), peer, e.reason)
            is MessageRefused -> s(R.string.ledger_message_refused, peer, e.reason)
            is SessionRestarted -> s(R.string.ledger_session_restarted, peer)
            is KeysRefused -> s(R.string.ledger_keys_refused, peer, e.reason)
            is ConsentChanged -> s(
                if (e.granted) R.string.ledger_consent_granted else R.string.ledger_consent_revoked,
                peer,
                feature(e.feature),
            )
            is PeerAdvertisedConsent -> s(
                if (e.granted) R.string.ledger_peer_granted else R.string.ledger_peer_revoked,
                peer,
                feature(e.feature),
            )
            is DeviceJoined -> when {
                e.vouchedBy != line.peer -> s(R.string.ledger_joined, peer, name(e.vouchedBy))
                line.peer == selfId -> s(R.string.ledger_founded_self)
                else -> s(R.string.ledger_founded, peer)
            }
            is DeviceRemoved -> when (e.reason) {
                RemovalReasonView.LEFT -> s(R.string.ledger_left, peer)
                RemovalReasonView.REMOVED -> s(R.string.ledger_removed, name(e.removedBy), peer)
                RemovalReasonView.LOST -> s(R.string.ledger_removed_lost, name(e.removedBy), peer)
            }
            is VouchRejected -> s(R.string.ledger_vouch_rejected, peer, e.reason)
            is AdmissionHeld -> s(R.string.ledger_admission_held, peer, e.eventsInWindow.toInt())
            is AdmissionResolved ->
                s(if (e.admitted) R.string.ledger_admitted else R.string.ledger_not_admitted, peer)
            is UnvouchedDeviceListed -> s(R.string.ledger_unvouched, peer)
            is EpochBumped -> s(R.string.ledger_epoch, e.epoch.toString())
            is FamilySplit -> s(R.string.ledger_split, name(e.counterpart))
            is ChannelEstablished ->
                s(if (e.outbound) R.string.ledger_channel_out else R.string.ledger_channel_in, peer)
            is ChannelOfferRefused -> s(R.string.ledger_channel_refused, peer, e.reason)
            is LabelsChanged -> when (e.field) {
                "display_name" -> s(R.string.ledger_label_name, peer, e.value)
                "member_group" -> s(R.string.ledger_label_group, peer, e.value)
                "role" -> s(R.string.ledger_label_role, peer, e.value)
                else -> s(R.string.ledger_label_other, peer, e.field, e.value)
            }
        }
    }

    /** A device with no known name keeps its id, so two strangers stay two. */
    private fun name(id: String): String =
        if (id == selfId) s(R.string.this_phone_inline) else names[id] ?: id

    private fun type(type: MessageTypeView): String = when (type) {
        is MessageTypeView.Location -> s(R.string.type_location)
        is MessageTypeView.Battery -> s(R.string.type_battery)
        is MessageTypeView.Sos -> s(R.string.type_sos)
        is MessageTypeView.SosClear -> s(R.string.type_sos_clear)
        is MessageTypeView.Attention -> s(R.string.type_attention)
        is MessageTypeView.GeofenceEvent -> s(R.string.type_geofence)
        is MessageTypeView.ConsentUpdate -> s(R.string.type_consent)
        is MessageTypeView.ConfigUpdate -> s(R.string.type_config)
        is MessageTypeView.MemberInfo -> s(R.string.type_member_info)
        is MessageTypeView.RosterIntroduce -> s(R.string.type_introduce)
        is MessageTypeView.RosterRemove -> s(R.string.type_remove)
        is MessageTypeView.RosterSync -> s(R.string.type_sync)
        is MessageTypeView.ChannelOffer -> s(R.string.type_channel_offer)
        is MessageTypeView.Receipt -> s(R.string.type_receipt)
        is MessageTypeView.Unknown -> s(R.string.type_unknown, type.wireType)
    }

    private fun feature(feature: FeatureView): String = when (feature) {
        is FeatureView.Location -> s(R.string.feature_location)
        is FeatureView.Battery -> s(R.string.feature_battery)
        is FeatureView.Geofence -> s(R.string.feature_geofence)
        is FeatureView.Attention -> s(R.string.feature_attention)
        is FeatureView.Receipts -> s(R.string.feature_receipts)
        is FeatureView.Unknown -> s(R.string.feature_unknown, feature.name)
    }

    private fun why(reason: DenyReasonView): String = when (reason) {
        is DenyReasonView.NoGrant -> s(R.string.deny_no_grant, feature(reason.feature))
        is DenyReasonView.NoInboundAllow -> s(R.string.deny_no_inbound, feature(reason.feature))
        is DenyReasonView.UnknownType -> s(R.string.deny_unknown_type, reason.wireType)
    }

    private fun why(reason: RejectReasonView): String = when (reason) {
        is RejectReasonView.Malformed -> s(R.string.reject_malformed)
        is RejectReasonView.UnsupportedVersion -> s(R.string.reject_version, reason.found.toInt())
        is RejectReasonView.EmptyField -> s(R.string.reject_empty_field, reason.field)
        is RejectReasonView.BodyNotObject -> s(R.string.reject_malformed)
        is RejectReasonView.BadTimestamp -> s(R.string.reject_timestamp, reason.value)
        is RejectReasonView.SenderMismatch ->
            s(R.string.reject_sender, name(reason.claimed), name(reason.authenticated))
    }

    private fun s(id: Int, vararg args: Any): String = res.getString(id, *args)
}
