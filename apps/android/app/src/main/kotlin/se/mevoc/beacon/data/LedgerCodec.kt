package se.mevoc.beacon.data

import org.json.JSONException
import org.json.JSONObject
import uniffi.beacon.DenyReasonView
import uniffi.beacon.DirectionView
import uniffi.beacon.FeatureView
import uniffi.beacon.LedgerEventView
import uniffi.beacon.LedgerEventView.*
import uniffi.beacon.MessageTypeView
import uniffi.beacon.RejectReasonView
import uniffi.beacon.RemovalReasonView

/**
 * Ledger events to and from their stored form.
 *
 * The names below are stored on people's phones, so they are written out rather
 * than taken from class names, which a rename or R8 would change. Encoding is
 * exhaustive: an event added to the core does not compile until it has a name
 * here. Decoding never throws, because one bad line must not take the log down.
 */
internal object LedgerCodec {

    fun encode(event: LedgerEventView): Pair<String, String> {
        val json = JSONObject()
        val kind = when (event) {
            is Received -> "received".also { json.type(event.messageType) }
            is ReceivedUnknownType -> "received_unknown".also { json.put("wire", event.wireType) }
            is Rejected -> "rejected".also { json.reject(event.reason) }
            is Sent -> "sent".also { json.type(event.messageType) }
            is SendRefused -> "send_refused".also {
                json.type(event.messageType)
                json.deny(event.reason)
            }
            is SendDropped -> "send_dropped".also {
                json.type(event.messageType).put("reason", event.reason)
            }
            is MessageRefused -> "message_refused".also { json.put("reason", event.reason) }
            is SessionRestarted -> "session_restarted"
            is KeysRefused -> "keys_refused".also { json.put("reason", event.reason) }
            is ConsentChanged -> "consent_changed".also {
                json.feature(event.feature).put("granted", event.granted)
            }
            is PeerAdvertisedConsent -> "peer_consent".also {
                json.feature(event.feature).put("granted", event.granted)
            }
            is DeviceJoined -> "device_joined".also { json.put("by", event.vouchedBy) }
            is DeviceRemoved -> "device_removed".also {
                json.put("by", event.removedBy).put("reason", removal(event.reason))
            }
            is VouchRejected -> "vouch_rejected".also { json.put("reason", event.reason) }
            is AdmissionHeld -> "admission_held".also { json.put("events", event.eventsInWindow.toLong()) }
            is AdmissionResolved -> "admission_resolved".also { json.put("admitted", event.admitted) }
            is UnvouchedDeviceListed -> "unvouched_device"
            is EpochBumped -> "epoch".also { json.put("epoch", event.epoch.toString()) }
            is FamilySplit -> "family_split".also { json.put("counterpart", event.counterpart) }
            is ChannelEstablished -> "channel_established".also { json.put("outbound", event.outbound) }
            is ChannelOfferRefused -> "channel_offer_refused".also { json.put("reason", event.reason) }
            is LabelsChanged -> "labels_changed".also {
                json.put("field", event.field).put("value", event.value)
            }
        }
        return kind to json.toString()
    }

    /** The event, or null if this version does not know [kind] or cannot read it. */
    fun decode(kind: String, details: String): LedgerEventView? = try {
        val json = JSONObject(details)
        when (kind) {
            "received" -> Received(json.type())
            "received_unknown" -> ReceivedUnknownType(json.getString("wire"))
            "rejected" -> Rejected(json.reject())
            "sent" -> Sent(json.type())
            "send_refused" -> SendRefused(json.type(), json.deny())
            "send_dropped" -> SendDropped(json.type(), json.getString("reason"))
            "message_refused" -> MessageRefused(json.getString("reason"))
            "session_restarted" -> SessionRestarted
            "keys_refused" -> KeysRefused(json.getString("reason"))
            "consent_changed" -> ConsentChanged(json.feature(), json.getBoolean("granted"))
            "peer_consent" -> PeerAdvertisedConsent(json.feature(), json.getBoolean("granted"))
            "device_joined" -> DeviceJoined(json.getString("by"))
            "device_removed" -> DeviceRemoved(json.getString("by"), removal(json.getString("reason")))
            "vouch_rejected" -> VouchRejected(json.getString("reason"))
            "admission_held" -> AdmissionHeld(json.getLong("events").toUInt())
            "admission_resolved" -> AdmissionResolved(json.getBoolean("admitted"))
            "unvouched_device" -> UnvouchedDeviceListed
            "epoch" -> EpochBumped(json.getString("epoch").toULong())
            "family_split" -> FamilySplit(json.getString("counterpart"))
            "channel_established" -> ChannelEstablished(json.getBoolean("outbound"))
            "channel_offer_refused" -> ChannelOfferRefused(json.getString("reason"))
            "labels_changed" -> LabelsChanged(json.getString("field"), json.getString("value"))
            else -> null
        }
    } catch (_: JSONException) {
        null
    } catch (_: IllegalArgumentException) {
        null
    }

    fun direction(value: DirectionView): String = when (value) {
        DirectionView.INBOUND -> "in"
        DirectionView.OUTBOUND -> "out"
        DirectionView.LOCAL -> "local"
    }

    fun direction(stored: String): DirectionView = when (stored) {
        "in" -> DirectionView.INBOUND
        "out" -> DirectionView.OUTBOUND
        else -> DirectionView.LOCAL
    }

    // --- nested values --------------------------------------------------------

    private fun JSONObject.type(value: MessageTypeView): JSONObject = when (value) {
        is MessageTypeView.Location -> put("type", "location")
        is MessageTypeView.Battery -> put("type", "battery")
        is MessageTypeView.Sos -> put("type", "sos")
        is MessageTypeView.SosClear -> put("type", "sos_clear")
        is MessageTypeView.Attention -> put("type", "attention")
        is MessageTypeView.GeofenceEvent -> put("type", "geofence_event")
        is MessageTypeView.ConsentUpdate -> put("type", "consent_update")
        is MessageTypeView.ConfigUpdate -> put("type", "config_update")
        is MessageTypeView.MemberInfo -> put("type", "member_info")
        is MessageTypeView.RosterIntroduce -> put("type", "roster_introduce")
        is MessageTypeView.RosterRemove -> put("type", "roster_remove")
        is MessageTypeView.RosterSync -> put("type", "roster_sync")
        is MessageTypeView.ChannelOffer -> put("type", "channel_offer")
        is MessageTypeView.Receipt -> put("type", "receipt")
        // The peer chose this string, so it gets a field of its own: it must not
        // be able to read back as one of the names above.
        is MessageTypeView.Unknown -> put("type_unknown", value.wireType)
    }

    private fun JSONObject.type(): MessageTypeView {
        if (has("type_unknown")) return MessageTypeView.Unknown(getString("type_unknown"))
        return when (val name = getString("type")) {
            "location" -> MessageTypeView.Location
            "battery" -> MessageTypeView.Battery
            "sos" -> MessageTypeView.Sos
            "sos_clear" -> MessageTypeView.SosClear
            "attention" -> MessageTypeView.Attention
            "geofence_event" -> MessageTypeView.GeofenceEvent
            "consent_update" -> MessageTypeView.ConsentUpdate
            "config_update" -> MessageTypeView.ConfigUpdate
            "member_info" -> MessageTypeView.MemberInfo
            "roster_introduce" -> MessageTypeView.RosterIntroduce
            "roster_remove" -> MessageTypeView.RosterRemove
            "roster_sync" -> MessageTypeView.RosterSync
            "channel_offer" -> MessageTypeView.ChannelOffer
            "receipt" -> MessageTypeView.Receipt
            else -> MessageTypeView.Unknown(name)
        }
    }

    private fun JSONObject.feature(value: FeatureView): JSONObject = when (value) {
        is FeatureView.Location -> put("feature", "location")
        is FeatureView.Battery -> put("feature", "battery")
        is FeatureView.Geofence -> put("feature", "geofence")
        is FeatureView.Attention -> put("feature", "attention")
        is FeatureView.Receipts -> put("feature", "receipts")
        is FeatureView.Unknown -> put("feature_unknown", value.name)
    }

    private fun JSONObject.feature(): FeatureView {
        if (has("feature_unknown")) return FeatureView.Unknown(getString("feature_unknown"))
        return when (val name = getString("feature")) {
            "location" -> FeatureView.Location
            "battery" -> FeatureView.Battery
            "geofence" -> FeatureView.Geofence
            "attention" -> FeatureView.Attention
            "receipts" -> FeatureView.Receipts
            else -> FeatureView.Unknown(name)
        }
    }

    private fun JSONObject.deny(value: DenyReasonView): JSONObject = when (value) {
        is DenyReasonView.NoGrant -> put("why", "no_grant").feature(value.feature)
        is DenyReasonView.NoInboundAllow -> put("why", "no_inbound_allow").feature(value.feature)
        is DenyReasonView.UnknownType -> put("why", "unknown_type").put("wire", value.wireType)
    }

    private fun JSONObject.deny(): DenyReasonView = when (val why = getString("why")) {
        "no_grant" -> DenyReasonView.NoGrant(feature())
        "no_inbound_allow" -> DenyReasonView.NoInboundAllow(feature())
        "unknown_type" -> DenyReasonView.UnknownType(getString("wire"))
        else -> throw IllegalArgumentException(why)
    }

    private fun JSONObject.reject(value: RejectReasonView): JSONObject = when (value) {
        is RejectReasonView.Malformed -> put("why", "malformed").put("detail", value.detail)
        is RejectReasonView.UnsupportedVersion -> put("why", "version").put("found", value.found.toInt())
        is RejectReasonView.EmptyField -> put("why", "empty_field").put("field", value.field)
        is RejectReasonView.BodyNotObject -> put("why", "body_not_object")
        is RejectReasonView.BadTimestamp -> put("why", "bad_timestamp").put("value", value.value)
        is RejectReasonView.SenderMismatch ->
            put("why", "sender_mismatch")
                .put("claimed", value.claimed)
                .put("authenticated", value.authenticated)
    }

    private fun JSONObject.reject(): RejectReasonView = when (val why = getString("why")) {
        "malformed" -> RejectReasonView.Malformed(getString("detail"))
        "version" -> RejectReasonView.UnsupportedVersion(getInt("found").toUByte())
        "empty_field" -> RejectReasonView.EmptyField(getString("field"))
        "body_not_object" -> RejectReasonView.BodyNotObject
        "bad_timestamp" -> RejectReasonView.BadTimestamp(getString("value"))
        "sender_mismatch" ->
            RejectReasonView.SenderMismatch(getString("claimed"), getString("authenticated"))
        else -> throw IllegalArgumentException(why)
    }

    private fun removal(value: RemovalReasonView): String = when (value) {
        RemovalReasonView.LEFT -> "left"
        RemovalReasonView.REMOVED -> "removed"
        RemovalReasonView.LOST -> "lost"
    }

    private fun removal(stored: String): RemovalReasonView = when (stored) {
        "left" -> RemovalReasonView.LEFT
        "removed" -> RemovalReasonView.REMOVED
        "lost" -> RemovalReasonView.LOST
        else -> throw IllegalArgumentException(stored)
    }
}
