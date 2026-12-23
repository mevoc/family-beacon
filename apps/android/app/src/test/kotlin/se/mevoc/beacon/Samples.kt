package se.mevoc.beacon

import uniffi.beacon.DenyReasonView
import uniffi.beacon.FeatureView
import uniffi.beacon.LedgerEventView
import uniffi.beacon.LedgerEventView.*
import uniffi.beacon.MessageTypeView
import uniffi.beacon.RejectReasonView
import uniffi.beacon.RemovalReasonView

/** Every value of the ledger's vocabulary, so a test can claim "all of them". */
object Samples {
    val types: List<MessageTypeView> = listOf(
        MessageTypeView.Location, MessageTypeView.Battery, MessageTypeView.Sos,
        MessageTypeView.SosClear, MessageTypeView.Attention, MessageTypeView.GeofenceEvent,
        MessageTypeView.ConsentUpdate, MessageTypeView.ConfigUpdate, MessageTypeView.MemberInfo,
        MessageTypeView.RosterIntroduce, MessageTypeView.RosterRemove, MessageTypeView.RosterSync,
        MessageTypeView.ChannelOffer, MessageTypeView.Receipt, MessageTypeView.Unknown("presence"),
        // A peer picks this string, so it may pick one of ours.
        MessageTypeView.Unknown("location"),
    )

    val features: List<FeatureView> = listOf(
        FeatureView.Location, FeatureView.Battery, FeatureView.Geofence, FeatureView.Attention,
        FeatureView.Receipts, FeatureView.Unknown("presence"), FeatureView.Unknown("location"),
    )

    val denials: List<DenyReasonView> =
        features.flatMap { listOf(DenyReasonView.NoGrant(it), DenyReasonView.NoInboundAllow(it)) } +
            DenyReasonView.UnknownType("presence")

    val rejections: List<RejectReasonView> = listOf(
        RejectReasonView.Malformed("not json"),
        RejectReasonView.UnsupportedVersion(255u),
        RejectReasonView.EmptyField("sender"),
        RejectReasonView.BodyNotObject,
        RejectReasonView.BadTimestamp("yesterday"),
        RejectReasonView.SenderMismatch("dev_A", "dev_B"),
    )

    val events: List<LedgerEventView> =
        types.map { Received(it) } + types.map { Sent(it) } +
            ReceivedUnknownType("presence") +
            rejections.map { Rejected(it) } +
            denials.map { SendRefused(MessageTypeView.Location, it) } +
            features.flatMap { feature ->
                listOf(true, false).flatMap {
                    listOf(ConsentChanged(feature, it), PeerAdvertisedConsent(feature, it))
                }
            } +
            RemovalReasonView.entries.map { DeviceRemoved("dev_B", it) } +
            listOf(true, false).flatMap { listOf(AdmissionResolved(it), ChannelEstablished(it)) } +
            listOf("display_name", "member_group", "role", "future").map { LabelsChanged(it, "Emma") } +
            listOf(
                DeviceJoined("dev_A"),
                SendDropped(MessageTypeView.RosterSync, "too many messages are waiting"),
                MessageRefused("it could not be decrypted"),
                SessionRestarted,
                KeysRefused("the server has none"),
                VouchRejected("bad signature"),
                AdmissionHeld(6u),
                UnvouchedDeviceListed,
                EpochBumped(ULong.MAX_VALUE),
                FamilySplit("dev_B"),
                ChannelOfferRefused("not for this device"),
            )
}
