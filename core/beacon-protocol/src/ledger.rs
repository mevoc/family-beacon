//! The transparency ledger: the protocol-level half of the ethical line.
//!
//! `docs/FamilyBeacon-Protocol.md` → Design constraints states the rule without
//! an exception: every message sent or received produces an entry, and *a type
//! that "shouldn't be shown to the user" is a design smell*. ETHICS.md carries
//! the same rule for the server side — no query about a device may be invisible
//! to that device.
//!
//! This module is the vocabulary, not the storage. Persistence belongs to the
//! app layer, which owns the platform's database; the core's job is to make it
//! impossible to handle a message without producing the entry that names it.
//! That is why the receive path returns [`crate::Reception`] — outcome and
//! ledger entry together — rather than letting a caller take one and skip the
//! other.

use crate::consent::{DenyReason, Feature};
use crate::envelope::{MessageType, RejectReason};
use crate::roster::RemovalReason;

/// Which way a ledgered event moved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Arrived from a peer.
    Inbound,
    /// Left for a peer.
    Outbound,
    /// Neither: a decision this device made about a peer, such as a revocation.
    Local,
}

/// What happened, in terms a person can be shown.
#[derive(Debug, Clone, PartialEq)]
pub enum LedgerEvent {
    /// A message of a known type was accepted.
    Received {
        /// The type that arrived.
        message_type: MessageType,
    },
    /// A message this build does not understand arrived. Ledgered by name so
    /// the user can be told what to do about it ("app update needed?"); the
    /// body is dropped and nothing is acknowledged.
    ReceivedUnknownType {
        /// The wire type string, verbatim.
        wire_type: String,
    },
    /// A message was refused at the boundary.
    Rejected {
        /// Why.
        reason: RejectReason,
    },
    /// A message left this device.
    Sent {
        /// The type that was sent.
        message_type: MessageType,
    },
    /// The producer refused to emit, which is where consent is enforced.
    SendRefused {
        /// What the app tried to send.
        message_type: MessageType,
        /// Why the protocol layer refused.
        reason: DenyReason,
    },
    /// A message this device had queued will never be sent.
    ///
    /// `docs/FamilyBeacon-Protocol.md` → Offline behaviour: a drop is ledgered,
    /// not only a send.
    SendDropped {
        /// What it was.
        message_type: MessageType,
        /// Why, in words that can be shown.
        reason: String,
    },
    /// Something arrived that was not accepted, and there is no envelope to
    /// blame: it could not be decrypted, or its sender is not in the family.
    MessageRefused {
        /// Why, in words that can be shown.
        reason: String,
    },
    /// The encrypted session with a peer started over. Ordinary after a
    /// reinstall or a lost message, and worth noticing if it keeps happening.
    SessionRestarted,
    /// The server did not hand out the keys the family approved for a peer: it
    /// had others, or none. Nothing was encrypted to them.
    KeysRefused {
        /// Why, in words that can be shown.
        reason: String,
    },
    /// This device's own user changed a grant.
    ConsentChanged {
        /// The feature.
        feature: Feature,
        /// Whether it is now granted.
        granted: bool,
    },
    /// A peer advertised the state of a grant it holds — informational, and
    /// enforced by that peer refusing to emit, never by this device.
    PeerAdvertisedConsent {
        /// The feature.
        feature: Feature,
        /// Whether the peer says it is granted.
        granted: bool,
    },

    // Membership events (`docs/FamilyBeacon-Roster.md` → Ledgering). That
    // section's rule of thumb is the reason each of these is a separate variant
    // rather than one `MembershipChanged`: **if it changes who can reach you, it
    // is a ledger event with a sentence a person can read.** None of them may be
    // aggregated away, and the state machine that produces them is
    // `beacon-roster`.
    /// A device was admitted to the family, and who vouched for it.
    DeviceJoined {
        /// The device that vouched. Equals the joined device itself only for the
        /// founding device, which self-vouches.
        vouched_by: String,
    },
    /// A device was removed, by whom and for which stated reason.
    DeviceRemoved {
        /// The device that signed the tombstone. Equals the subject when a
        /// device removed itself.
        removed_by: String,
        /// The stated reason.
        reason: RemovalReason,
    },
    /// A vouch was refused. The reason is a sentence-worthy string produced by
    /// the roster layer, because the refusal vocabulary belongs to the state
    /// machine rather than to this crate.
    VouchRejected {
        /// Why, in terms that can be shown.
        reason: String,
    },
    /// A vouch exceeded the introducer's churn budget and is held for the
    /// verifier's own user to approve.
    AdmissionHeld {
        /// How many membership events that introducer signed inside the window,
        /// which is the number to show: "Dad's phone has added or removed 6
        /// devices today — admit Emma's tablet?"
        events_in_window: usize,
    },
    /// A held admission was resolved by this device's user.
    AdmissionResolved {
        /// Whether it was admitted.
        admitted: bool,
    },
    /// A device exists on the server that no family member vouched for.
    ///
    /// The injected-device signal — the one place a dishonest host becomes
    /// visible to the family. Never an admission.
    UnvouchedDeviceListed,
    /// The epoch advanced, which every removal causes.
    EpochBumped {
        /// The epoch now established.
        epoch: u64,
    },
    /// This device and a peer hold removals for each other.
    ///
    /// Surfaced, never resolved: there is no principled winner, and any
    /// automatic tie-break would let a device manufacture the outcome.
    FamilySplit {
        /// The device on the other side of the split.
        counterpart: String,
    },
    /// A pair channel became usable in one direction.
    ///
    /// Squarely inside the ledger's rule of thumb — it changes who can reach
    /// you — and worth showing on its own: "Emma's phone can now reach you" is
    /// the observable half of a join completing.
    ChannelEstablished {
        /// Whether this device can now *send* to the peer (as opposed to the
        /// peer having been given the address to send here).
        outbound: bool,
    },
    /// A channel offer was refused.
    ChannelOfferRefused {
        /// Why, in terms that can be shown.
        reason: String,
    },
    /// A peer changed one of its self-asserted labels.
    LabelsChanged {
        /// Which label: `display_name`, `member_group` or `role`.
        field: &'static str,
        /// What it is now.
        value: String,
    },
}

/// One entry in the device's activity log.
///
/// Deliberately free of a timestamp field: the clock is the app layer's, and a
/// core that invented its own would produce entries that disagree with the rest
/// of the device's log.
#[derive(Debug, Clone, PartialEq)]
pub struct LedgerEntry {
    /// Which way it moved.
    pub direction: Direction,
    /// The device at the other end.
    pub peer: String,
    /// The envelope id, where the event has one.
    pub message_id: Option<String>,
    /// What happened.
    pub event: LedgerEvent,
}

impl LedgerEntry {
    /// An inbound entry.
    pub fn inbound(peer: &str, message_id: Option<String>, event: LedgerEvent) -> Self {
        Self {
            direction: Direction::Inbound,
            peer: peer.to_owned(),
            message_id,
            event,
        }
    }

    /// An outbound entry.
    pub fn outbound(peer: &str, message_id: Option<String>, event: LedgerEvent) -> Self {
        Self {
            direction: Direction::Outbound,
            peer: peer.to_owned(),
            message_id,
            event,
        }
    }

    /// A local decision about a peer.
    pub fn local(peer: &str, event: LedgerEvent) -> Self {
        Self {
            direction: Direction::Local,
            peer: peer.to_owned(),
            message_id: None,
            event,
        }
    }
}
