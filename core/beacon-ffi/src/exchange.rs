//! What sending and receiving hands back.
//!
//! `beacon_client::Applied<T>` is generic, which cannot cross the boundary, so
//! each outcome carries its own ledger entries here.

use beacon_client::{Applied, Drained, HeldRow, Pumped, Received, Reconciled, Removed};

use crate::error::ClientException;
use crate::ledger::{LedgerEntryView, MessageTypeView};

fn entries(ledger: Vec<beacon_client::LedgerEntry>) -> Vec<LedgerEntryView> {
    ledger.into_iter().map(Into::into).collect()
}

/// A count, for display. Nothing counted here comes near the limit.
fn count(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

/// A message that arrived for the app to act on.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ReceivedView {
    /// The device that sent it, as the session authenticated it.
    pub peer: String,
    /// The envelope id.
    pub message_id: String,
    /// What it is.
    pub message_type: MessageTypeView,
    /// When the sender says it was sent, RFC 3339 UTC.
    pub sent: String,
    /// The type-specific body, as JSON.
    pub body: String,
}

impl From<Received> for ReceivedView {
    fn from(value: Received) -> Self {
        Self {
            peer: value.peer,
            message_id: value.message_id,
            message_type: value.message_type.into(),
            sent: value.sent,
            body: value.body,
        }
    }
}

/// What a drain did.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct DrainedView {
    /// Messages for the app.
    pub received: Vec<ReceivedView>,
    /// What went wrong, if anything did. The rest still counts, and has to be
    /// stored.
    pub interrupted: Option<ClientException>,
    /// Entries to append to the activity log.
    pub ledger: Vec<LedgerEntryView>,
}

impl From<Applied<Drained>> for DrainedView {
    fn from(value: Applied<Drained>) -> Self {
        let received = value.outcome.received.into_iter();
        Self {
            received: received.map(Into::into).collect(),
            interrupted: value.outcome.interrupted.map(Into::into),
            ledger: entries(value.ledger),
        }
    }
}

/// What a pump did.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct PumpedView {
    /// How many messages went out.
    pub sent: u32,
    /// How many are still queued.
    pub queued: u32,
    /// What went wrong, if anything did.
    pub interrupted: Option<ClientException>,
    /// Entries to append to the activity log.
    pub ledger: Vec<LedgerEntryView>,
}

impl From<Applied<Pumped>> for PumpedView {
    fn from(value: Applied<Pumped>) -> Self {
        Self {
            sent: count(value.outcome.sent),
            queued: count(value.outcome.queued),
            interrupted: value.outcome.interrupted.map(Into::into),
            ledger: entries(value.ledger),
        }
    }
}

/// What comparing the server's device list with the family found.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ReconciledView {
    /// Listed by the server and approved by nobody, revoked or not. **Show
    /// these**: it is the one place a host that adds a device becomes visible.
    pub unapproved: Vec<String>,
    /// Members the server has just been found to have revoked.
    pub revoked: Vec<String>,
    /// Members the server no longer lists.
    pub missing: Vec<String>,
    /// What stopped the follow-up work, if anything did. The findings stand.
    pub interrupted: Option<ClientException>,
    /// Entries to append to the activity log.
    pub ledger: Vec<LedgerEntryView>,
}

impl From<Applied<Reconciled>> for ReconciledView {
    fn from(value: Applied<Reconciled>) -> Self {
        Self {
            unapproved: value.outcome.unapproved,
            revoked: value.outcome.revoked,
            missing: value.outcome.missing,
            interrupted: value.outcome.interrupted.map(Into::into),
            ledger: entries(value.ledger),
        }
    }
}

/// What removing a device did.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct RemovedView {
    /// Whether the server has locked the device out. **Say so if not**: the
    /// family treats it as removed all the same, and the server is asked again.
    pub locked_out: bool,
    /// Why the server has not, if it was asked and did not.
    pub interrupted: Option<ClientException>,
    /// Entries to append to the activity log.
    pub ledger: Vec<LedgerEntryView>,
}

impl From<Applied<Removed>> for RemovedView {
    fn from(value: Applied<Removed>) -> Self {
        Self {
            locked_out: value.outcome.locked_out,
            interrupted: value.outcome.interrupted.map(Into::into),
            ledger: entries(value.ledger),
        }
    }
}

/// What the user's answer to a held admission did.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct ResolvedView {
    /// Whether there was anything to answer.
    pub resolved: bool,
    /// Entries to append to the activity log.
    pub ledger: Vec<LedgerEntryView>,
}

impl From<Applied<bool>> for ResolvedView {
    fn from(value: Applied<bool>) -> Self {
        Self {
            resolved: value.outcome,
            ledger: entries(value.ledger),
        }
    }
}

/// An admission waiting for this device's user.
#[derive(Debug, Clone, PartialEq, Eq, uniffi::Record)]
pub struct HeldRowView {
    /// The device asking to be let in.
    pub device_id: String,
    /// What it calls itself. Self-asserted.
    pub display_name: String,
    /// Who vouched for it.
    pub introduced_by: String,
    /// How many devices the introducer has added or removed in a day.
    pub events_in_window: u32,
}

impl From<HeldRow> for HeldRowView {
    fn from(value: HeldRow) -> Self {
        Self {
            device_id: value.device_id,
            display_name: value.display_name,
            introduced_by: value.introduced_by,
            events_in_window: count(value.events_in_window),
        }
    }
}
