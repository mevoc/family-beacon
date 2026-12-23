//! Sending and receiving: the part of the client that runs again and again.
//!
//! The app drives it, from WorkManager or from a screen, in this order:
//!
//! ```text
//!   drain()         read what arrived, act on it, queue the answers
//!   snapshot()      the app stores the blob, and the ledger entries before it
//!   acknowledge()   now the server may forget what was read
//!   pump_outbox()   send what is queued
//!   snapshot()
//!   reconcile()     compare with the server's list, and lock removed devices out
//!   snapshot()
//! ```
//!
//! The order is not a style. The process can die between any two of these, and
//! two things must survive that:
//!
//! - **Nothing read is lost.** The server keeps a message until it is
//!   acknowledged, so acknowledging before the result is stored would lose it.
//! - **No message key is used twice.** Encrypting moves the session forward. If
//!   the app dies after sending and before storing, it comes back with a session
//!   that has forgotten the move, and the next message would reuse a key: the
//!   peer could not read it, however urgent it was. A stored outbox that is not
//!   empty is the trace that leaves, so [`Client::open`] marks those peers and
//!   the next pump opens a fresh session with each before it sends anything.
//!
//! A removal is the third: once the server has locked a device out, the family
//! must be able to say who did it. Everything here depends on the blob being
//! stored in between, so [`Client::acknowledge`], [`Client::pump_outbox`] and
//! [`Client::reconcile`] refuse to run on state that has not been through
//! [`Client::snapshot`].
//!
//! # What is decided here
//!
//! Sequence, and nothing else. Whether a vouch counts, an offer may be acted on
//! or a message may leave belongs to `beacon-roster` and `beacon-protocol`. A
//! channel's id is the peer's device id, which is what says whose session reads
//! a delivery.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, SystemTime};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use beacon_protocol::consent::{ConsentState, Emission, SendDecision};
use beacon_protocol::envelope::{ENVELOPE_VERSION, Envelope, MessageType, RejectReason};
use beacon_protocol::ledger::{LedgerEntry, LedgerEvent};
use beacon_protocol::roster::{
    ChannelAddress, ChannelOffer, RemovalReason, RosterIntroduce, RosterRemove, RosterSync,
};
use beacon_protocol::{Outcome, receive};
use beacon_roster::Applied;
use beacon_roster::pairing::{OfferRefusal, accept_offer, offered, relay_target};
use beacon_roster::roster::{Admission, Roster, ServerFinding};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sund_client::bundle::{PeerKeys, SignedBundle};
use sund_client::client::SundError;
use sund_client::identity::IdentityPublicKey;
use sund_client::outbox::{DeferReason, Enqueue};
use sund_client::rfc3339;
use sund_client::transport::{Priority, Transport, TransportError};

use crate::client::Client;
use crate::error::ClientError;
use crate::seeds::{random_id, random_seed};

/// How long the server holds a membership message: Sund's ceiling. The spec
/// calls these durable, and a phone can be off for days.
const MEMBERSHIP_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// How many handled message ids to remember per peer. Repeats come from a send
/// whose answer was lost, so they arrive close together.
const REMEMBERED_IDS: usize = 256;

/// How many offers brought by one member may wait for the vouch that makes sense
/// of them. Counted per member, so that nobody can take up the others' room.
const MAX_PARKED: usize = beacon_roster::MAX_ACTIVE_DEVICES;

/// How long leaving waits for the rest of the family to be told. After that the
/// server is told anyway: nobody can be kept in by a queue that will not empty.
const LEAVING_GRACE: Duration = Duration::from_secs(24 * 60 * 60);

/// How many messages may wait for a channel to open.
const MAX_WAITING: usize = 200;

/// The least time between two sessions reopened because a peer could not be
/// read. A host can replay an old frame at will, and must not be able to keep a
/// pair of devices busy with it.
const REOPEN_INTERVAL: Duration = Duration::from_secs(60 * 60);

/// A message that arrived for the app to act on.
///
/// Membership and pairing messages are handled inside the core and never show up
/// here; what they led to is in the ledger entries beside it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Received {
    /// The device the session authenticated as the sender.
    pub peer: String,
    /// The envelope id.
    pub message_id: String,
    /// What it is.
    pub message_type: MessageType,
    /// When the sender says it was sent, RFC 3339 UTC.
    pub sent: String,
    /// The type-specific body, as JSON.
    pub body: String,
}

/// What [`Client::drain`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Drained {
    /// Messages for the app.
    pub received: Vec<Received>,
    /// What stopped it early, if anything did. What was read before that still
    /// counts, and has to be stored.
    pub interrupted: Option<ClientError>,
}

/// What [`Client::pump_outbox`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Pumped {
    /// How many messages went out.
    pub sent: usize,
    /// How many are still queued.
    pub queued: usize,
    /// What stopped it early, if anything did.
    pub interrupted: Option<ClientError>,
}

/// What comparing the server's device list with the family found.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Reconciled {
    /// Listed by the server and approved by nobody, revoked or not. The one
    /// place a host that adds a device becomes visible.
    pub unapproved: Vec<String>,
    /// Members the server has just been found to have revoked. They are out of
    /// the family here from now on, and a new vouch can bring them back.
    pub revoked: Vec<String>,
    /// Members the server no longer lists.
    pub missing: Vec<String>,
    /// Devices this one has removed, that the server has now locked out.
    pub locked_out: Vec<String>,
    /// What stopped the follow-up work, if anything did. The findings stand.
    pub interrupted: Option<ClientError>,
}

/// An admission waiting for this device's user, because its introducer has been
/// unusually busy.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeldRow {
    /// The device asking to be let in.
    pub device_id: String,
    /// What it calls itself. Self-asserted.
    pub display_name: String,
    /// Who vouched for it.
    pub introduced_by: String,
    /// How many devices the introducer has added or removed in a day.
    pub events_in_window: usize,
}

/// What the exchange carries across a restart.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ExchangeState {
    /// Per peer.
    peers: BTreeMap<String, PeerState>,
    /// What each outbox entry is, so that sending it can be ledgered by name.
    queued: BTreeMap<u64, Queued>,
    /// Messages for members there is no channel to yet. **Holds plaintext.**
    waiting: Vec<Waiting>,
    /// Offers that cannot be settled yet.
    parked: Vec<Parked>,
    /// Set on a device that has just joined, until it has given out its
    /// addresses.
    introducing: Option<Introducing>,
    /// Unapproved devices already in the ledger, which should say so once and
    /// not at every wake.
    strangers: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct PeerState {
    /// The last `seq` used towards this peer.
    seq: u64,
    /// Envelope ids already acted on, oldest first.
    seen: Vec<String>,
    /// Deliveries acted on and not yet acknowledged. The server offers these
    /// again until it is told, and they are skipped while they are here.
    unacknowledged: Vec<String>,
    /// Whether this peer has been given the address of the queue it writes to.
    address_given: bool,
    /// Whether to open a new session before sending anything more.
    reopen: bool,
    /// Whether the ledger says that the server's keys for this peer were refused.
    keys_refused: bool,
    /// When a session was last reopened because the peer could not be read.
    reopened_at_secs: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Queued {
    message_type: MessageType,
    message_id: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Waiting {
    peer: String,
    message_type: MessageType,
    body: serde_json::Value,
    #[serde(default)]
    coalesce_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Parked {
    offer: ChannelOffer,
    relayed_by: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Introducing {
    introducer: String,
    /// Members still to be given an address, the introducer included.
    owed: Vec<String>,
}

/// `member_info`, as this build writes it. Read field by field, because a peer
/// may leave any of them out.
#[derive(Debug, Serialize, Deserialize)]
struct MemberInfo {
    #[serde(default)]
    display_name: Option<String>,
    #[serde(default)]
    member_group: Option<String>,
    #[serde(default)]
    role: Option<String>,
    #[serde(default)]
    proto_v: Option<u8>,
}

impl ExchangeState {
    fn peer(&mut self, peer: &str) -> &mut PeerState {
        self.peers.entry(peer.to_owned()).or_default()
    }

    /// See the module documentation: these peers may have been sent messages the
    /// restored sessions know nothing about.
    pub(crate) fn distrust_sessions_with(&mut self, peers: impl IntoIterator<Item = String>) {
        for peer in peers {
            self.peer(&peer).reopen = true;
        }
    }

    pub(crate) fn begin_introducing(&mut self, introducer: &str, owed: Vec<String>) {
        self.introducing = Some(Introducing {
            introducer: introducer.to_owned(),
            owed,
        });
    }

    pub(crate) fn address_given_to(&mut self, peer: &str) {
        self.peer(peer).address_given = true;
    }

    pub(crate) fn no_longer_a_stranger(&mut self, device: &str) {
        self.strangers.remove(device);
    }
}

/// What went wrong over several steps that do not depend on each other.
///
/// A failure that concerns one peer must not hold up the rest. One that concerns
/// the connection meets every request alike, so going on would only repeat it.
#[derive(Default)]
struct Trouble {
    first: Option<ClientError>,
}

impl Trouble {
    /// Take note of a result. Returns whether it is worth going on.
    fn passes(&mut self, result: Result<(), ClientError>) -> bool {
        let Err(error) = result else {
            return true;
        };
        let connection = matches!(
            error,
            ClientError::ServerIdentity { .. } | ClientError::Network { .. }
        );
        // It is also the more important thing to report, and that this is not
        // the family's server is the most important of all.
        let known = self
            .first
            .as_ref()
            .is_some_and(ClientError::is_server_identity);
        if self.first.is_none() || error.is_server_identity() || (connection && !known) {
            self.first = Some(error);
        }
        !connection
    }

    fn into_result(self) -> Result<(), ClientError> {
        self.first.map_or(Ok(()), Err)
    }
}

/// Why a peer's keys could not be had.
pub(crate) enum KeysError {
    /// Worth asking again.
    Unavailable(ClientError),
    /// They came, and are not the ones the family approved, or the server says
    /// there are none. Worth a line in the log, and asking again later.
    Refused(String),
}

impl Client {
    /// Read everything that has arrived, and act on it.
    ///
    /// Queues answers but sends nothing: see the module documentation for what
    /// has to happen between this and [`Self::acknowledge`].
    pub fn drain(&mut self, now: SystemTime) -> Applied<Drained> {
        let mut ledger = std::mem::take(&mut self.unlogged);
        let mut drained = Drained::default();

        let mut trouble = Trouble::default();
        let _ = trouble.passes(self.introduce_self(now, &mut ledger))
            && trouble.passes(self.settle_offers(now, &mut ledger))
            && trouble.passes(self.read_channels(now, &mut drained.received, &mut ledger))
            // What was just read may have brought an offer, or the vouch an
            // earlier one was waiting for.
            && trouble.passes(self.settle_offers(now, &mut ledger));
        // Even if the network went halfway: a removal that was read must stop
        // whatever is queued for that device.
        self.drop_former_members(&mut ledger);
        drained.interrupted = trouble.first;

        if !ledger.is_empty() {
            self.unsaved.set(true);
        }
        Applied {
            outcome: drained,
            ledger,
        }
    }

    /// Tell the server that what [`Self::drain`] read may be deleted.
    ///
    /// # Errors
    ///
    /// [`ClientError::State`] if the state has not been through
    /// [`Self::snapshot`] since it last changed, and otherwise whatever stopped
    /// the request. Safe to try again: what is not acknowledged comes back, and
    /// is recognised.
    pub fn acknowledge(&mut self) -> Result<(), ClientError> {
        self.require_saved()?;
        for (peer, state) in &mut self.exchange.peers {
            match self.transport.acknowledge_all(peer, &state.unacknowledged) {
                Ok(()) | Err(TransportError::Retired(_) | TransportError::UnknownChannel(_)) => {
                    state.unacknowledged.clear();
                }
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }

    /// Send what is queued, at most `budget` messages.
    ///
    /// # Errors
    ///
    /// [`ClientError::State`] if the state has not been through
    /// [`Self::snapshot`] since it last changed. Everything else that goes wrong
    /// is in [`Pumped::interrupted`], because messages may already have gone.
    pub fn pump_outbox(
        &mut self,
        now: SystemTime,
        budget: usize,
    ) -> Result<Applied<Pumped>, ClientError> {
        self.require_saved()?;
        let mut ledger = Vec::new();

        let mut trouble = Trouble::default();
        let result = self.reopen_sessions(&mut ledger);
        if !trouble.passes(result) {
            return Ok(Applied {
                outcome: Pumped {
                    sent: 0,
                    queued: self.outbox.len(),
                    interrupted: trouble.first,
                },
                ledger,
            });
        }

        let peers = &self.exchange.peers;
        let report =
            self.outbox
                .drain_to(&self.transport, &mut self.sessions, now, budget, |peer| {
                    !peers.get(peer).is_some_and(|state| state.reopen)
                });
        if !report.is_empty() {
            self.unsaved.set(true);
        }
        for sent in &report.sent {
            if let Some(queued) = self.exchange.queued.remove(&sent.id) {
                ledger.push(LedgerEntry::outbound(
                    &sent.peer,
                    Some(queued.message_id),
                    LedgerEvent::Sent {
                        message_type: queued.message_type,
                    },
                ));
            }
        }
        for dropped in &report.dropped {
            self.ledger_drop(dropped.id, &dropped.peer, &dropped.reason, &mut ledger);
        }

        for deferred in &report.deferred {
            let error = match &deferred.reason {
                DeferReason::ServerIdentity(detail) => ClientError::ServerIdentity {
                    detail: detail.clone(),
                },
                DeferReason::Unreachable(detail) => ClientError::Network {
                    detail: detail.clone(),
                },
                DeferReason::Refused(detail) => ClientError::ServerRefused {
                    detail: detail.clone(),
                },
                // The peer's keys are missing or its session is gone. Its own
                // recovery deals with that, and nobody else is held up.
                DeferReason::SessionLost | DeferReason::PeerUnknown | DeferReason::NoSession => {
                    continue;
                }
            };
            let _ = trouble.passes(Err(error));
        }

        Ok(Applied {
            outcome: Pumped {
                sent: report.sent.len(),
                queued: self.outbox.len(),
                interrupted: trouble.first,
            },
            ledger,
        })
    }

    /// Whether something has changed since the last [`Self::snapshot`].
    #[must_use]
    pub fn has_unsaved_changes(&self) -> bool {
        self.unsaved.get()
    }

    /// Queue this device's view of the family for every member it can reach.
    ///
    /// Sync spreads removals and never admits anyone. Cheap when nothing has
    /// changed, so it can run at every wake.
    ///
    /// # Errors
    ///
    /// [`ClientError::Rng`] if the platform has no secure random source.
    pub fn sync_roster(&mut self, now: SystemTime) -> Result<Applied<()>, ClientError> {
        self.logged(|client, ledger| {
            for peer in client.other_members() {
                if client.transport.can_send(&peer) {
                    client.enqueue_sync(&peer, now, ledger)?;
                }
            }
            Ok(())
        })
    }

    /// Run something that may fail halfway, and lose no ledger entry if it does.
    pub(crate) fn logged<T>(
        &mut self,
        work: impl FnOnce(&mut Self, &mut Vec<LedgerEntry>) -> Result<T, ClientError>,
    ) -> Result<Applied<T>, ClientError> {
        let mut ledger = std::mem::take(&mut self.unlogged);
        let result = work(self, &mut ledger);
        if !ledger.is_empty() {
            self.unsaved.set(true);
        }
        match result {
            Ok(outcome) => Ok(Applied { outcome, ledger }),
            Err(error) => {
                self.unlogged = ledger;
                Err(error)
            }
        }
    }

    /// Compare the server's device list with the family, and act on the result.
    ///
    /// The server is believed when it takes a device away and never when it adds
    /// one. Also has the server lock out every device this one has removed. For
    /// this device itself, which has left, that waits until the family has been
    /// told, but no longer than a day.
    ///
    /// Call it at every wake, and directly after [`Self::remove_device`]: a lost
    /// phone should not wait.
    ///
    /// # Errors
    ///
    /// [`ClientError::State`] if the state has not been through
    /// [`Self::snapshot`] since it last changed, and otherwise any
    /// [`ClientError`] from asking for the list. Nothing has changed then.
    pub fn reconcile(&mut self, now: SystemTime) -> Result<Applied<Reconciled>, ClientError> {
        self.require_saved()?;
        let listed = self.server_device_list()?;
        let applied = self.roster.reconcile_server_list(&listed);

        let mut outcome = Reconciled::default();
        for finding in applied.outcome {
            match finding {
                ServerFinding::Unvouched { device_id } => outcome.unapproved.push(device_id),
                ServerFinding::RevokedByServer { device_id } => outcome.revoked.push(device_id),
                ServerFinding::Unreachable { device_id } => outcome.missing.push(device_id),
                ServerFinding::Normal { .. } => {}
            }
        }

        let known = std::mem::replace(
            &mut self.exchange.strangers,
            outcome.unapproved.iter().cloned().collect(),
        );
        if known != self.exchange.strangers {
            self.unsaved.set(true);
        }
        let mut ledger: Vec<LedgerEntry> = applied
            .ledger
            .into_iter()
            .filter(|entry| {
                entry.event != LedgerEvent::UnvouchedDeviceListed || !known.contains(&entry.peer)
            })
            .collect();

        let mut trouble = Trouble::default();
        for device in listed.iter().filter(|device| !device.revoked) {
            let Some(tombstone) = self
                .roster
                .tombstone(&device.device_id)
                .filter(|tombstone| tombstone.removed_by == self.device_id())
            else {
                continue;
            };
            let told = self.outbox.is_empty() && self.exchange.waiting.is_empty();
            let overdue = rfc3339::parse(&tombstone.removed_at)
                .is_none_or(|removed| removed + LEAVING_GRACE <= now);
            if device.device_id == self.device_id() && !told && !overdue {
                continue;
            }
            match self.device.revoke_device(&device.device_id) {
                Ok(()) => outcome.locked_out.push(device.device_id.clone()),
                Err(error) => {
                    if !trouble.passes(Err(error.into())) {
                        break;
                    }
                }
            }
        }
        outcome.interrupted = trouble.first;

        self.drop_former_members(&mut ledger);
        if !ledger.is_empty() {
            self.unsaved.set(true);
        }
        Ok(Applied { outcome, ledger })
    }

    /// Remove a device from the family, for good.
    ///
    /// Takes effect here at once and is queued for everybody else. Asks the
    /// server for nothing: store the state and call [`Self::reconcile`] straight
    /// away, which locks the device out. In the other order, a crash in between
    /// would leave a device that is gone and nobody who can say why.
    ///
    /// Naming this device means leaving, which is always allowed.
    ///
    /// # Errors
    ///
    /// [`ClientError::Roster`] if the device is not a member, and
    /// [`ClientError::Rng`] if the platform has no secure random source.
    pub fn remove_device(
        &mut self,
        subject: &str,
        reason: RemovalReason,
        now: SystemTime,
    ) -> Result<Applied<()>, ClientError> {
        let leaving = subject == self.device_id();
        // This device may leave even if the server has marked it revoked.
        let present =
            self.roster.is_active(subject) || (leaving && self.roster.tombstone(subject).is_none());
        if !present {
            return Err(ClientError::Roster {
                detail: format!("`{subject}` is not in the family"),
            });
        }
        let reason = if leaving { RemovalReason::Left } else { reason };

        self.logged(|client, ledger| {
            let removal = client
                .roster
                .remove(
                    subject,
                    reason,
                    &rfc3339::format(now),
                    &client.identity,
                    now,
                )
                .map_err(|refusal| ClientError::Roster {
                    detail: refusal.to_string(),
                })?;
            client.unsaved.set(true);
            ledger.extend(removal.ledger);
            client.cut_ties(ledger);
            client.broadcast(&MessageType::RosterRemove, &removal.outcome, now, ledger)
        })
    }

    /// Admissions waiting for this device's user.
    #[must_use]
    pub fn held_admissions(&self) -> Vec<HeldRow> {
        self.roster
            .held_admissions()
            .into_iter()
            .map(|held| HeldRow {
                device_id: held.message.subject.device_id.clone(),
                display_name: held.message.subject.display_name.clone(),
                introduced_by: held.introducer.clone(),
                events_in_window: held.events_in_window,
            })
            .collect()
    }

    /// Let a held device in, on this user's say-so.
    ///
    /// Returns whether it is now a member. It becomes reachable at the next
    /// [`Self::drain`], when the address it sent is taken up.
    pub fn approve_admission(&mut self, device_id: &str) -> Applied<bool> {
        let applied = self.roster.approve_held(device_id);
        self.unsaved.set(true);
        Applied {
            outcome: matches!(applied.outcome, Some(Admission::Admitted)),
            ledger: applied.ledger,
        }
    }

    /// Turn a held device away. Returns whether there was one.
    pub fn deny_admission(&mut self, device_id: &str) -> Applied<bool> {
        self.exchange
            .parked
            .retain(|parked| parked.offer.of != device_id);
        self.unsaved.set(true);
        self.roster.deny_held(device_id)
    }

    // --- receiving -------------------------------------------------------------

    fn read_channels(
        &mut self,
        now: SystemTime,
        received: &mut Vec<Received>,
        ledger: &mut Vec<LedgerEntry>,
    ) -> Result<(), ClientError> {
        let mut trouble = Trouble::default();
        for peer in self.other_members() {
            // Without the peer's keys nothing can be read, and what is not read
            // is not acknowledged: it waits on the server until they come.
            if self.transport.inbound(&peer).is_none() || !self.knows_keys_of(&peer) {
                continue;
            }
            if !trouble.passes(self.read_channel(&peer, now, received, ledger)) {
                break;
            }
        }
        trouble.into_result()
    }

    fn read_channel(
        &mut self,
        peer: &str,
        now: SystemTime,
        received: &mut Vec<Received>,
        ledger: &mut Vec<LedgerEntry>,
    ) -> Result<(), ClientError> {
        let mut subscription = self.transport.subscribe(&peer.to_owned())?;
        let mut read = false;
        let mut lost = false;

        while let Some(delivery) = subscription.next_delivery()? {
            if self
                .exchange
                .peer(peer)
                .unacknowledged
                .contains(&delivery.id)
            {
                continue;
            }
            self.exchange.peer(peer).unacknowledged.push(delivery.id);
            self.unsaved.set(true);

            let decrypted = match self.sessions.decrypt(peer, &delivery.ciphertext) {
                Ok(decrypted) => decrypted,
                // Whatever the reason, a peer that cannot be read may be writing
                // on a session this device no longer has.
                Err(_) => {
                    lost = true;
                    ledger.push(LedgerEntry::inbound(
                        peer,
                        None,
                        LedgerEvent::MessageRefused {
                            reason: "it could not be decrypted".to_owned(),
                        },
                    ));
                    continue;
                }
            };
            read = true;

            let reception = receive(&decrypted.plaintext, &decrypted.authenticated_sender);
            let state = self.exchange.peer(peer);
            if decrypted.new_session && !state.seen.is_empty() {
                ledger.push(LedgerEntry::inbound(
                    peer,
                    None,
                    LedgerEvent::SessionRestarted,
                ));
            }
            if let Some(envelope) = reception.outcome.envelope() {
                if state.seen.contains(&envelope.id) {
                    continue;
                }
                if state.seen.len() == REMEMBERED_IDS {
                    state.seen.remove(0);
                }
                state.seen.push(envelope.id.clone());
            }
            ledger.push(reception.ledger);
            if let Outcome::Accepted(envelope) = reception.outcome {
                self.act_on(envelope, peer, now, received, ledger)?;
            }
        }

        if lost && !read {
            let secs = unix_secs(now);
            let state = self.exchange.peer(peer);
            if !state.reopen
                && secs
                    >= state
                        .reopened_at_secs
                        .saturating_add(REOPEN_INTERVAL.as_secs())
            {
                state.reopen = true;
                state.reopened_at_secs = secs;
                ledger.push(LedgerEntry::local(peer, LedgerEvent::SessionRestarted));
                // The peer learns of the new session from the first message on
                // it, so there has to be one.
                if self.transport.can_send(&peer.to_owned()) {
                    self.enqueue_sync(peer, now, ledger)?;
                }
            }
        }
        Ok(())
    }

    fn act_on(
        &mut self,
        envelope: Envelope,
        peer: &str,
        now: SystemTime,
        received: &mut Vec<Received>,
        ledger: &mut Vec<LedgerEntry>,
    ) -> Result<(), ClientError> {
        // A removal read a moment ago may have been about this very peer. All a
        // former member may still say is that it has removed us.
        if !self.roster.is_active(peer) && envelope.message_type != MessageType::RosterRemove {
            ledger.push(LedgerEntry::inbound(
                peer,
                Some(envelope.id),
                LedgerEvent::MessageRefused {
                    reason: NOT_A_MEMBER.to_owned(),
                },
            ));
            return Ok(());
        }

        match envelope.message_type {
            MessageType::RosterIntroduce => {
                if let Some(vouch) = body::<RosterIntroduce>(envelope, peer, ledger) {
                    let applied = self.roster.receive_introduce(&vouch, peer, now);
                    if applied.outcome == Admission::Admitted {
                        self.exchange.no_longer_a_stranger(&vouch.subject.device_id);
                    }
                    ledger.extend(applied.ledger);
                }
            }
            MessageType::RosterRemove => {
                if let Some(removal) = body::<RosterRemove>(envelope, peer, ledger) {
                    ledger.extend(self.roster.receive_remove(&removal, peer, now).ledger);
                }
            }
            MessageType::RosterSync => {
                if let Some(sync) = body::<RosterSync>(envelope, peer, ledger) {
                    ledger.extend(self.roster.receive_sync(&sync, peer).ledger);
                }
            }
            MessageType::MemberInfo => {
                if let Some(info) = body::<MemberInfo>(envelope, peer, ledger) {
                    let applied = self.roster.update_labels(
                        peer,
                        info.display_name.as_deref(),
                        info.member_group.as_deref(),
                        info.role.as_deref(),
                    );
                    ledger.extend(applied.ledger);
                }
            }
            MessageType::ChannelOffer => {
                if let Some(offer) = body::<ChannelOffer>(envelope, peer, ledger) {
                    self.take_offer(offer, peer, now, ledger)?;
                }
            }
            message_type => received.push(Received {
                peer: peer.to_owned(),
                message_id: envelope.id,
                message_type,
                sent: envelope.sent,
                body: envelope.body.to_string(),
            }),
        }
        Ok(())
    }

    // --- pairing, after the ceremony -------------------------------------------

    /// Give every member this device's address, through the introducer.
    ///
    /// `docs/FamilyBeacon-Roster.md` → Admission, step 5a.
    fn introduce_self(
        &mut self,
        now: SystemTime,
        ledger: &mut Vec<LedgerEntry>,
    ) -> Result<(), ClientError> {
        let Some(Introducing { introducer, owed }) = self.exchange.introducing.clone() else {
            return Ok(());
        };
        let mut trouble = Trouble::default();
        for peer in owed {
            let given = self.introduce_self_to(&peer, &introducer, now, ledger);
            let done = matches!(given, Ok(true));
            if !trouble.passes(given.map(|_| ())) {
                break;
            }
            if let (true, Some(introducing)) = (done, &mut self.exchange.introducing) {
                introducing.owed.retain(|owed| *owed != peer);
                self.unsaved.set(true);
            }
        }
        self.exchange
            .introducing
            .take_if(|introducing| introducing.owed.is_empty());
        trouble.into_result()
    }

    /// Returns whether this peer is dealt with. It is not while the server hands
    /// out the wrong keys for it, or none: one lie must not part a pair for good.
    fn introduce_self_to(
        &mut self,
        peer: &str,
        introducer: &str,
        now: SystemTime,
        ledger: &mut Vec<LedgerEntry>,
    ) -> Result<bool, ClientError> {
        if !self.roster.is_active(peer) {
            return Ok(true);
        }
        if !self.learn_keys_of(peer, ledger)? {
            return Ok(false);
        }
        if peer == introducer {
            self.enqueue_member_info(peer, now, ledger)?;
            return Ok(true);
        }
        let offer = self.offer_address_to(peer, now)?;
        ledger.push(offered(peer));
        self.enqueue_body(introducer, MessageType::ChannelOffer, &offer, now, ledger)?;
        Ok(true)
    }

    /// An offer has arrived: keep it to settle, or pass it on.
    pub(crate) fn take_offer(
        &mut self,
        offer: ChannelOffer,
        from: &str,
        now: SystemTime,
        ledger: &mut Vec<LedgerEntry>,
    ) -> Result<(), ClientError> {
        let refused = if offer.for_device != self.device_id() {
            match relay_target(&self.roster, &offer, from) {
                Ok(target) => {
                    // One per owner and recipient. A newer address replaces one
                    // that has not gone out, so nobody can fill the queue here.
                    let key = format!("offer:{}", offer.of);
                    let body = serde_json::to_value(&offer)?;
                    return self.enqueue(
                        &target,
                        MessageType::ChannelOffer,
                        body,
                        Some(key),
                        now,
                        ledger,
                    );
                }
                Err(refusal) => refusal.to_string(),
            }
        } else {
            let parked = &mut self.exchange.parked;
            // One per owner and carrier. Keyed on both, so that nobody can push
            // out an offer somebody else brought.
            parked.retain(|held| held.offer.of != offer.of || held.relayed_by != from);
            let theirs = parked.iter().filter(|held| held.relayed_by == from);
            if theirs.count() < MAX_PARKED {
                parked.push(Parked {
                    offer,
                    relayed_by: from.to_owned(),
                });
                return Ok(());
            }
            "too many are waiting already".to_owned()
        };
        ledger.push(LedgerEntry::inbound(
            from,
            None,
            LedgerEvent::ChannelOfferRefused { reason: refused },
        ));
        Ok(())
    }

    /// Take up every offer that can be, and keep the rest for later.
    ///
    /// An offer is only read once everything else it needs is in place, because
    /// it can only be decrypted once.
    fn settle_offers(
        &mut self,
        now: SystemTime,
        ledger: &mut Vec<LedgerEntry>,
    ) -> Result<(), ClientError> {
        let mut trouble = Trouble::default();
        let mut later = Vec::new();
        let mut reachable = true;
        for parked in std::mem::take(&mut self.exchange.parked) {
            if reachable {
                let settled = self.settle_offer(&parked, now, ledger);
                if matches!(settled, Ok(true)) {
                    self.unsaved.set(true);
                    continue;
                }
                reachable = trouble.passes(settled.map(|_| ()));
            }
            later.push(parked);
        }
        self.exchange.parked = later;
        trouble.into_result()
    }

    /// Returns whether the offer is dealt with, one way or the other.
    fn settle_offer(
        &mut self,
        Parked { offer, relayed_by }: &Parked,
        now: SystemTime,
        ledger: &mut Vec<LedgerEntry>,
    ) -> Result<bool, ClientError> {
        let applied = accept_offer(&self.roster, offer, relayed_by);
        let accepted = match applied.outcome {
            Ok(accepted) => accepted,
            // The vouch has not arrived, or is held for the user to decide.
            Err(OfferRefusal::OwnerNotActive { owner }) if self.roster.record(&owner).is_none() => {
                return Ok(false);
            }
            Err(_) => {
                ledger.extend(applied.ledger);
                return Ok(true);
            }
        };
        let owner = accepted.owner;

        if !self.learn_keys_of(&owner, ledger)? {
            return Ok(false);
        }
        self.open_inbox_for(&owner)?;
        let seed = random_seed()?;

        let Some(address) = self.unseal(&owner, &offer.sealed) else {
            ledger.push(LedgerEntry::inbound(
                relayed_by,
                None,
                LedgerEvent::ChannelOfferRefused {
                    reason: "it could not be opened".to_owned(),
                },
            ));
            return Ok(true);
        };
        self.transport
            .attach_outbound(&owner, address.sender_id, seed)?;
        ledger.extend(applied.ledger);

        if !self.exchange.peer(&owner).address_given {
            let reply = self.offer_address_to(&owner, now)?;
            ledger.push(offered(&owner));
            self.enqueue_body(&owner, MessageType::ChannelOffer, &reply, now, ledger)?;
        }
        self.enqueue_member_info(&owner, now, ledger)?;

        let (ready, still): (Vec<_>, Vec<_>) = std::mem::take(&mut self.exchange.waiting)
            .into_iter()
            .partition(|waiting| waiting.peer == owner);
        self.exchange.waiting = still;
        for message in ready {
            self.enqueue(
                &message.peer,
                message.message_type,
                message.body,
                message.coalesce_key,
                now,
                ledger,
            )?;
        }
        Ok(true)
    }

    fn unseal(&mut self, owner: &str, sealed: &str) -> Option<ChannelAddress> {
        let frame = BASE64.decode(sealed).ok()?;
        let decrypted = self.sessions.decrypt(owner, &frame).ok()?;
        serde_json::from_slice(&decrypted.plaintext).ok()
    }

    /// Mint an address for one peer, sealed so that only that peer can read it.
    fn offer_address_to(
        &mut self,
        peer: &str,
        now: SystemTime,
    ) -> Result<ChannelOffer, ClientError> {
        let address = ChannelAddress {
            sender_id: self.open_inbox_for(peer)?,
            minted_at: rfc3339::format(now),
        };
        let sealed = self
            .sessions
            .encrypt(peer, &serde_json::to_vec(&address)?)?;
        self.exchange.address_given_to(peer);
        Ok(ChannelOffer {
            of: self.device_id().to_owned(),
            for_device: peer.to_owned(),
            sealed: BASE64.encode(sealed),
        })
    }

    /// Make sure there is a queue for one peer to write to, and return the
    /// address of it.
    pub(crate) fn open_inbox_for(&mut self, peer: &str) -> Result<String, ClientError> {
        let channel = peer.to_owned();
        self.transport.declare(&channel, random_seed()?);
        self.transport.open(&channel)?;
        self.transport
            .inbound(&channel)
            .map(|ids| ids.sender_id)
            .ok_or_else(|| ClientError::Transport {
                detail: format!("the queue for `{peer}` has no address"),
            })
    }

    // --- keys ------------------------------------------------------------------

    fn knows_keys_of(&self, peer: &str) -> bool {
        self.sessions.known_peers().contains(&peer)
    }

    /// Fetch a device's key bundle and check it against the key the family
    /// approved. Never against anything the server says.
    pub(crate) fn fetch_keys(
        &self,
        peer: &str,
        approved: IdentityPublicKey,
    ) -> Result<PeerKeys, KeysError> {
        let fetched = match self.device.fetch_bundle(peer) {
            Ok(fetched) => fetched,
            Err(SundError::NotFound) => {
                return Err(KeysError::Refused("the server has none".to_owned()));
            }
            Err(error) => return Err(KeysError::Unavailable(error.into())),
        };
        SignedBundle::decode(&fetched.bundle)
            .and_then(|bundle| bundle.verify(peer, approved))
            .map_err(|error| KeysError::Refused(error.to_string()))
    }

    /// Returns whether the peer's keys are held afterwards.
    fn learn_keys_of(
        &mut self,
        peer: &str,
        ledger: &mut Vec<LedgerEntry>,
    ) -> Result<bool, ClientError> {
        if self.knows_keys_of(peer) {
            return Ok(true);
        }
        let Some(approved) = self.roster.identity_of(peer) else {
            return Ok(false);
        };
        match self.fetch_keys(peer, approved) {
            Ok(keys) => {
                self.sessions.learn_peer(keys);
                self.exchange.peer(peer).keys_refused = false;
                self.unsaved.set(true);
                Ok(true)
            }
            Err(KeysError::Unavailable(error)) => Err(error),
            Err(KeysError::Refused(reason)) => {
                self.ledger_refused_keys(peer, reason, ledger);
                Ok(false)
            }
        }
    }

    /// Say it once. The keys are asked for again at every wake until they are
    /// right.
    fn ledger_refused_keys(&mut self, peer: &str, reason: String, ledger: &mut Vec<LedgerEntry>) {
        if !std::mem::replace(&mut self.exchange.peer(peer).keys_refused, true) {
            self.unsaved.set(true);
            ledger.push(LedgerEntry::local(
                peer,
                LedgerEvent::KeysRefused { reason },
            ));
        }
    }

    /// Open new sessions where the old ones cannot be trusted for sending.
    fn reopen_sessions(&mut self, ledger: &mut Vec<LedgerEntry>) -> Result<(), ClientError> {
        let marked: Vec<String> = self
            .exchange
            .peers
            .iter()
            .filter(|(_, state)| state.reopen)
            .map(|(peer, _)| peer.clone())
            .collect();
        let mut trouble = Trouble::default();
        for peer in marked {
            let Some(approved) = self.roster.identity_of(&peer) else {
                continue;
            };
            // Until there are good keys the mark stays: the outbox holds on to
            // this peer's messages, and the next pump asks again.
            match self.fetch_keys(&peer, approved) {
                Ok(keys) => {
                    self.sessions.learn_peer(keys);
                    self.sessions.establish_outbound(&peer)?;
                    let state = self.exchange.peer(&peer);
                    state.reopen = false;
                    state.keys_refused = false;
                    self.unsaved.set(true);
                }
                Err(KeysError::Unavailable(error)) => {
                    if !trouble.passes(Err(error)) {
                        break;
                    }
                }
                Err(KeysError::Refused(reason)) => {
                    self.ledger_refused_keys(&peer, reason, ledger);
                }
            }
        }
        trouble.into_result()
    }

    // --- sending ---------------------------------------------------------------

    /// Every member but this device.
    pub(crate) fn other_members(&self) -> Vec<String> {
        self.roster
            .active()
            .into_iter()
            .map(|record| record.device_id.clone())
            .filter(|id| id != self.device_id())
            .collect()
    }

    pub(crate) fn broadcast<T: Serialize>(
        &mut self,
        message_type: &MessageType,
        body: &T,
        now: SystemTime,
        ledger: &mut Vec<LedgerEntry>,
    ) -> Result<(), ClientError> {
        for peer in self.other_members() {
            self.enqueue_body(&peer, message_type.clone(), body, now, ledger)?;
        }
        Ok(())
    }

    pub(crate) fn enqueue_member_info(
        &mut self,
        peer: &str,
        now: SystemTime,
        ledger: &mut Vec<LedgerEntry>,
    ) -> Result<(), ClientError> {
        let me = self.self_description();
        let info = MemberInfo {
            display_name: Some(me.display_name),
            member_group: Some(me.member_group),
            role: Some(me.role),
            proto_v: Some(ENVELOPE_VERSION),
        };
        self.enqueue_body(peer, MessageType::MemberInfo, &info, now, ledger)
    }

    fn enqueue_sync(
        &mut self,
        peer: &str,
        now: SystemTime,
        ledger: &mut Vec<LedgerEntry>,
    ) -> Result<(), ClientError> {
        let body = serde_json::to_value(self.roster.sync())?;
        // The whole roster every time, so an unsent one is simply outdated.
        let replaces = Some("roster_sync".to_owned());
        self.enqueue(peer, MessageType::RosterSync, body, replaces, now, ledger)
    }

    pub(crate) fn enqueue_body<T: Serialize>(
        &mut self,
        peer: &str,
        message_type: MessageType,
        body: &T,
        now: SystemTime,
        ledger: &mut Vec<LedgerEntry>,
    ) -> Result<(), ClientError> {
        let body = serde_json::to_value(body)?;
        self.enqueue(peer, message_type, body, None, now, ledger)
    }

    /// The one way out of this device.
    ///
    /// Every message passes the protocol's consent check on its way into the
    /// outbox. Nobody can grant anything yet, so anything that needs a grant is
    /// refused.
    fn enqueue(
        &mut self,
        peer: &str,
        message_type: MessageType,
        body: serde_json::Value,
        coalesce_key: Option<String>,
        now: SystemTime,
        ledger: &mut Vec<LedgerEntry>,
    ) -> Result<(), ClientError> {
        let consent = ConsentState::new();
        if let SendDecision::Deny(reason) = consent.may_send(Emission::Message(&message_type), peer)
        {
            ledger.push(LedgerEntry::outbound(
                peer,
                None,
                LedgerEvent::SendRefused {
                    message_type,
                    reason,
                },
            ));
            return Ok(());
        }

        self.unsaved.set(true);
        let channel = peer.to_owned();
        if !self.transport.can_send(&channel) {
            if coalesce_key.is_some() {
                self.exchange
                    .waiting
                    .retain(|held| held.peer != channel || held.coalesce_key != coalesce_key);
            }
            if self.exchange.waiting.len() == MAX_WAITING {
                let oldest = self.exchange.waiting.remove(0);
                ledger.push(dropped(&oldest.peer, None, oldest.message_type, &TOO_MANY));
            }
            self.exchange.waiting.push(Waiting {
                peer: channel,
                message_type,
                body,
                coalesce_key,
            });
            return Ok(());
        }

        let message_id = random_id()?;
        let state = self.exchange.peer(peer);
        state.seq += 1;
        let plaintext = Envelope {
            v: ENVELOPE_VERSION,
            id: message_id.clone(),
            seq: state.seq,
            message_type: message_type.clone(),
            sent: rfc3339::format(now),
            sender: self.device_id().to_owned(),
            body,
        }
        .encode()?;

        let queued = self.outbox.enqueue(
            &Enqueue {
                channel,
                peer: peer.to_owned(),
                plaintext: &plaintext,
                priority: Priority::Normal,
                ttl: Some(MEMBERSHIP_TTL),
                expires_at: None,
                coalesce_key,
            },
            now,
        );
        match queued {
            Ok((id, superseded)) => {
                if let Some(old) = superseded {
                    self.exchange.queued.remove(&old.id);
                }
                self.exchange.queued.insert(
                    id,
                    Queued {
                        message_type,
                        message_id,
                    },
                );
            }
            Err(_) => ledger.push(dropped(peer, Some(message_id), message_type, &TOO_MANY)),
        }
        Ok(())
    }

    // --- leaving ---------------------------------------------------------------

    /// Cut every tie to devices that are no longer members, and give up the queues
    /// they wrote to.
    ///
    /// Looks at the roster rather than at what just happened, so it covers every
    /// way out of a family, and picks up what an earlier attempt left undone.
    fn drop_former_members(&mut self, ledger: &mut Vec<LedgerEntry>) {
        self.cut_ties(ledger);
        for peer in self.transport.channel_ids() {
            // An unreachable server leaves the queue standing, and the record
            // with it, until a later call gets through.
            if !self.roster.is_active(&peer)
                && matches!(
                    self.transport.retire(&peer),
                    Ok(()) | Err(TransportError::Retired(_) | TransportError::UnknownChannel(_))
                )
            {
                self.transport.forget(&peer);
                self.unsaved.set(true);
            }
        }
    }

    /// The part of it that needs no server.
    fn cut_ties(&mut self, ledger: &mut Vec<LedgerEntry>) {
        let gone = |roster: &Roster, device: &str| {
            roster
                .record(device)
                .is_some_and(|record| !record.is_active())
        };
        let (dropped_messages, waiting) = std::mem::take(&mut self.exchange.waiting)
            .into_iter()
            .partition(|waiting| gone(&self.roster, &waiting.peer));
        self.exchange.waiting = waiting;
        let dropped_messages: Vec<Waiting> = dropped_messages;
        for lost in dropped_messages {
            ledger.push(dropped(&lost.peer, None, lost.message_type, &NOT_A_MEMBER));
        }
        let (dropped_offers, parked) = std::mem::take(&mut self.exchange.parked)
            .into_iter()
            .partition(|parked| {
                gone(&self.roster, &parked.offer.of) || gone(&self.roster, &parked.relayed_by)
            });
        self.exchange.parked = parked;
        let dropped_offers: Vec<Parked> = dropped_offers;
        for lost in dropped_offers {
            ledger.push(LedgerEntry::inbound(
                &lost.relayed_by,
                None,
                LedgerEvent::ChannelOfferRefused {
                    reason: NOT_A_MEMBER.to_owned(),
                },
            ));
        }
        self.exchange
            .peers
            .retain(|peer, _| !gone(&self.roster, peer));

        for peer in self.transport.channel_ids() {
            if self.roster.is_active(&peer) {
                continue;
            }
            self.sessions.forget_peer(&peer);
            for lost in self.outbox.forget_peer(&peer) {
                self.ledger_drop(lost.id, &lost.peer, &lost.reason, ledger);
            }
            self.exchange.peers.remove(&peer);
            self.unsaved.set(true);
        }
    }

    fn ledger_drop(
        &mut self,
        id: u64,
        peer: &str,
        reason: &impl std::fmt::Display,
        ledger: &mut Vec<LedgerEntry>,
    ) {
        if let Some(queued) = self.exchange.queued.remove(&id) {
            ledger.push(dropped(
                peer,
                Some(queued.message_id),
                queued.message_type,
                reason,
            ));
        }
    }

    fn require_saved(&self) -> Result<(), ClientError> {
        if self.unsaved.get() {
            return Err(ClientError::State {
                detail: "the latest changes have not been saved".to_owned(),
            });
        }
        Ok(())
    }
}

const TOO_MANY: &str = "too many messages are waiting";
const NOT_A_MEMBER: &str = "it is no longer in the family";

fn dropped(
    peer: &str,
    message_id: Option<String>,
    message_type: MessageType,
    reason: &impl std::fmt::Display,
) -> LedgerEntry {
    LedgerEntry::outbound(
        peer,
        message_id,
        LedgerEvent::SendDropped {
            message_type,
            reason: reason.to_string(),
        },
    )
}

/// Read a body, or say in the ledger that it made no sense.
fn body<T: DeserializeOwned>(
    envelope: Envelope,
    peer: &str,
    ledger: &mut Vec<LedgerEntry>,
) -> Option<T> {
    match serde_json::from_value(envelope.body) {
        Ok(body) => Some(body),
        Err(error) => {
            ledger.push(LedgerEntry::inbound(
                peer,
                Some(envelope.id),
                LedgerEvent::Rejected {
                    reason: RejectReason::Malformed(error.to_string()),
                },
            ));
            None
        }
    }
}

fn unix_secs(time: SystemTime) -> u64 {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}
