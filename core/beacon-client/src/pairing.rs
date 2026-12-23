//! Joining a family, from the point where the two phones have met.
//!
//! `docs/FamilyBeacon-Roster.md` → Admission. Two values cross between the
//! phones, one each way:
//!
//! ```text
//!   new phone                                member's phone
//!   Joiner::enroll ──── JoinCard ─────────▶  Client::admit
//!   Joiner::complete ◀───────────── Welcome ─┘
//! ```
//!
//! After that both are ordinary clients, and [`Client::drain`] does the rest of
//! the introductions.
//!
//! # What is missing, on purpose
//!
//! **How the two values travel.** Meeting in person is the only thing that says
//! these are the right two phones, so whatever carries a [`JoinCard`] and a
//! [`Welcome`] has to carry that assurance too: each must reach the other phone
//! unread and unaltered. The specs leave the format of that exchange open, and
//! it is a decision about cryptography, not about plumbing. Until it is made,
//! this module is not in `beacon-ffi` and no app can reach it.

use std::sync::Arc;
use std::time::SystemTime;

use beacon_protocol::envelope::MessageType;
use beacon_protocol::ledger::{LedgerEntry, LedgerEvent};
use beacon_protocol::roster::{RosterIntroduce, VouchedSubject};
use beacon_roster::pairing::offered;
use beacon_roster::records::{DeviceRecord, SelfDescription, Tombstone};
use beacon_roster::roster::{Admission, Roster};
use beacon_roster::{Applied, VouchRefusal};
use serde::{Deserialize, Serialize};
use sund_client::address::ServerAddress;
use sund_client::http::{HttpClient, StampSource};
use sund_client::identity::IdentityPublicKey;
use sund_client::rfc3339;
use sund_client::transport::Transport;

use crate::client::{Client, Device, Profile};
use crate::error::ClientError;
use crate::exchange::KeysError;
use crate::seeds::{Seeds, random_seed};

/// What a joining phone tells the member who is letting it in.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinCard {
    /// Who it is, its identity key included. This is what gets vouched for.
    pub subject: VouchedSubject,
    /// Where the member can write to it. **A secret between the two phones.**
    pub sender_id: String,
}

/// What the member tells the joining phone in return.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Welcome {
    /// The member's own device id.
    pub introducer: String,
    /// The other members, as this one knows them.
    pub devices: Vec<DeviceRecord>,
    /// Everyone who has been removed from it.
    pub tombstones: Vec<Tombstone>,
    /// The member's vouch for the new phone.
    pub vouch: RosterIntroduce,
    /// Where the new phone can write to the member. **A secret between the two
    /// phones.**
    pub sender_id: String,
}

// Written by hand, so that neither address can end up in a log.
impl std::fmt::Debug for JoinCard {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinCard")
            .field("subject", &self.subject)
            .finish_non_exhaustive()
    }
}

impl std::fmt::Debug for Welcome {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Welcome")
            .field("introducer", &self.introducer)
            .field("vouch", &self.vouch)
            .finish_non_exhaustive()
    }
}

/// A phone that is known to the server and not yet to the family.
///
/// Lives for the length of the ceremony and is not stored. If the app dies here
/// the phone needs a new invitation, and the server keeps a device that nobody
/// approved.
pub struct Joiner {
    address: ServerAddress,
    device: Device,
    introducer: String,
    card: JoinCard,
}

impl std::fmt::Debug for Joiner {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Joiner")
            .field("device_id", &self.card.subject.device_id)
            .field("introducer", &self.introducer)
            .finish_non_exhaustive()
    }
}

impl Joiner {
    /// Register with the server and get ready to be let in by `introducer`,
    /// whose device id comes from the ceremony.
    ///
    /// # Errors
    ///
    /// As [`Client::enroll_with`].
    #[allow(clippy::too_many_arguments)]
    pub fn enroll_with(
        http: Arc<dyn HttpClient>,
        stamps: Arc<dyn StampSource>,
        address: ServerAddress,
        invitation: &str,
        introducer: &str,
        profile: &Profile,
        seeds: &Seeds,
        now: SystemTime,
    ) -> Result<Self, ClientError> {
        let device = Device::enroll(http, stamps, invitation, seeds, now)?;

        let channel = introducer.to_owned();
        device.transport.declare(&channel, random_seed()?);
        device.transport.open(&channel)?;
        let sender_id = device
            .transport
            .inbound(&channel)
            .map(|ids| ids.sender_id)
            .ok_or_else(|| ClientError::Transport {
                detail: "the new queue has no address".to_owned(),
            })?;

        let subject = SelfDescription {
            device_id: device.device.device_id().to_owned(),
            display_name: profile.display_name.clone(),
            member_group: profile.member_group.clone(),
            role: profile.role.clone(),
            joined_at: rfc3339::format(now),
        }
        .subject(device.identity.public_key().to_base64());

        Ok(Self {
            address,
            device,
            introducer: channel,
            card: JoinCard { subject, sender_id },
        })
    }

    /// What to hand the member.
    #[must_use]
    pub fn card(&self) -> &JoinCard {
        &self.card
    }

    /// Become a member, on the strength of what the member handed back.
    ///
    /// Asks the server for nothing. The new phone introduces itself to everybody
    /// else at the first [`Client::drain`].
    ///
    /// # Errors
    ///
    /// [`ClientError::Roster`] if the answer is not from the expected member, or
    /// its vouch does not hold.
    pub fn complete(self, welcome: Welcome) -> Result<Applied<Client>, ClientError> {
        let me = &self.card.subject;
        let introducer = welcome
            .devices
            .iter()
            .find(|record| record.device_id == self.introducer && record.is_active())
            .filter(|_| welcome.introducer == self.introducer)
            .cloned()
            .ok_or_else(|| ClientError::Roster {
                detail: "the answer is not from the phone that was asked".to_owned(),
            })?;
        // The vouch signs what this phone calls itself and the key it goes by.
        // Anything else would put somebody else's description under this id.
        if welcome.vouch.subject != *me {
            return Err(ClientError::Roster {
                detail: "the vouch is not for this phone as it described itself".to_owned(),
            });
        }

        let adopted = Roster::adopt(
            &me.device_id,
            &introducer,
            welcome.devices,
            welcome.tombstones,
            welcome.vouch.epoch,
            &welcome.vouch,
        )
        .map_err(refused)?;
        self.device.transport.attach_outbound(
            &self.introducer,
            welcome.sender_id,
            random_seed()?,
        )?;

        let mut ledger = adopted.ledger;
        let mut client = Client::assemble(self.address, self.device, adopted.outcome);
        ledger.extend(both_ways(&self.introducer));

        // The introducer first: everything else goes through it.
        let mut owed = client.other_members();
        owed.sort_by_key(|peer| *peer != self.introducer);
        client.exchange.address_given_to(&self.introducer);
        client.exchange.begin_introducing(&self.introducer, owed);
        Ok(Applied {
            outcome: client,
            ledger,
        })
    }
}

impl Client {
    /// Let a phone into the family, on this user's say-so.
    ///
    /// The user has the other phone in front of them. That is why an admission
    /// that would be held for approval anywhere else goes through here.
    ///
    /// Everything that can fail on the network happens before anything changes,
    /// so a failure can simply be tried again.
    ///
    /// # Errors
    ///
    /// [`ClientError::Roster`] if the phone cannot be let in, or if the keys the
    /// server holds for it are not the ones on its card, and otherwise whatever
    /// the server produced.
    pub fn admit(
        &mut self,
        card: &JoinCard,
        now: SystemTime,
    ) -> Result<Applied<Welcome>, ClientError> {
        self.logged(|client, ledger| client.admit_logged(card, now, ledger))
    }

    fn admit_logged(
        &mut self,
        card: &JoinCard,
        now: SystemTime,
        ledger: &mut Vec<LedgerEntry>,
    ) -> Result<Welcome, ClientError> {
        let joiner = card.subject.device_id.clone();
        if self.roster.is_active(&joiner) {
            return Err(ClientError::Roster {
                detail: format!("`{joiner}` is already in the family"),
            });
        }
        let vouch = self
            .roster
            .vouch_for(&card.subject, &self.identity)
            .map_err(refused)?;
        let approved =
            IdentityPublicKey::from_base64(&card.subject.identity_pk).map_err(|error| {
                ClientError::Roster {
                    detail: error.to_string(),
                }
            })?;
        let keys = match self.fetch_keys(&joiner, approved) {
            Ok(keys) => keys,
            Err(KeysError::Unavailable(error)) => return Err(error),
            // The phone is right here and the server says otherwise. That is
            // worth a line whether or not the user tries again.
            Err(KeysError::Refused(detail)) => {
                ledger.push(LedgerEntry::local(
                    &joiner,
                    LedgerEvent::KeysRefused {
                        reason: detail.clone(),
                    },
                ));
                return Err(ClientError::Roster { detail });
            }
        };
        let sender_id = self.open_inbox_for(&joiner)?;
        let seed = random_seed()?;

        let me = self.device_id().to_owned();
        // Whatever somebody else said about this phone counts for less than the
        // user having it in front of them.
        self.roster.forget_held(&joiner);
        let mut applied = self.roster.receive_introduce(&vouch, &me, now);
        if matches!(applied.outcome, Admission::Held { .. }) {
            let approved = self.roster.approve_held(&joiner);
            applied.ledger.extend(approved.ledger);
            applied.outcome = approved.outcome.unwrap_or(applied.outcome);
        }
        self.unsaved.set(true);
        ledger.extend(applied.ledger);
        if let Admission::Refused(refusal) = applied.outcome {
            return Err(refused(refusal));
        }

        self.sessions.learn_peer(keys);
        self.transport
            .attach_outbound(&joiner, card.sender_id.clone(), seed)?;
        self.exchange.address_given_to(&joiner);
        self.exchange.no_longer_a_stranger(&joiner);
        ledger.extend(both_ways(&joiner));

        for peer in self.other_members() {
            if peer != joiner {
                self.enqueue_body(&peer, MessageType::RosterIntroduce, &vouch, now, ledger)?;
            }
        }
        self.enqueue_member_info(&joiner, now, ledger)?;

        let devices = self.roster.active().into_iter();
        Ok(Welcome {
            introducer: me,
            devices: devices
                .filter(|record| record.device_id != joiner)
                .cloned()
                .collect(),
            tombstones: self.roster.tombstones().into_iter().cloned().collect(),
            vouch,
            sender_id,
        })
    }
}

/// The two ledger lines for a channel that opened in both directions at once.
fn both_ways(peer: &str) -> [LedgerEntry; 2] {
    [
        LedgerEntry::inbound(
            peer,
            None,
            LedgerEvent::ChannelEstablished { outbound: true },
        ),
        offered(peer),
    ]
}

fn refused(refusal: VouchRefusal) -> ClientError {
    ClientError::Roster {
        detail: refusal.to_string(),
    }
}
