//! The client the app uses, against a real relay.
//!
//! `membership.rs` proves that the libraries compose. This proves that
//! `beacon-client` composes them: three phones join, find each other, and lose
//! one, through nothing but the calls an app makes. How it behaves when things
//! go wrong is `beacon-client/tests/family`'s job, against a server that can be
//! told to misbehave.

use std::sync::Arc;
use std::time::SystemTime;

use beacon_client::{Client, ClientError, Joiner, LedgerEntry, LedgerEvent, Profile, Seeds};
use beacon_protocol::envelope::MessageType;
use beacon_protocol::roster::RemovalReason;
use contract_tests::{Relay, for_each_relay};
use sund_client::agent::SystemStamps;

struct Phone {
    client: Client,
    seeds: Seeds,
    ledger: Vec<LedgerEntry>,
}

impl Phone {
    /// One wake, with the app killed and restarted at the end of it.
    fn run(&mut self, relay: &Relay) {
        let drained = self.client.drain(SystemTime::now());
        assert_eq!(drained.outcome.interrupted, None, "{}", relay.name);
        self.ledger.extend(drained.ledger);
        self.client.snapshot().expect("encodes");
        self.client.acknowledge().expect("acknowledges");
        let pumped = self
            .client
            .pump_outbox(SystemTime::now(), usize::MAX)
            .expect("the state was saved");
        assert_eq!(pumped.outcome.interrupted, None, "{}", relay.name);
        self.ledger.extend(pumped.ledger);

        let stored = self.client.snapshot().expect("encodes");
        let stamps = Arc::new(SystemStamps);
        self.client = Client::open_with(relay.http(), stamps, &stored, &self.seeds).expect("opens");
    }

    fn family(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .client
            .roster()
            .into_iter()
            .filter(|row| row.active)
            .map(|row| row.display_name)
            .collect();
        names.sort();
        names
    }

    fn count(&self, event: &LedgerEvent) -> usize {
        let same = self.ledger.iter().filter(|entry| entry.event == *event);
        same.count()
    }
}

fn profile(name: &str) -> Profile {
    Profile {
        display_name: name.to_owned(),
        member_group: name.to_owned(),
        role: "adult".to_owned(),
    }
}

fn invitation(relay: &Relay) -> String {
    let invitation = relay.founder().create_invitation();
    invitation.expect("mint an invitation").token
}

fn found(relay: &Relay, name: &str) -> Phone {
    let seeds = Seeds::generate().expect("a random source");
    let founded = Client::enroll_with(
        relay.http(),
        Arc::new(SystemStamps),
        relay.address.clone(),
        &invitation(relay),
        &profile(name),
        &seeds,
        SystemTime::now(),
    )
    .expect("founds");
    Phone {
        client: founded.outcome,
        seeds,
        ledger: founded.ledger,
    }
}

fn join(relay: &Relay, member: &mut Phone, name: &str) -> Phone {
    let seeds = Seeds::generate().expect("a random source");
    let joiner = Joiner::enroll_with(
        relay.http(),
        Arc::new(SystemStamps),
        relay.address.clone(),
        &invitation(relay),
        member.client.device_id(),
        &profile(name),
        &seeds,
        SystemTime::now(),
    )
    .expect("registers");
    let admitted = member
        .client
        .admit(joiner.card(), SystemTime::now())
        .expect("admits");
    member.ledger.extend(admitted.ledger);
    let joined = joiner.complete(admitted.outcome).expect("joins");
    Phone {
        client: joined.outcome,
        seeds,
        ledger: joined.ledger,
    }
}

#[test]
fn a_family_forms_talks_and_loses_a_phone_through_the_client_alone() {
    for_each_relay(|relay| {
        let mut alice = found(relay, "Alice");
        let mut bob = join(relay, &mut alice, "Bob");
        let mut carol = join(relay, &mut alice, "Carol");
        for _ in 0..5 {
            for phone in [&mut alice, &mut bob, &mut carol] {
                phone.run(relay);
            }
        }

        // Bob and Carol never met, and can now write to each other.
        for phone in [&mut alice, &mut bob, &mut carol] {
            assert_eq!(phone.family(), ["Alice", "Bob", "Carol"], "{}", relay.name);
            phone.ledger.clear();
            phone.client.sync_roster(SystemTime::now()).expect("queues");
        }
        for _ in 0..2 {
            for phone in [&mut alice, &mut bob, &mut carol] {
                phone.run(relay);
            }
        }
        for phone in [&alice, &bob, &carol] {
            let heard = LedgerEvent::Received {
                message_type: MessageType::RosterSync,
            };
            assert_eq!(phone.count(&heard), 2, "{}: {:?}", relay.name, phone.ledger);
            assert_eq!(phone.ledger.len(), 4, "{}: {:?}", relay.name, phone.ledger);
        }

        let lost = carol.client.device_id().to_owned();
        alice
            .client
            .remove_device(&lost, RemovalReason::Lost, SystemTime::now())
            .expect("removes");
        alice.client.snapshot().expect("encodes");
        let reconciled = alice.client.reconcile(SystemTime::now());
        assert_eq!(
            reconciled.expect("reconciles").outcome.locked_out,
            std::slice::from_ref(&lost),
            "{}",
            relay.name
        );
        alice.run(relay);
        bob.run(relay);
        assert_eq!(alice.family(), ["Alice", "Bob"], "{}", relay.name);
        assert_eq!(bob.family(), ["Alice", "Bob"], "{}", relay.name);
        assert_eq!(
            carol
                .client
                .reconcile(SystemTime::now())
                .expect_err("locked out"),
            ClientError::Unauthorized,
            "{}",
            relay.name
        );

        // The suite's other devices share this account, and nobody approved them.
        let found = bob.client.reconcile(SystemTime::now());
        let found = found.expect("reconciles").outcome;
        let founder = relay.founder().device_id().to_owned();
        assert!(found.unapproved.contains(&founder), "{}", relay.name);
        assert!(!found.unapproved.contains(&lost), "she was approved once");
    });
}
