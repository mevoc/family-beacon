//! Families of simulated phones, driven through the interface the app uses.

mod sim;

use std::sync::Arc;

use beacon_client::{
    ClientError, JoinCard, Joiner, LedgerEntry, LedgerEvent, SEED_BYTES, Seeds, Welcome,
};
use beacon_protocol::envelope::MessageType;
use beacon_protocol::roster::RemovalReason;
use sim::{Network, Phone, World, is_unsaved};

fn sent(message_type: MessageType) -> impl Fn(&LedgerEntry) -> bool {
    move |entry| {
        entry.event
            == LedgerEvent::Sent {
                message_type: message_type.clone(),
            }
    }
}

fn received(message_type: MessageType) -> impl Fn(&LedgerEntry) -> bool {
    move |entry| {
        entry.event
            == LedgerEvent::Received {
                message_type: message_type.clone(),
            }
    }
}

/// Every phone writes to every other, and every message is read without trouble.
fn everyone_can_talk(world: &World, phones: &mut [&mut Phone]) {
    for phone in phones.iter_mut() {
        phone.ledger.clear();
        phone.sync(world);
        phone.save();
    }
    world.settle(phones);
    let others = phones.len() - 1;
    for phone in phones.iter() {
        assert_eq!(phone.count(sent(MessageType::RosterSync)), others);
        assert_eq!(phone.count(received(MessageType::RosterSync)), others);
        assert!(phone.trouble().is_empty(), "{:?}", phone.trouble());
    }
}

fn family_of_three(world: &World) -> (Phone, Phone, Phone) {
    let mut alice = world.found("Alice");
    let mut bob = world.join(&mut alice, "Bob");
    world.settle(&mut [&mut alice, &mut bob]);
    let mut carol = world.join(&mut alice, "Carol");
    world.settle(&mut [&mut alice, &mut bob, &mut carol]);
    (alice, bob, carol)
}

#[test]
fn phones_that_never_met_end_up_talking_directly() {
    let world = World::default();
    let (mut alice, mut bob, mut carol) = family_of_three(&world);

    for phone in [&alice, &bob, &carol] {
        assert_eq!(phone.family(), ["Alice", "Bob", "Carol"]);
        assert!(phone.trouble().is_empty(), "{:?}", phone.trouble());
    }
    // Each phone was told, for each other phone, that both directions opened.
    for phone in [&alice, &bob, &carol] {
        for outbound in [true, false] {
            let opened = LedgerEvent::ChannelEstablished { outbound };
            assert_eq!(phone.count(|entry| entry.event == opened), 2);
        }
    }
    everyone_can_talk(&world, &mut [&mut alice, &mut bob, &mut carol]);
}

#[test]
fn joining_survives_every_phone_restarting_at_every_step() {
    let world = World::default();
    let mut alice = world.found("Alice");
    let mut bob = world.join(&mut alice, "Bob");
    let mut carol = world.join(&mut alice, "Carol");

    let mut phones = [&mut alice, &mut bob, &mut carol];
    for _ in 0..12 {
        for phone in &mut phones {
            phone.restart();
            phone.drain(&world);
            phone.save();
            phone.restart();
            phone.client.acknowledge().expect("acknowledges");
            phone.restart();
            phone.pump(&world);
            phone.save();
        }
    }
    world.settle(&mut phones);
    everyone_can_talk(&world, &mut phones);
}

#[test]
fn a_phone_that_dies_before_saving_reads_the_message_again() {
    let world = World::default();
    let mut alice = world.found("Alice");
    let mut bob = world.join(&mut alice, "Bob");
    world.settle(&mut [&mut alice, &mut bob]);
    alice.sync(&world);
    alice.save();
    alice.pump(&world);

    bob.drain(&world);
    let error = bob.client.acknowledge().expect_err("not saved yet");
    assert!(is_unsaved(&error), "{error:?}");
    bob.ledger.clear();
    bob.restart();

    bob.run(&world);
    assert_eq!(bob.count(received(MessageType::RosterSync)), 1);
    assert_eq!(world.server().undelivered(), 0);
}

#[test]
fn a_phone_that_dies_after_sending_never_reuses_a_message_key() {
    // Bob sends, and dies before storing that he did. What he sends next must
    // not be encrypted with a key he has already used, or nobody can read it.
    let world = World::default();
    let mut alice = world.found("Alice");
    let mut bob = world.join(&mut alice, "Bob");
    world.settle(&mut [&mut alice, &mut bob]);

    bob.sync(&world);
    let error = bob.client.pump_outbox(world.now(), 1).expect_err("unsaved");
    assert!(is_unsaved(&error), "{error:?}");
    bob.save();
    assert_eq!(bob.pump(&world).sent, 1);
    bob.restart();
    alice.ledger.clear();
    alice.run(&world);

    bob.run(&world);
    alice.run(&world);
    assert_eq!(
        alice.count(received(MessageType::RosterSync)),
        1,
        "the repeat is recognised"
    );
    assert_eq!(
        alice.count(|entry| matches!(entry.event, LedgerEvent::MessageRefused { .. })),
        0,
        "and could be read"
    );
    everyone_can_talk(&world, &mut [&mut alice, &mut bob]);
}

#[test]
fn a_send_whose_answer_was_lost_is_repeated_and_counted_once() {
    let world = World::default();
    let mut alice = world.found("Alice");
    let mut bob = world.join(&mut alice, "Bob");
    world.settle(&mut [&mut alice, &mut bob]);

    bob.sync(&world);
    bob.save();
    bob.network(Network::AnswersLost);
    let pumped = bob.pump(&world);
    assert_eq!((pumped.sent, pumped.queued), (0, 1));
    assert!(matches!(
        pumped.interrupted,
        Some(ClientError::Network { .. })
    ));
    bob.save();
    bob.network(Network::Fine);
    world.wait(3600);
    assert_eq!(bob.pump(&world).sent, 1);

    alice.ledger.clear();
    alice.run(&world);
    assert_eq!(alice.count(received(MessageType::RosterSync)), 1);
    assert!(alice.trouble().is_empty(), "{:?}", alice.trouble());
}

#[test]
fn an_impostor_server_is_never_reported_as_a_missing_one() {
    let world = World::default();
    let mut alice = world.found("Alice");
    let mut bob = world.join(&mut alice, "Bob");
    world.settle(&mut [&mut alice, &mut bob]);
    bob.sync(&world);
    bob.save();

    bob.network(Network::Intercepted);
    let drained = bob.drain(&world).interrupted.expect("interrupted");
    assert!(drained.is_server_identity(), "{drained:?}");
    let pumped = bob.pump(&world).interrupted.expect("interrupted");
    assert!(pumped.is_server_identity(), "{pumped:?}");
    let reconciled = bob.client.reconcile().expect_err("refused");
    assert!(reconciled.is_server_identity(), "{reconciled:?}");

    bob.save();
    bob.network(Network::Down);
    let down = bob.drain(&world).interrupted.expect("interrupted");
    assert!(matches!(down, ClientError::Network { .. }), "{down:?}");

    // And nothing was lost by trying.
    bob.network(Network::Fine);
    world.wait(3600);
    everyone_can_talk(&world, &mut [&mut alice, &mut bob]);
}

#[test]
fn a_removed_phone_is_out_everywhere() {
    let world = World::default();
    let (mut alice, mut bob, mut carol) = family_of_three(&world);
    let carol_id = carol.id();

    let removed = alice
        .client
        .remove_device(&carol_id, RemovalReason::Lost, world.now())
        .expect("removes");
    alice.ledger.extend(removed.ledger);
    assert!(removed.outcome.locked_out);
    alice.save();
    world.settle(&mut [&mut alice, &mut bob]);

    for phone in [&alice, &bob] {
        assert_eq!(phone.family(), ["Alice", "Bob"]);
        assert_eq!(
            phone.count(|entry| entry.peer == carol_id
                && matches!(&entry.event, LedgerEvent::DeviceRemoved { removed_by, reason }
                    if *removed_by == alice.id() && *reason == RemovalReason::Lost)),
            1
        );
    }
    assert_eq!(world.server().queue_count(), 2, "one each, for each other");
    assert_eq!(
        carol.client.reconcile().expect_err("locked out"),
        ClientError::Unauthorized
    );
    everyone_can_talk(&world, &mut [&mut alice, &mut bob]);
}

#[test]
fn a_removal_made_offline_reaches_the_server_later() {
    let world = World::default();
    let (mut alice, mut bob, carol) = family_of_three(&world);
    let carol_id = carol.id();

    alice.network(Network::Down);
    let removed = alice
        .client
        .remove_device(&carol_id, RemovalReason::Lost, world.now())
        .expect("removes");
    assert!(!removed.outcome.locked_out);
    assert!(removed.outcome.interrupted.is_some());
    assert_eq!(alice.family(), ["Alice", "Bob"], "at once, all the same");
    alice.save();
    alice.restart();

    alice.network(Network::Fine);
    let reconciled = alice.client.reconcile().expect("reconciles").outcome;
    assert_eq!(reconciled.interrupted, None);
    assert!(reconciled.unapproved.is_empty(), "she was approved once");
    assert_eq!(world.server().devices.get(&carol_id), Some(&true));
    alice.save();
    world.wait(3600);
    world.settle(&mut [&mut alice, &mut bob]);
    assert_eq!(bob.family(), ["Alice", "Bob"]);
}

#[test]
fn a_phone_can_always_leave() {
    let world = World::default();
    let (mut alice, mut bob, mut carol) = family_of_three(&world);
    let carol_id = carol.id();

    carol
        .client
        .remove_device(&carol_id, RemovalReason::Removed, world.now())
        .expect("leaves");
    carol.save();
    carol.client.reconcile().expect("reconciles");
    assert_eq!(
        world.server().devices.get(&carol_id),
        Some(&false),
        "the family has to hear of it first"
    );
    carol.save();
    assert_eq!(carol.pump(&world).queued, 0);
    carol.save();
    carol.client.reconcile().expect("reconciles");
    assert_eq!(world.server().devices.get(&carol_id), Some(&true));

    world.settle(&mut [&mut alice, &mut bob]);
    for phone in [&alice, &bob] {
        assert_eq!(phone.family(), ["Alice", "Bob"]);
        assert_eq!(
            phone.count(|entry| matches!(
                entry.event,
                LedgerEvent::DeviceRemoved {
                    reason: RemovalReason::Left,
                    ..
                }
            )),
            1
        );
    }
}

#[test]
fn a_device_nobody_approved_is_reported_every_time_and_logged_once() {
    let world = World::default();
    let mut alice = world.found("Alice");
    // One the host has added, and one it has added and revoked again.
    world.server().devices.insert("dev_X".to_owned(), false);
    world.server().devices.insert("dev_Y".to_owned(), true);

    for _ in 0..3 {
        let applied = alice.client.reconcile().expect("reconciles");
        assert_eq!(applied.outcome.unapproved, ["dev_X", "dev_Y"]);
        alice.ledger.extend(applied.ledger);
        alice.save();
        alice.restart();
    }
    let logged = |entry: &LedgerEntry| entry.event == LedgerEvent::UnvouchedDeviceListed;
    assert_eq!(alice.count(logged), 2);
    assert_eq!(alice.family(), ["Alice"]);
}

#[test]
fn a_member_the_server_revoked_is_shown_as_gone_and_not_as_a_stranger() {
    let world = World::default();
    let mut alice = world.found("Alice");
    let mut bob = world.join(&mut alice, "Bob");
    world.settle(&mut [&mut alice, &mut bob]);
    world.server().devices.insert(bob.id(), true);

    let found = alice.client.reconcile().expect("reconciles").outcome;
    assert_eq!(found.revoked, [bob.id()]);
    assert!(found.unapproved.is_empty());
    let again = alice.client.reconcile().expect("reconciles").outcome;
    assert!(again.revoked.is_empty() && again.unapproved.is_empty());

    let rows = alice.client.roster();
    let row = rows.iter().find(|row| row.device_id == bob.id());
    assert!(!row.expect("still listed").active);
}

#[test]
fn keys_the_host_swapped_are_refused_and_nothing_is_sent_to_them() {
    let world = World::default();
    let mut alice = world.found("Alice");
    let mut bob = world.join(&mut alice, "Bob");
    world.settle(&mut [&mut alice, &mut bob]);

    // The host hands out a bundle of its own under Carol's id.
    let mut carol = world.join(&mut alice, "Carol");
    let forged = world.server().bundles[&alice.id()].clone();
    let genuine = world.server().bundles.insert(carol.id(), forged);
    world.settle(&mut [&mut alice, &mut bob, &mut carol]);

    let refused = |entry: &LedgerEntry| matches!(entry.event, LedgerEvent::KeysRefused { .. });
    assert_eq!(bob.count(refused), 1);
    assert_eq!(
        bob.count(|entry| entry.peer == carol.id() && sent(MessageType::MemberInfo)(entry)),
        0
    );
    assert!(genuine.is_some());
}

#[test]
fn a_held_phone_waits_for_the_user_and_then_connects() {
    let world = World::default();
    let mut alice = world.found("Alice");
    let mut bob = world.join(&mut alice, "Bob");
    world.settle(&mut [&mut alice, &mut bob]);

    // Alice has already spent one of the five on Bob, but only on her own phone.
    let mut others: Vec<Phone> = (0..6)
        .map(|n| world.join(&mut alice, &format!("Kid {n}")))
        .collect();
    let mut last = others.pop().expect("six");
    let mut phones: Vec<&mut Phone> = vec![&mut alice, &mut bob, &mut last];
    phones.extend(others.iter_mut());
    world.settle(&mut phones);

    let held = bob.client.held_admissions();
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].device_id, last.id());
    assert_eq!(held[0].display_name, "Kid 5's phone");
    assert_eq!(held[0].introduced_by, alice.id());
    assert!(!bob.family().contains(&"Kid 5".to_owned()));

    let approved = bob.client.approve_admission(&last.id());
    assert!(approved.outcome);
    bob.save();
    world.settle(&mut [&mut alice, &mut bob, &mut last]);

    let opened = |entry: &LedgerEntry| {
        entry.peer == last.id() && entry.event == LedgerEvent::ChannelEstablished { outbound: true }
    };
    assert_eq!(bob.count(opened), 1, "the offer was kept until then");
}

/// Bob asks Alice to let him in. Returns what completing the join says when
/// `answer` has had its way with the card and the welcome.
fn join_with(
    world: &World,
    alice: &mut Phone,
    answer: impl FnOnce(&mut Phone, JoinCard) -> Welcome,
) -> Result<(), ClientError> {
    let joiner = Joiner::enroll_with(
        alice.link.clone(),
        Arc::new(sim::Stamps),
        World::address(),
        "invitation",
        &alice.id(),
        &sim::profile("Bob"),
        &Seeds::from_parts([50; SEED_BYTES], [51; SEED_BYTES]),
        world.now(),
    )
    .expect("registers");
    let welcome = answer(alice, joiner.card().clone());
    joiner.complete(welcome).map(|_| ())
}

#[test]
fn a_join_is_only_completed_by_the_phone_that_was_asked() {
    let world = World::default();
    let mut alice = world.found("Alice");
    let mut mallory = world.found("Mallory");
    let admit = |phone: &mut Phone, card: &JoinCard| {
        let admitted = phone.client.admit(card, world.now());
        admitted.expect("admits").outcome
    };

    join_with(&world, &mut alice, |alice, card| admit(alice, &card)).expect("the honest case");

    let by_mallory = join_with(&world, &mut alice, |_, card| admit(&mut mallory, &card));
    let misnamed = join_with(&world, &mut alice, |alice, card| Welcome {
        introducer: "dev_X".to_owned(),
        ..admit(alice, &card)
    });
    // Vouched for by the right phone, under a name Bob did not give himself.
    let relabelled = join_with(&world, &mut alice, |alice, mut card| {
        card.subject.display_name = "Somebody else".to_owned();
        admit(alice, &card)
    });
    for refused in [by_mallory, misnamed, relabelled] {
        assert!(
            matches!(refused, Err(ClientError::Roster { .. })),
            "{refused:?}"
        );
    }
}

#[test]
fn a_message_that_could_not_be_acknowledged_is_not_read_again() {
    let world = World::default();
    let mut alice = world.found("Alice");
    let mut bob = world.join(&mut alice, "Bob");
    world.settle(&mut [&mut alice, &mut bob]);
    alice.sync(&world);
    alice.save();
    alice.pump(&world);

    bob.drain(&world);
    bob.save();
    bob.network(Network::Down);
    assert!(bob.client.acknowledge().is_err());
    bob.restart();
    bob.network(Network::Fine);
    bob.ledger.clear();
    bob.run(&world);

    assert!(bob.ledger.is_empty(), "{:?}", bob.ledger);
    assert_eq!(world.server().undelivered(), 0, "but it is acknowledged");
}

#[test]
fn trouble_with_one_phone_does_not_hold_up_the_others() {
    let world = World::default();
    let mut alice = world.found("Alice");
    let mut bob = world.join(&mut alice, "Bob");
    world.settle(&mut [&mut alice, &mut bob]);
    let mut carol = world.join(&mut alice, "Carol");
    world.server().broken_bundles.insert(carol.id());
    for _ in 0..4 {
        for phone in [&mut alice, &mut bob, &mut carol] {
            phone.run(&world);
        }
    }

    alice.sync(&world);
    alice.save();
    alice.pump(&world);
    bob.ledger.clear();
    let drained = bob.drain(&world);
    assert!(
        drained.interrupted.is_some(),
        "Carol's keys are still missing"
    );
    assert_eq!(bob.count(received(MessageType::RosterSync)), 1);

    // And nothing about Carol was given up.
    bob.save();
    world.server().broken_bundles.clear();
    world.settle(&mut [&mut alice, &mut bob, &mut carol]);
    everyone_can_talk(&world, &mut [&mut alice, &mut bob, &mut carol]);
}

#[test]
fn a_new_phone_reaches_the_rest_when_one_members_keys_are_unavailable() {
    let world = World::default();
    let (mut alice, mut bob, mut carol) = family_of_three(&world);
    let mut dave = world.join(&mut alice, "Dave");
    world.server().broken_bundles.insert(bob.id());
    for _ in 0..4 {
        for phone in [&mut alice, &mut bob, &mut carol, &mut dave] {
            phone.run(&world);
        }
    }
    let opened = |entry: &LedgerEntry| {
        entry.peer == carol.id()
            && entry.event == LedgerEvent::ChannelEstablished { outbound: true }
    };
    assert_eq!(dave.count(opened), 1);

    world.server().broken_bundles.clear();
    let mut phones = [&mut alice, &mut bob, &mut carol, &mut dave];
    world.settle(&mut phones);
    everyone_can_talk(&world, &mut phones);
}

/// Leave `phone` as it is after sending to everyone and dying before saving.
fn send_and_die(world: &World, phone: &mut Phone) {
    phone.sync(world);
    phone.save();
    phone.pump(world);
    phone.restart();
}

#[test]
fn a_member_whose_keys_are_unavailable_is_skipped_when_sending() {
    let world = World::default();
    let (mut alice, mut bob, mut carol) = family_of_three(&world);
    send_and_die(&world, &mut bob);
    world.server().broken_bundles.insert(alice.id());

    let pumped = bob.pump(&world);
    assert_eq!((pumped.sent, pumped.queued), (1, 1), "Carol's went");
    assert!(pumped.interrupted.is_some());

    bob.save();
    world.server().broken_bundles.clear();
    world.settle(&mut [&mut alice, &mut bob, &mut carol]);
    everyone_can_talk(&world, &mut [&mut alice, &mut bob, &mut carol]);
}

#[test]
fn a_member_whose_keys_were_swapped_is_still_read_and_not_written_to() {
    let world = World::default();
    let mut alice = world.found("Alice");
    let mut bob = world.join(&mut alice, "Bob");
    world.settle(&mut [&mut alice, &mut bob]);
    send_and_die(&world, &mut bob);
    alice.run(&world);
    let forged = world.server().bundles[&bob.id()].clone();
    let genuine = world.server().bundles.insert(alice.id(), forged);

    for _ in 0..3 {
        let pumped = bob.pump(&world);
        assert_eq!((pumped.sent, pumped.queued), (0, 1));
        bob.save();
    }
    let refused = |entry: &LedgerEntry| matches!(entry.event, LedgerEvent::KeysRefused { .. });
    assert_eq!(bob.count(refused), 1, "said once");

    alice.sync(&world);
    alice.save();
    alice.pump(&world);
    alice.save();
    bob.ledger.clear();
    bob.run(&world);
    assert_eq!(bob.count(received(MessageType::RosterSync)), 1);

    let genuine = genuine.expect("she had published one");
    world.server().bundles.insert(alice.id(), genuine);
    world.settle(&mut [&mut alice, &mut bob]);
    everyone_can_talk(&world, &mut [&mut alice, &mut bob]);
}

#[test]
fn a_removal_read_just_before_the_network_went_still_stops_messages() {
    let world = World::default();
    let (mut alice, mut bob, carol) = family_of_three(&world);
    bob.sync(&world);
    alice
        .client
        .remove_device(&carol.id(), RemovalReason::Lost, world.now())
        .expect("removes");
    alice.save();
    alice.pump(&world);
    alice.save();

    bob.save();
    *bob.link.answers_left.lock().expect("not poisoned") = Some(1);
    assert!(bob.drain(&world).interrupted.is_some());
    assert_eq!(bob.family(), ["Alice", "Bob"]);
    *bob.link.answers_left.lock().expect("not poisoned") = None;
    bob.save();
    bob.ledger.clear();
    let pumped = bob.pump(&world);
    assert_eq!(bob.count(|entry| entry.peer == carol.id()), 0);
    assert_eq!(pumped.queued, 0, "nothing is kept for her either");
}

/// The Android tests open this to check that what a drain says survives the
/// trip to Kotlin. Run it by hand if they need a new one:
/// `cargo test -p beacon-client --test family -- --ignored`.
#[test]
#[ignore = "writes a file"]
fn write_the_android_fixture() {
    let world = World::default();
    let mut alice = world.found("Alice");
    let mut bob = world.join(&mut alice, "Bob");
    world.settle(&mut [&mut alice, &mut bob]);
    alice.sync(&world);

    let blob = alice.client.snapshot().expect("encodes");
    let mut state: serde_json::Value = serde_json::from_slice(&blob[1..]).expect("JSON");
    state["server"] = format!("sund://127.0.0.1:1#{}", "ab".repeat(32)).into();
    let mut fixture = vec![blob[0]];
    fixture.extend(state.to_string().into_bytes());
    let resources = "../../apps/android/app/src/test/resources";
    std::fs::write(format!("{resources}/family-of-two.state"), fixture).expect("writes");
}
