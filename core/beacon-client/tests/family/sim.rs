//! A Sund server small enough to misbehave on request, and phones that can die
//! between any two steps.
//!
//! The server checks no signatures and no queue keys: that it works against the
//! real one is `contract-tests/tests/contract/facade.rs`'s job.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime};

use beacon_client::{
    Client, ClientError, Drained, Joiner, LedgerEntry, LedgerEvent, Profile, Pumped, Received,
    Reconciled, SEED_BYTES, Seeds, ServerAddress,
};
use beacon_protocol::roster::RemovalReason;
use serde_json::{Value, json};
use sund_client::http::{HttpClient, HttpError, HttpRequest, HttpResponse, Stamp, StampSource};
use sund_client::sigauth::HEADER_DEVICE_ID;

#[derive(Default)]
struct Queue {
    owner: String,
    messages: Vec<(String, String)>,
}

#[derive(Default)]
pub struct Server {
    next: u32,
    /// Device id to whether it is revoked.
    pub devices: BTreeMap<String, bool>,
    pub bundles: BTreeMap<String, String>,
    /// By recipient id. The sender id is the same with an `s` in front.
    queues: BTreeMap<String, Queue>,
    /// Devices whose bundle the server fails to produce.
    pub broken_bundles: BTreeSet<String>,
    /// Every payload ever handed to the server.
    pub payloads: Vec<String>,
}

/// A message, and the queue it was taken from.
pub type Withheld = (String, (String, String));

impl Server {
    fn id(&mut self, prefix: &str) -> String {
        self.next += 1;
        format!("{prefix}{:03}", self.next)
    }

    pub fn queue_count(&self) -> usize {
        self.queues.len()
    }

    /// Take every waiting message off its queue, as a host can.
    pub fn withhold(&mut self) -> Vec<Withheld> {
        let queues = self.queues.iter_mut();
        queues
            .flat_map(|(id, queue)| {
                let taken = std::mem::take(&mut queue.messages);
                taken.into_iter().map(|message| (id.clone(), message))
            })
            .collect()
    }

    /// Put them back, however much later.
    pub fn release(&mut self, withheld: &[Withheld]) {
        for (queue, (_, payload)) in withheld {
            let id = self.id("m");
            if let Some(queue) = self.queues.get_mut(queue) {
                queue.messages.push((id, payload.clone()));
            }
        }
    }

    pub fn queue_ids(&self) -> Vec<String> {
        self.queues.keys().cloned().collect()
    }

    /// Messages waiting, over all queues.
    pub fn undelivered(&self) -> usize {
        self.queues.values().map(|queue| queue.messages.len()).sum()
    }

    fn answer(&mut self, request: &HttpRequest) -> Result<Value, u16> {
        let body: Value = serde_json::from_slice(&request.body).unwrap_or(Value::Null);
        let text = |field: &str| body[field].as_str().unwrap_or_default().to_owned();
        let caller = request
            .headers
            .iter()
            .find(|(name, _)| name == HEADER_DEVICE_ID)
            .map(|(_, value)| value.clone());
        if let Some(caller) = &caller {
            if self.devices.get(caller) != Some(&false) {
                return Err(401);
            }
        }
        let caller = caller.unwrap_or_default();
        let path: Vec<&str> = request.path.trim_start_matches("/v1/").split('/').collect();

        match path.as_slice() {
            ["devices", "register"] => {
                let id = self.id("dev_");
                self.devices.insert(id.clone(), false);
                Ok(json!({"device_id": id, "account_id": "acct"}))
            }
            ["devices"] => {
                let key = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
                let rows: Vec<Value> = self
                    .devices
                    .iter()
                    .map(|(id, revoked)| json!({"id": id, "public_key": key, "revoked": revoked}))
                    .collect();
                Ok(json!({ "devices": rows }))
            }
            ["devices", id, "bundle"] if self.broken_bundles.contains(*id) => Err(500),
            ["devices", id, "bundle"] => match (self.devices.get(*id), self.bundles.get(*id)) {
                (Some(false), Some(bundle)) => Ok(json!({ "bundle": bundle })),
                _ => Err(404),
            },
            ["devices", id, "revoke"] => {
                *self.devices.get_mut(*id).ok_or(404u16)? = true;
                self.queues.retain(|_, queue| queue.owner != *id);
                Ok(json!({}))
            }
            ["me", "bundle"] => {
                self.bundles.insert(caller, text("bundle"));
                Ok(json!({}))
            }
            ["queues"] => {
                let id = self.id("q");
                self.queues.insert(
                    id.clone(),
                    Queue {
                        owner: caller,
                        ..Queue::default()
                    },
                );
                Ok(json!({"recipient_id": id, "sender_id": format!("s{id}")}))
            }
            ["send", id] => {
                let message = self.id("m");
                self.payloads.push(text("payload"));
                let queue = self.queues.get_mut(&id[1..]).ok_or(404u16)?;
                queue.messages.push((message.clone(), text("payload")));
                Ok(json!({ "message_id": message }))
            }
            ["recv", id] => {
                let queue = self.queues.get(*id).ok_or(404u16)?;
                let rows: Vec<Value> = queue
                    .messages
                    .iter()
                    .map(|(id, payload)| json!({"id": id, "payload": payload}))
                    .collect();
                Ok(json!({ "messages": rows }))
            }
            ["ack", id] => {
                let queue = self.queues.get_mut(*id).ok_or(404u16)?;
                let before = queue.messages.len();
                let ids = body["ids"].as_array().cloned().unwrap_or_default();
                queue.messages.retain(|(id, _)| !ids.contains(&json!(id)));
                Ok(json!({ "deleted": before - queue.messages.len() }))
            }
            ["retire", id] => self.queues.remove(*id).map(|_| json!({})).ok_or(404),
            other => panic!("the server knows no {other:?}"),
        }
    }
}

/// What is wrong with a phone's network.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Network {
    #[default]
    Fine,
    Down,
    /// Something else answers at the server's address.
    Intercepted,
    /// The server hears the phone, and the phone does not hear the server.
    AnswersLost,
}

pub struct Link {
    server: Arc<Mutex<Server>>,
    pub network: Mutex<Network>,
    /// How many requests get through before the network goes, if it does.
    pub answers_left: Mutex<Option<u32>>,
    /// A device this phone, and no other, is told has been revoked.
    pub lie_about: Mutex<Option<String>>,
    /// How many requests this phone has made.
    pub requests: Mutex<usize>,
}

impl HttpClient for Link {
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, HttpError> {
        *self.requests.lock().expect("not poisoned") += 1;
        let network = *self.network.lock().expect("not poisoned");
        match network {
            Network::Down => return Err(HttpError::Network("no route".to_owned())),
            Network::Intercepted => return Err(HttpError::Tls("not the pin".to_owned())),
            Network::Fine | Network::AnswersLost => {}
        }
        match self.answers_left.lock().expect("not poisoned").as_mut() {
            Some(0) => return Err(HttpError::Network("gone".to_owned())),
            Some(left) => *left -= 1,
            None => {}
        }
        let answer = self.server.lock().expect("not poisoned").answer(request);
        if network == Network::AnswersLost {
            return Err(HttpError::Network("reset".to_owned()));
        }
        let lie = self.lie_about.lock().expect("not poisoned").clone();
        let answer = answer.map(|mut body| {
            for row in body["devices"].as_array_mut().into_iter().flatten() {
                if row["id"].as_str() == lie.as_deref() {
                    row["revoked"] = true.into();
                }
            }
            body
        });
        let (status, body) = match answer {
            Ok(body) => (200, body.to_string()),
            Err(status) => (status, "{}".to_owned()),
        };
        Ok(HttpResponse {
            status,
            body: body.into_bytes(),
        })
    }
}

pub struct Stamps;

impl StampSource for Stamps {
    fn stamp(&self) -> Stamp {
        Stamp {
            timestamp: "2026-12-23T10:00:00Z".to_owned(),
            nonce: "nonce".to_owned(),
        }
    }
}

/// A server and a clock.
#[derive(Default)]
pub struct World {
    server: Arc<Mutex<Server>>,
    seconds: Mutex<u64>,
    phones: Mutex<u8>,
}

impl World {
    pub fn server(&self) -> MutexGuard<'_, Server> {
        self.server.lock().expect("not poisoned")
    }

    pub fn now(&self) -> SystemTime {
        let seconds = *self.seconds.lock().expect("not poisoned");
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_000 + seconds)
    }

    pub fn wait(&self, seconds: u64) {
        *self.seconds.lock().expect("not poisoned") += seconds;
    }

    pub fn address() -> ServerAddress {
        let address = format!("sund://beacon.example:5871#{}", "ab".repeat(32));
        ServerAddress::parse(&address).expect("an address")
    }

    fn new_phone(&self) -> (Arc<Link>, Seeds) {
        let mut phones = self.phones.lock().expect("not poisoned");
        *phones += 1;
        let link = Arc::new(Link {
            server: self.server.clone(),
            network: Mutex::default(),
            answers_left: Mutex::default(),
            lie_about: Mutex::default(),
            requests: Mutex::default(),
        });
        let seeds = Seeds::from_parts([*phones; SEED_BYTES], [*phones + 100; SEED_BYTES]);
        (link, seeds)
    }

    pub fn found(&self, name: &str) -> Phone {
        let (link, seeds) = self.new_phone();
        let founded = Client::enroll_with(
            link.clone(),
            Arc::new(Stamps),
            Self::address(),
            "invitation",
            &profile(name),
            &seeds,
            self.now(),
        )
        .expect("founds");
        Phone::new(link, seeds, founded.outcome, founded.ledger)
    }

    /// Register a phone with the server and have `member` let it in.
    pub fn join(&self, member: &mut Phone, name: &str) -> Phone {
        let (link, seeds) = self.new_phone();
        let joiner = Joiner::enroll_with(
            link.clone(),
            Arc::new(Stamps),
            Self::address(),
            "invitation",
            &member.id(),
            &profile(name),
            &seeds,
            self.now(),
        )
        .expect("registers");
        let admitted = member
            .client
            .admit(joiner.card(), self.now())
            .expect("admits");
        member.ledger.extend(admitted.ledger);
        member.save();
        let joined = joiner.complete(admitted.outcome).expect("joins");
        Phone::new(link, seeds, joined.outcome, joined.ledger)
    }

    /// Let everyone run until nothing more happens.
    pub fn settle(&self, phones: &mut [&mut Phone]) {
        for _ in 0..12 {
            for phone in phones.iter_mut() {
                phone.run(self);
            }
        }
        assert_eq!(self.server().undelivered(), 0, "everything was read");
    }
}

pub fn profile(name: &str) -> Profile {
    Profile {
        display_name: format!("{name}'s phone"),
        member_group: name.to_owned(),
        role: "adult".to_owned(),
    }
}

/// An app: a client, and what it has written to storage.
pub struct Phone {
    pub client: Client,
    pub link: Arc<Link>,
    pub ledger: Vec<LedgerEntry>,
    pub received: Vec<Received>,
    seeds: Seeds,
    stored: Vec<u8>,
}

impl Phone {
    fn new(link: Arc<Link>, seeds: Seeds, client: Client, ledger: Vec<LedgerEntry>) -> Self {
        let stored = client.snapshot().expect("encodes");
        Self {
            client,
            link,
            ledger,
            received: Vec::new(),
            seeds,
            stored,
        }
    }

    pub fn id(&self) -> String {
        self.client.device_id().to_owned()
    }

    pub fn network(&self, network: Network) {
        *self.link.network.lock().expect("not poisoned") = network;
    }

    pub fn save(&mut self) {
        self.stored = self.client.snapshot().expect("encodes");
    }

    /// Kill the app and start it from what it stored last.
    pub fn restart(&mut self) {
        self.client = Client::open_with(
            self.link.clone(),
            Arc::new(Stamps),
            &self.stored,
            &self.seeds,
        )
        .expect("opens");
    }

    pub fn drain(&mut self, world: &World) -> Drained {
        let applied = self.client.drain(world.now());
        self.ledger.extend(applied.ledger);
        self.received
            .extend(applied.outcome.received.iter().cloned());
        applied.outcome
    }

    pub fn pump(&mut self, world: &World) -> Pumped {
        let applied = self
            .client
            .pump_outbox(world.now(), 100)
            .expect("the state was saved");
        self.ledger.extend(applied.ledger);
        applied.outcome
    }

    /// One wake, the way an app does it.
    pub fn run(&mut self, world: &World) {
        self.drain(world);
        self.save();
        let _ = self.client.acknowledge();
        self.pump(world);
        self.save();
    }

    /// Store, compare with the server's list, and store again.
    pub fn reconcile(&mut self, world: &World) -> Reconciled {
        self.save();
        let applied = self.client.reconcile(world.now()).expect("reconciles");
        self.ledger.extend(applied.ledger);
        self.save();
        applied.outcome
    }

    pub fn remove(&mut self, world: &World, device: &str, reason: RemovalReason) {
        let applied = self
            .client
            .remove_device(device, reason, world.now())
            .expect("removes");
        self.ledger.extend(applied.ledger);
    }

    pub fn sync(&mut self, world: &World) {
        let applied = self.client.sync_roster(world.now()).expect("queues");
        self.ledger.extend(applied.ledger);
    }

    pub fn count(&self, what: impl Fn(&LedgerEntry) -> bool) -> usize {
        self.ledger.iter().filter(|entry| what(entry)).count()
    }

    /// The members this phone counts, by name.
    pub fn family(&self) -> Vec<String> {
        let rows = self.client.roster().into_iter();
        rows.filter(|row| row.active)
            .map(|row| row.member_group)
            .collect()
    }

    /// Everything in the ledger that says something went wrong.
    pub fn trouble(&self) -> Vec<&LedgerEntry> {
        let wrong = |entry: &&LedgerEntry| {
            matches!(
                entry.event,
                LedgerEvent::Rejected { .. }
                    | LedgerEvent::ReceivedUnknownType { .. }
                    | LedgerEvent::SendRefused { .. }
                    | LedgerEvent::SendDropped { .. }
                    | LedgerEvent::MessageRefused { .. }
                    | LedgerEvent::SessionRestarted
                    | LedgerEvent::KeysRefused { .. }
                    | LedgerEvent::VouchRejected { .. }
                    | LedgerEvent::ChannelOfferRefused { .. }
            )
        };
        self.ledger.iter().filter(wrong).collect()
    }
}

/// The state error that means "store it first".
pub fn is_unsaved(error: &ClientError) -> bool {
    matches!(error, ClientError::State { detail } if detail.contains("not been saved"))
}
