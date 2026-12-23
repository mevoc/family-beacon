Family Beacon — deviations

Where the implementation, an issue or a guide departs from what a spec says.
Recorded when it happens, newest last. Open entries are the agenda for the next
spec revision; a revision closes them by updating `Status`. Format and rules:
`~/projects/CLAUDE.md`, *Design flow*.

## 2026-12-23 — The seeds are wrapped by a keystore key, not kept in the keystore
- Spec: FamilyBeacon-AndroidPlan.md, State and persistence — "Seeds live in the
  platform keystore, not in the blob."
- Actual: the two seeds are in a file of their own, encrypted with AES-256-GCM
  under a key that lives in the Android keystore and cannot be exported. The state
  blob is a second file under the same key. Both are in `noBackupFilesDir`.
- Why: the core needs the seeds' bytes, and a keystore key never gives its bytes
  up. Wrapping is the closest thing that works. What is lost: code running as the
  app can read the seeds, which it could not do with a true keystore key. The
  second layer is also gone: the plan and `CLAUDE.md` decision #11 say session
  state in the blob stays encrypted under a key that never leaves the keystore,
  but that key is derived from the identity seed, and the same keystore key wraps
  both files. Whoever can unwrap the blob can unwrap the seed. A copied file is
  still useless off the phone.
- Status: open

## 2026-12-23 — The first phone's server address is pasted, not scanned
- Spec: FamilyBeacon-DesignGuide.md, Onboarding & first device — "Create or
  connect to the family's server (the Sund address, pinned by fingerprint from a
  QR)."
- Actual: slice 0 has two text fields, one for the address with its fingerprint
  and one for the invitation. Pinning is unchanged.
- Why: scanning needs the camera permission and a scanner library, and slice 1
  builds both for the pairing ceremony. Adding them early would put a permission
  in the app before the feature that needs it.
- Status: open, to be closed by slice 1's screens

## 2026-12-23 — A device nobody approved is shown, but not logged
- Spec: FamilyBeacon-Roster.md, Reconciliation — "Do not admit. Ledger and
  surface", and "The server's list is consulted every wake and before any new
  pairing".
- Actual: slice 0 compares the lists when the user presses "Check the server", and
  shows the result until the app closes. Nothing is written to the activity log.
- Why: applying the comparison changes roster state and produces the log entries,
  so it belongs in the core (decision #11), and the core's first version only
  reads. With one phone and no pairing, little is exposed meanwhile. The app's own
  comparison has to go when the core's arrives: a phone the server revoked is no
  longer in the list `roster()` returns, so it would be reported as a stranger.
- Status: open. The core does it now (`Client::reconcile`, one log entry per
  device); to be closed when slice 1's app calls it.

## 2026-12-23 — A failed enrollment can leave a device on the server
- Spec: FamilyBeacon-Roster.md, Reconciliation — a device that is listed and
  unknown "is the injected-device signal".
- Actual: enrolling registers the device and then publishes its key bundle. If the
  phone fails after the first step, the server keeps a device the phone has
  forgotten, and the next successful enrollment reports it as one nobody approved.
- Why: found in review. Revoking the leftover is not enough, because the server
  keeps listing revoked devices. The phone must also remember the failed attempt's
  device id, so that it can recognise the device as its own.
- Status: open, to be fixed before a real family uses the app

## 2026-12-23 — The activity log cannot be deleted in the app
- Spec: PRIVACY.md — local data is "deletable in the app".
- Actual: the log has no delete. Clearing the app's storage or uninstalling
  removes it. Leaving the family is not built either.
- Why: a log its reader can prune is worth less as a transparency log, above all
  on a phone somebody else has had in their hands. Proposed resolution: amend
  PRIVACY.md to say what removes the log.
- Status: open

## 2026-12-23 — The session a new one replaces is kept for reading
- Spec: FamilyBeacon-Sessions.md, Accepted limitation — "only the most recent
  session per peer is retained", and open item 2 — "Ledger evidence should decide
  it, not speculation."
- Actual: one replaced session per peer is kept as well. Messages on it can still
  be read. It is written to again only if two phones happened to open a session at
  the same moment; then the phone with the higher device id moves to the other's.
- Why: a test, not the ledger, gave the evidence. Two phones that open sessions at
  the same moment each switch to the one they received, and from then on neither
  can read the other. Relayed introductions make that ordinary: both phones have a
  reason to write first. The cost: whoever steals a phone's stored sessions can
  use the older one for longer, because it is kept until another replaces it.
- Status: open. Proposed resolution: replace the limitation and close the item.

## 2026-12-23 — A removed phone is not told
- Spec: FamilyBeacon-Roster.md, Removal — "The removed device is told, when it is
  reachable. It must never simply discover it has gone quiet." The same section on
  split families counts on two phones that remove each other finding out.
- Actual: the phone that removes another has the server lock it out at once, which
  deletes its queues, and the others only write to members. So nobody tells it. It
  finds out when the server refuses it, without who or why. Two phones that remove
  each other never learn that it was mutual.
- Why: a lost phone should be locked out now, and a message in a queue that is
  about to be deleted reaches nobody.
- Status: open, for André. Proposed resolution: send the removal to the phone
  itself and give it a short time to read it before the server is told, except
  when the reason is "lost". The alternative is to amend Roster.md.

## 2026-12-23 — The key a peer encrypts its first message to is not rotated
- Spec: FamilyBeacon-Sessions.md, fallback-key rotation — every 7 days.
- Actual: `sund-client` can rotate it; `beacon-client` never does.
- Why: rotation needs a rule for when the previous key is dropped, and its timer
  belongs with the wake schedule, which the app does not have yet. Until then a
  stolen phone can read any first message ever sent to it that somebody kept, and
  a host can hold a first message back for as long as it likes. A device does not
  open the same session twice, with two exceptions: it remembers the last 512 per
  peer, and it forgets them when the peer is removed, so a peer let back in under
  the same id could have old first messages replayed. Two phones that end up on
  different sessions start over within the hour.
- Status: open. To be closed before the first location or SOS message.

## 2026-12-23 — A queue the server has lost is not replaced
- Spec: FamilyBeacon-Roster.md — a retired channel is repaired by a fresh exchange
  of addresses.
- Actual: messages to it are dropped, each with a line in the log, membership
  messages included. No new exchange is started.
- Why: it takes a rule for who starts it and through whom, and that belongs with
  the pairing decision. Removals still arrive, through anybody's `roster_sync`.
- Status: open, to be closed in slice 1

## 2026-12-23 — A newer family digest replaces one that was never sent
- Spec: FamilyBeacon-Protocol.md — `roster_sync` is durable, and a dropped message
  is logged.
- Actual: an unsent `roster_sync` gives way to the next one to the same phone, with
  no line in the log. So does an unsent address a phone is carrying for its owner,
  when the owner sends a newer one.
- Why: each holds everything the older one did. A phone that is offline for a week
  would otherwise log hundreds of lines about nothing.
- Status: open. Proposed resolution: accept as-is and say so in the spec.

## 2026-12-23 — A removal learned from a digest names the one who told us
- Spec: FamilyBeacon-Roster.md, Removal — logged on every device, "naming the
  remover".
- Actual: `roster_sync` says that a device was removed, not by whom or why. The log
  names its sender, with the reason "removed". If the signed removal is read
  after that, it is logged too, with the right name and reason. That includes a
  phone's own message that it left, if it is read in the same wake.
- Why: the wire format has no room for it. Carrying the signed removals instead
  would also make them verifiable, which they are not today.
- Status: open, for the next revision of the wire format

## 2026-12-23 — Letting a phone in does not ask for the server's list first
- Spec: FamilyBeacon-Roster.md, Reconciliation — the list is consulted "every wake
  and before any new pairing".
- Actual: `Client::admit` fetches the new phone's keys and checks them against what
  the phone itself showed. It does not fetch the list.
- Why: the check that matters is the one it makes. Showing strangers at that moment
  is a matter for the screen, which can call `reconcile` first.
- Status: open, to be closed by slice 1's screens

## 2026-12-23 — A message of an unknown type is deleted from the server
- Spec: FamilyBeacon-Protocol.md — for an unknown type, "acknowledge nothing".
- Actual: no receipt goes to the sender, but the server is told that the message
  has been read, so that it does not come back at every wake. It is in the log.
- Why: the sentence is read as being about receipts. A message that is never
  removed would be read, and logged, for seven days.
- Status: open. Proposed resolution: clarify the sentence.

## 2026-12-23 — A log entry can be lost if the app is killed after a failed call
- Spec: FamilyBeacon-Protocol.md — the log has no exemptions.
- Actual: a call that fails has nowhere to return its entries. The core keeps them
  in memory and returns them with the next call that succeeds. If the app is killed
  in between, they are gone. The case that matters: the server hands out the wrong
  keys for a phone being let in. The user is shown the error at the time.
- Why: storing them needs the log's types to be readable as well as writable, which
  they are not today.
- Status: open, to be fixed with slice 1's screens

## 2026-12-23 — There is a limit to how many admissions can wait
- Spec: FamilyBeacon-Roster.md, the churn budget — "Over budget means held for
  approval, not rejected".
- Actual: when 20 vouches from the same member are waiting on a phone, that
  member's next one is refused, with a line in the log.
- Why: without a limit one member could fill another's phone. It is counted per
  member, so it only ever costs the one who caused it, and 20 is as many devices
  as a family can have.
- Also: a device id that is already waiting with one key is not held again with
  another. A member who knows a new phone's id can therefore get another
  over-budget member's vouch for it refused. It is logged, and letting the phone
  in face to face still works.
- Status: open. Proposed resolution: accept as-is and say so in the spec.
