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
  reason to write first.
- Status: open. Proposed resolution: replace the limitation and close the item.

## 2026-12-23 — A removed phone is not told by the phone that removed it
- Spec: FamilyBeacon-Roster.md, Removal — "The removed device is told, when it is
  reachable. It must never simply discover it has gone quiet."
- Actual: removing a device revokes it on the server at once, which deletes its
  queues. It finds out because the server refuses it, not from a message.
- Why: a lost phone should be locked out now, and a message waiting in a queue
  that is about to be deleted reaches nobody. What is lost: the server's refusal
  does not say who did it or why. The app has to turn "the server did not accept
  this device" into a sentence about possibly having been removed. For the same
  reason, two phones that remove each other learn of it through the others.
- Status: open. Proposed resolution: amend Roster.md. The alternative is to tell
  the phone first and revoke later, except when the reason is "lost".

## 2026-12-23 — The key a peer encrypts its first message to is not rotated
- Spec: FamilyBeacon-Sessions.md, fallback-key rotation — every 7 days.
- Actual: `sund-client` can rotate it; `beacon-client` never does.
- Why: rotation needs a rule for when the previous key is dropped, and its timer
  belongs with the wake schedule, which the app does not have yet.
- Status: open, to be closed when the app wakes on a schedule
