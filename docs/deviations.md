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
  app can read the seeds, which it could not do with a true keystore key. A copied
  file is still useless off the phone.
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
