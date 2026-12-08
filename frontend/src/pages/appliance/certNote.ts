/**
 * #5099 — the notes on certificates the appliance adopts or generates at
 * first boot are written once, by the api (`services/appliance/bootstrap.py`),
 * and tell the reader to replace or re-issue the certificate. Uploading,
 * generating a CSR and issuing via Let's Encrypt all take write on the
 * certificate store (or admin on the appliance), so a reader without it is
 * shown who may instead. The notes are stored, so an install keeps the words
 * it was written with; matching them here rewords old rows as well as new.
 */
const WHO = "a user with write permission on the TLS certificate store can";

// Each pattern matches the stable start of the clause, never the words after
// it: #5319 reworded the tail ("via Appliance → Fleet → …" to "on the
// Administration → Certificates page") and a tail-anchored match stopped
// rewording the note (#5373).
const REWRITES: ReadonlyArray<readonly [string, string]> = [
  [
    "Replace it with an uploaded cert",
    "A user with write permission on the TLS certificate store can replace it with an uploaded cert",
  ],
  [
    "Replace with an uploaded cert",
    "A user with write permission on the TLS certificate store can replace it with an uploaded cert",
  ],
  [
    "It will NOT auto-renew: re-issue or re-upload it",
    `It will NOT auto-renew: ${WHO} re-issue or re-upload it`,
  ],
];

export function certNoteForReader(notes: string, canWrite: boolean): string {
  if (canWrite) return notes;
  return REWRITES.reduce((s, [from, to]) => s.split(from).join(to), notes);
}
