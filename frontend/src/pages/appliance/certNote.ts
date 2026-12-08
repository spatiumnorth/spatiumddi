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

const REWRITES: ReadonlyArray<readonly [string, string]> = [
  [
    "Replace it with an uploaded cert, a CSR-signed cert, or a Let's Encrypt cert via",
    `A user with write permission on the TLS certificate store can replace it with an uploaded cert, a CSR-signed cert, or a Let's Encrypt cert via`,
  ],
  [
    "Replace with an uploaded cert, a CSR-signed cert, or a Let's Encrypt cert via",
    `A user with write permission on the TLS certificate store can replace it with an uploaded cert, a CSR-signed cert, or a Let's Encrypt cert via`,
  ],
  [
    "It will NOT auto-renew: re-issue or re-upload it via",
    `It will NOT auto-renew: ${WHO} re-issue or re-upload it via`,
  ],
];

export function certNoteForReader(notes: string, canWrite: boolean): string {
  if (canWrite) return notes;
  return REWRITES.reduce((s, [from, to]) => s.split(from).join(to), notes);
}
