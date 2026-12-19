/**
 * #5099 — the notes on certificates the appliance adopts or generates at
 * first boot are written once, by the api (`services/appliance/bootstrap.py`),
 * and tell the reader to replace or re-issue the certificate. Uploading,
 * generating a CSR and issuing via Let's Encrypt all take write on the
 * certificate store (or admin on the appliance), so a reader without it is
 * shown who may instead. The notes are stored, so an install keeps the words
 * it was written with; matching them here rewords old rows as well as new.
 *
 * #5372 — the same notes name Let's Encrypt as a way to replace the cert.
 * With the Certificates (ACME) module off the page offers no such action, so
 * it is dropped from the list at read time, for every reader.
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

const WITH_LE = ", a CSR-signed cert, or a Let's Encrypt cert";
const WITHOUT_LE = " or a CSR-signed cert";

export function certNoteForReader(
  notes: string,
  canWrite: boolean,
  acmeOn = true,
): string {
  let out = notes;
  if (!canWrite) {
    out = REWRITES.reduce((s, [from, to]) => s.split(from).join(to), out);
  }
  if (!acmeOn) out = out.split(WITH_LE).join(WITHOUT_LE);
  return out;
}
