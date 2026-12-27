/** sessionStorage note left by a console restore. A restore revokes every
 *  session, so the browser's next call 401s and the page jumps to sign-in;
 *  the sign-in page reads this to say why (#4676).
 *
 *  The note is a timestamp, read WITHOUT consuming it. The 401 handler sets
 *  `window.location.href = "/login"` while the old page's protected-route
 *  redirect may already have mounted a LoginPage; a read that removed the key
 *  would let that doomed mount eat the notice before the real /login load.
 *  So the note ends these ways instead: a successful sign-in clears it, a
 *  restore that did not run or signed nobody out clears it, and it expires
 *  after RESTORE_NOTE_TTL_MS so a stale note cannot haunt a later sign-in.
 *  Reloading the sign-in page keeps the notice for the same reason. */
export const RESTORE_IN_FLIGHT_KEY = "spatium.restoreInFlight";

export const RESTORE_NOTE_TTL_MS = 10 * 60 * 1000;

/** Set beside the note when the restored archive held no passwords (#6695). */
export const RESTORE_NO_PASSWORDS_KEY = "spatium.restoreNoPasswords";

/** Called when Apply is pressed, with what the archive's preview said. The
 *  answer is too late to say it: a poll of the page may get its 401 first, and
 *  the page then leaves for /login before the answer is in (#6695). */
export function markRestoreInFlight(passwordsCleared = false): void {
  try {
    if (passwordsCleared) {
      sessionStorage.setItem(RESTORE_NO_PASSWORDS_KEY, "1");
    } else {
      sessionStorage.removeItem(RESTORE_NO_PASSWORDS_KEY);
    }
    sessionStorage.setItem(RESTORE_IN_FLIGHT_KEY, String(Date.now()));
  } catch {
    // storage blocked: the sign-in page just loses its explanation.
  }
}

/** True while a restore note is fresh. Does not consume it. */
export function hasRestoreInFlight(): boolean {
  try {
    const raw = sessionStorage.getItem(RESTORE_IN_FLIGHT_KEY);
    if (raw === null) return false;
    const at = Number(raw);
    // An unparseable value (e.g. a legacy "1") is treated as expired.
    if (!Number.isFinite(at)) return false;
    const age = Date.now() - at;
    return age >= 0 && age < RESTORE_NOTE_TTL_MS;
  } catch {
    return false;
  }
}

export function clearRestoreInFlight(): void {
  try {
    sessionStorage.removeItem(RESTORE_NO_PASSWORDS_KEY);
    sessionStorage.removeItem(RESTORE_IN_FLIGHT_KEY);
  } catch {
    // nothing to clear.
  }
}

/** The restore answered. The session is over by now but the page has yet to
 *  find out, so the note stays (#6620), dated from here. Only a restore that
 *  left the sessions alone (``sessions_ended`` null) takes it away. */
export function settleRestoreNote(outcome: {
  sessions_ended?: number | null;
  manifest?: { secrets_excluded?: boolean };
}): void {
  if (outcome.sessions_ended == null) {
    clearRestoreInFlight();
    return;
  }
  markRestoreInFlight(
    outcome.manifest?.secrets_excluded ?? restoreClearedPasswords(),
  );
}

/** True when a fresh note is of a restore that cleared every password. */
export function restoreClearedPasswords(): boolean {
  try {
    return (
      hasRestoreInFlight() &&
      sessionStorage.getItem(RESTORE_NO_PASSWORDS_KEY) !== null
    );
  } catch {
    return false;
  }
}
