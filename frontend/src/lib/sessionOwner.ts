/**
 * Whose session storage this tab holds.
 *
 * The console keeps what a person typed or opened in sessionStorage (recent
 * searches, the Copilot draft, the last page of a module, open folders), under
 * keys that name no user. It lasts as long as the tab, so it outlives a
 * sign-out. The tab therefore records the user id it belongs to, and empties
 * the store when a token for anybody else arrives. The same person keeps it
 * across a reload, a token refresh and a sign-in after a timeout.
 *
 * localStorage holds only how the console looks (theme, pane widths, which
 * tab and notices), never what was typed or opened, so it is left alone.
 *
 * Dependency-free: ``lib/authToken`` calls this.
 */

export const SESSION_OWNER_KEY = "spatium.sessionOwner";

/** The ``sub`` claim of a JWT, unverified: it only says whose it claims to be. */
function subjectOf(token: string): string | null {
  try {
    const part = token.split(".")[1];
    const b64 = part.replace(/-/g, "+").replace(/_/g, "/");
    const claims = JSON.parse(
      atob(b64 + "=".repeat((4 - (b64.length % 4)) % 4)),
    ) as { sub?: unknown };
    return typeof claims.sub === "string" && claims.sub ? claims.sub : null;
  } catch {
    return null;
  }
}

/** True when both tokens name a user and the two differ. */
export function isAnotherUser(before: string | null, after: string): boolean {
  const a = before === null ? null : subjectOf(before);
  const b = subjectOf(after);
  return a !== null && b !== null && a !== b;
}

/** Call with every access token, before anything can read the store for it.
 *  A store with no owner recorded (written by an earlier release) is nobody's,
 *  and is emptied too. */
export function claimSessionStorage(token: string): void {
  const sub = subjectOf(token);
  if (sub === null) return;
  try {
    if (sessionStorage.getItem(SESSION_OWNER_KEY) === sub) return;
    sessionStorage.clear();
    sessionStorage.setItem(SESSION_OWNER_KEY, sub);
  } catch {
    // Storage refused: nothing was kept, so there is nothing to hand on.
  }
}
