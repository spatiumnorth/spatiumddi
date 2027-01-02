/**
 * A sign-out the server has not confirmed.
 *
 * Only the server can end a session: the refresh cookie is HttpOnly, so
 * dropping the access token makes the page look signed out while the next
 * load would trade the cookie for a new token. So a mark is set before
 * POST /auth/logout and taken away by its answer. While it stands, the
 * console does not restore the session: it repeats the sign-out, and the
 * sign-in page says so.
 */
import axios from "axios";

import { api, authApi } from "@/lib/api";
import { broadcastLogout } from "@/lib/crossTabAuth";

const KEY = "spatium_sign_out_pending";
/** Upper bound on each of the two requests. */
export const SIGN_OUT_TIMEOUT_MS = 10_000;
/** How often the sign-in page tries again. */
export const SIGN_OUT_RETRY_MS = 10_000;

// Only for a browser that refuses localStorage: there every tab is alone.
let marked = false;
let running: Promise<boolean> | null = null;
const listeners = new Set<() => void>();

export function signOutPending(): boolean {
  try {
    return marked || localStorage.getItem(KEY) !== null;
  } catch {
    return marked;
  }
}

export function markSignOut(pending: boolean): void {
  marked = false;
  try {
    if (pending) localStorage.setItem(KEY, "1");
    else localStorage.removeItem(KEY);
  } catch {
    // Storage is blocked: the mark lasts as long as this page.
    marked = pending;
  }
  listeners.forEach((l) => l());
}

/** For useSyncExternalStore. Hears the other tabs too. */
export function subscribeSignOut(listener: () => void): () => void {
  const onStorage = (e: StorageEvent) => {
    if (e.key === KEY || e.key === null) listener();
  };
  listeners.add(listener);
  window.addEventListener("storage", onStorage);
  return () => {
    listeners.delete(listener);
    window.removeEventListener("storage", onStorage);
  };
}

async function bounded<T>(
  send: (signal: AbortSignal) => Promise<T>,
): Promise<T> {
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), SIGN_OUT_TIMEOUT_MS);
  try {
    return await send(ctrl.signal);
  } finally {
    clearTimeout(timer);
  }
}

let last: Promise<unknown> = Promise.resolve();

/** One at a time, across the tabs too where the browser has Web Locks (HTTPS). */
function alone<T>(work: () => Promise<T>): Promise<T> {
  const start = async (): Promise<T> => {
    const locks = (navigator as Navigator & { locks?: LockManager }).locks;
    return locks ? await locks.request(KEY, work) : await work();
  };
  const result = last.then(start);
  last = result.catch(() => undefined);
  return result;
}

async function attempt(): Promise<boolean> {
  try {
    // The token of this refresh is used for the sign-out only: it is neither
    // stored nor told to the other tabs.
    const { access_token } = await bounded((signal) => authApi.refresh(signal));
    if (access_token) {
      await bounded((signal) =>
        api.post("/auth/logout", undefined, {
          withCredentials: true,
          signal,
          headers: { Authorization: `Bearer ${access_token}` },
        }),
      );
      broadcastLogout();
    }
  } catch (err) {
    // 401: there is no session left to end. Anything else: not known yet.
    if (!axios.isAxiosError(err) || err.response?.status !== 401) return false;
  }
  markSignOut(false);
  return true;
}

/** Repeat an unconfirmed sign-out. True when no session is left. */
export function finishSignOut(): Promise<boolean> {
  if (!signOutPending()) return Promise.resolve(true);
  // Asked again when its turn comes: another tab may have done it, or signed in.
  running ??= alone(async () => !signOutPending() || (await attempt())).finally(
    () => {
      running = null;
    },
  );
  return running;
}

/** Sign in once the sign-out still owed is done. If the server does not confirm
 *  it, no repeat starts until ``signIn`` is answered: a repeat ends whatever
 *  session the cookie holds by then. */
export async function signInAfterSignOut<T>(
  signIn: () => Promise<T>,
): Promise<T> {
  return (await finishSignOut()) ? signIn() : alone(signIn);
}
