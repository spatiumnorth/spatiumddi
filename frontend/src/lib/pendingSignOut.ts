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

// Also kept in memory, for a browser that refuses localStorage.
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
  marked = pending;
  try {
    if (pending) localStorage.setItem(KEY, "1");
    else localStorage.removeItem(KEY);
  } catch {
    // Storage is blocked: the mark lasts as long as this page.
  }
  listeners.forEach((l) => l());
}

/** For useSyncExternalStore. Hears the other tabs too. */
export function subscribeSignOut(listener: () => void): () => void {
  const onStorage = (e: StorageEvent) => {
    if (e.key !== KEY && e.key !== null) return;
    if (e.key === null || e.newValue === null) marked = false;
    listener();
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
  running ??= attempt().finally(() => {
    running = null;
  });
  return running;
}

/** Wait for a repeat that is under way, so that it cannot end, or replace the
 *  cookie of, a sign-in that starts beside it. */
export async function signOutSettled(): Promise<void> {
  if (running) await running;
}
