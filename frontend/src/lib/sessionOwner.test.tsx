/**
 * @vitest-environment jsdom
 *
 * What one person typed or opened is not there for the next person who signs
 * in in the same tab; the same person keeps it.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render } from "@testing-library/react";
import { setAccessToken } from "@/lib/authToken";
import { useSessionState } from "@/lib/useSessionState";

function token(sub: string, jti = "1"): string {
  const b64 = (v: object) =>
    btoa(JSON.stringify(v))
      .replace(/=+$/, "")
      .replace(/\+/g, "-")
      .replace(/\//g, "_");
  return `${b64({ alg: "HS256" })}.${b64({ sub, jti })}.sig`;
}

const alice = "11111111-1111-4111-8111-111111111111";
const bob = "22222222-2222-4222-8222-222222222222";

// One key of each kind the console writes.
const KEPT = {
  "global-search-recents": '["db01.payroll.example"]',
  "spatium.lastUrl.ipam": "/ipam?subnet=sn-1",
  "spatium.copilot.draft": '"why is 10.0.0.5 taken"',
  "dns.reverseFolders.g1": '["10.in-addr.arpa"]',
};

function work() {
  for (const [k, v] of Object.entries(KEPT)) sessionStorage.setItem(k, v);
}

const stored = () =>
  Object.fromEntries(
    Object.keys(KEPT).map((k) => [k, sessionStorage.getItem(k)]),
  );
const nothing = Object.fromEntries(Object.keys(KEPT).map((k) => [k, null]));

beforeEach(() => {
  setAccessToken(null);
  sessionStorage.clear();
  localStorage.clear();
});
afterEach(cleanup);

describe("session storage follows its user", () => {
  it("is empty for the next person who signs in after a sign-out", () => {
    setAccessToken(token(alice));
    work();
    setAccessToken(null);
    setAccessToken(token(bob));
    expect(stored()).toEqual(nothing);
  });

  it("is kept for the same person signing in again, or refreshing", () => {
    setAccessToken(token(alice));
    work();
    setAccessToken(token(alice, "2"));
    setAccessToken(null);
    setAccessToken(token(alice, "3"));
    expect(stored()).toEqual(KEPT);
  });

  it("is kept across a reload, and emptied if the reload brings another person", async () => {
    setAccessToken(token(alice));
    work();
    // A reload: the module's memory is gone, the tab's storage is not.
    vi.resetModules();
    const again = await import("@/lib/authToken");
    again.setAccessToken(token(alice, "2"));
    expect(stored()).toEqual(KEPT);

    vi.resetModules();
    const other = await import("@/lib/authToken");
    other.setAccessToken(token(bob));
    expect(stored()).toEqual(nothing);
  });

  it("drops what an earlier release left, which names no user", () => {
    work();
    setAccessToken(token(bob));
    expect(stored()).toEqual(nothing);
  });

  it("leaves the browser's display preferences", () => {
    localStorage.setItem("theme", "dark");
    setAccessToken(token(alice));
    setAccessToken(token(bob));
    expect(localStorage.getItem("theme")).toBe("dark");
  });

  it("is emptied before the next person's components read it", () => {
    let seen: string[] = [];
    function Recents() {
      [seen] = useSessionState<string[]>("global-search-recents", []);
      return null;
    }
    setAccessToken(token(alice));
    work();
    act(() => setAccessToken(null));
    act(() => setAccessToken(token(bob)));
    render(<Recents />);
    expect(seen).toEqual([]);
  });
});
