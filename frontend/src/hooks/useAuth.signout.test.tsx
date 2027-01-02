// @vitest-environment jsdom
import { act, cleanup, renderHook } from "@testing-library/react";
import { AxiosError, type AxiosResponse } from "axios";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const unauthorized = () =>
  new AxiosError("401", "ERR_BAD_REQUEST", undefined, undefined, {
    status: 401,
  } as AxiosResponse);

/** A page load: every module starts afresh, localStorage stays. */
async function pageLoad() {
  vi.resetModules();
  const { api, authApi } = await import("@/lib/api");
  const { getAccessToken, setAccessToken } = await import("@/lib/authToken");
  const pending = await import("@/lib/pendingSignOut");
  const { useAuth } = await import("@/hooks/useAuth");
  return { api, authApi, getAccessToken, setAccessToken, useAuth, ...pending };
}

describe("a sign-out the server does not answer", () => {
  beforeEach(() => localStorage.clear());
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    localStorage.clear();
  });

  async function signOutUnanswered() {
    const page = await pageLoad();
    page.setAccessToken("t1");
    vi.spyOn(page.authApi, "logout").mockRejectedValue(
      new Error("Network Error"),
    );
    const { result } = renderHook(() => page.useAuth());
    // It does not reject: every caller goes on to the sign-in page.
    await act(() => result.current.logout());
    return page;
  }

  it("is remembered, and the next load does not sign in again", async () => {
    const before = await signOutUnanswered();
    expect(before.getAccessToken()).toBeNull();
    expect(before.signOutPending()).toBe(true);

    const after = await pageLoad();
    const refresh = vi
      .spyOn(after.authApi, "refresh")
      .mockResolvedValue({ access_token: "t2" } as never);
    const { result } = renderHook(() => after.useAuth());
    await act(async () => {});
    expect(result.current.isAuthenticated).toBe(false);
    expect(result.current.bootstrapping).toBe(false);
    expect(refresh).not.toHaveBeenCalled();
  });

  it("is repeated with the cookie's own session, without signing in", async () => {
    await signOutUnanswered();
    const page = await pageLoad();
    vi.spyOn(page.authApi, "refresh").mockResolvedValue({
      access_token: "t2",
    } as never);
    const post = vi.spyOn(page.api, "post").mockResolvedValue({} as never);

    expect(await page.finishSignOut()).toBe(true);
    expect(post).toHaveBeenCalledWith(
      "/auth/logout",
      undefined,
      expect.objectContaining({ headers: { Authorization: "Bearer t2" } }),
    );
    expect(page.getAccessToken()).toBeNull();
    expect(page.signOutPending()).toBe(false);
  });

  it("stays owed while the server is away, and is done when no session is left", async () => {
    await signOutUnanswered();
    const page = await pageLoad();
    const refresh = vi
      .spyOn(page.authApi, "refresh")
      .mockRejectedValue(new AxiosError("503"));
    expect(await page.finishSignOut()).toBe(false);
    expect(page.signOutPending()).toBe(true);

    refresh.mockRejectedValue(unauthorized());
    expect(await page.finishSignOut()).toBe(true);
    expect(page.signOutPending()).toBe(false);
  });

  it("does not overtake a sign-in that starts beside a repeat", async () => {
    await signOutUnanswered();
    const page = await pageLoad();
    let answer: (v: unknown) => void = () => {};
    vi.spyOn(page.authApi, "refresh").mockReturnValue(
      new Promise((r) => (answer = r)) as never,
    );
    const post = vi.spyOn(page.api, "post").mockResolvedValue({} as never);
    const login = vi
      .spyOn(page.authApi, "login")
      .mockResolvedValue({ access_token: "t3" } as never);
    const { result } = renderHook(() => page.useAuth());
    void page.finishSignOut();
    let signedIn: Promise<unknown> = Promise.resolve();
    await act(async () => {
      signedIn = result.current.login("u", "p");
    });
    expect(login).not.toHaveBeenCalled();
    await act(async () => {
      answer({ access_token: "t2" });
      await signedIn;
    });
    expect(post).toHaveBeenCalledTimes(1);
    expect(page.getAccessToken()).toBe("t3");
    expect(page.signOutPending()).toBe(false);
  });

  it("is finished before a sign-in, so that the old session is not left open", async () => {
    await signOutUnanswered();
    const page = await pageLoad();
    const order: string[] = [];
    vi.spyOn(page.authApi, "refresh").mockResolvedValue({
      access_token: "t2",
    } as never);
    vi.spyOn(page.api, "post").mockImplementation((async (url: string) => {
      order.push(url);
      return {};
    }) as never);
    vi.spyOn(page.authApi, "login").mockImplementation((async () => {
      order.push("login");
      return { access_token: "t3" };
    }) as never);
    const { result } = renderHook(() => page.useAuth());
    await act(() => result.current.login("u", "p"));
    expect(order).toEqual(["/auth/logout", "login"]);
    expect(page.getAccessToken()).toBe("t3");
  });

  it.each(["login", "loginMfa"] as const)(
    "is not repeated while the server answers a %s",
    async (step) => {
      await signOutUnanswered();
      const page = await pageLoad();
      const refresh = vi
        .spyOn(page.authApi, "refresh")
        .mockRejectedValue(new Error("Network Error"));
      const post = vi.spyOn(page.api, "post").mockResolvedValue({} as never);
      let answer: (v: unknown) => void = () => {};
      const sent = vi
        .spyOn(page.authApi, step)
        .mockReturnValue(new Promise((r) => (answer = r)) as never);
      const { result } = renderHook(() => page.useAuth());
      let signedIn: Promise<unknown> = Promise.resolve();
      await act(async () => {
        signedIn =
          step === "login"
            ? result.current.login("u", "p")
            : result.current.completeMfa("m", { code: "1" });
      });
      await vi.waitFor(() => expect(sent).toHaveBeenCalled());
      // The server is back, and the next repeat is due.
      refresh.mockClear();
      refresh.mockResolvedValue({ access_token: "t3" } as never);
      const repeat = page.finishSignOut();
      await act(async () => {
        await new Promise((r) => setTimeout(r, 20));
        answer({ access_token: "t3" });
        await signedIn;
      });
      expect(await repeat).toBe(true);
      expect(refresh).not.toHaveBeenCalled();
      expect(post).not.toHaveBeenCalled();
      expect(page.getAccessToken()).toBe("t3");
    },
  );

  it("waits for a sign-in in another tab", async () => {
    await signOutUnanswered();
    // Two page loads with one localStorage and one lock are two tabs.
    let held: Promise<unknown> = Promise.resolve();
    vi.stubGlobal("navigator", {
      ...navigator,
      locks: {
        request: (_: string, work: () => Promise<unknown>) =>
          (held = held.then(work, work)),
      },
    });
    const other = await pageLoad();
    const refresh = vi
      .spyOn(other.authApi, "refresh")
      .mockResolvedValue({ access_token: "t3" } as never);
    const page = await pageLoad();
    vi.spyOn(page.authApi, "refresh").mockRejectedValue(new Error("away"));
    let answer: (v: unknown) => void = () => {};
    const login = vi
      .spyOn(page.authApi, "login")
      .mockReturnValue(new Promise((r) => (answer = r)) as never);
    const { result } = renderHook(() => page.useAuth());
    let signedIn: Promise<unknown> = Promise.resolve();
    await act(async () => {
      signedIn = result.current.login("u", "p");
    });
    await vi.waitFor(() => expect(login).toHaveBeenCalled());
    const repeat = other.finishSignOut();
    await act(async () => {
      answer({ access_token: "t3" });
      await signedIn;
    });
    expect(await repeat).toBe(true);
    expect(refresh).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
  });

  it("leaves nothing behind when the server answers", async () => {
    const page = await pageLoad();
    page.setAccessToken("t1");
    vi.spyOn(page.authApi, "logout").mockResolvedValue({} as never);
    const { result } = renderHook(() => page.useAuth());
    await act(() => result.current.logout());
    expect(page.signOutPending()).toBe(false);
  });
});
