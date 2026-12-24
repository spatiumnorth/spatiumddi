// @vitest-environment jsdom
import { act, cleanup, renderHook } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import { useAuth } from "@/hooks/useAuth";
import { authApi } from "@/lib/api";
import { setAccessToken } from "@/lib/authToken";
import { queryClient } from "@/lib/queryClient";

describe("a sign-in starts with an empty query cache", () => {
  beforeEach(() => {
    setAccessToken(null);
    queryClient.setQueryData(["auth-me"], { is_tenant_user: false });
    queryClient.setQueryData(["spaces"], [{ name: "before" }]);
  });
  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
    setAccessToken(null);
    queryClient.clear();
  });

  const signedIn = { access_token: "t", force_password_change: false };

  it("with a password", async () => {
    vi.spyOn(authApi, "refresh").mockRejectedValue(new Error("no cookie"));
    vi.spyOn(authApi, "login").mockResolvedValue(signedIn as never);
    const { result } = renderHook(() => useAuth());

    await act(async () => {
      await result.current.login("u", "p");
    });

    expect(queryClient.getQueryData(["auth-me"])).toBeUndefined();
    expect(queryClient.getQueryData(["spaces"])).toBeUndefined();
  });

  it("with a second factor, and not before it", async () => {
    vi.spyOn(authApi, "refresh").mockRejectedValue(new Error("no cookie"));
    vi.spyOn(authApi, "login").mockResolvedValue({
      mfa_required: true,
      mfa_token: "m",
    } as never);
    vi.spyOn(authApi, "loginMfa").mockResolvedValue(signedIn as never);
    const { result } = renderHook(() => useAuth());

    await act(async () => {
      await result.current.login("u", "p");
    });
    expect(queryClient.getQueryData(["spaces"])).toBeDefined();

    await act(async () => {
      await result.current.completeMfa("m", { code: "000000" });
    });
    expect(queryClient.getQueryData(["spaces"])).toBeUndefined();
  });
});
