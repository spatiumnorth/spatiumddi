import { AxiosError, type InternalAxiosRequestConfig } from "axios";
import { afterEach, describe, expect, it } from "vitest";

import { api, platformHealthApi, versionApi } from "./api";
import { getAccessToken, setAccessToken } from "./authToken";

// /health/platform and /api/v1/version answer an expired Bearer with a 401
// (#5352), not the anonymous body. These pin the client half: the 401 runs
// the refresh-and-retry, and the retry keeps the health call's root baseURL,
// so the caller gets the signed-in answer and never sees the 401.

function unauthorized(config: InternalAxiosRequestConfig): AxiosError {
  return new AxiosError("401", "ERR_BAD_REQUEST", config, null, {
    status: 401,
    statusText: "Unauthorized",
    data: { detail: "Invalid or expired token" },
    headers: {},
    config,
  });
}

function ok(config: InternalAxiosRequestConfig, data: unknown) {
  return { data, status: 200, statusText: "OK", headers: {}, config };
}

afterEach(() => {
  setAccessToken(null);
  api.defaults.adapter = undefined;
});

function stub(full: unknown) {
  const calls: string[] = [];
  api.defaults.adapter = async (config) => {
    calls.push(
      `${config.baseURL ?? ""}|${config.url} ${String(config.headers.Authorization)}`,
    );
    if (config.url === "/auth/refresh")
      return ok(config, { access_token: "FRESH", token_type: "bearer" });
    if (config.headers.Authorization !== "Bearer FRESH")
      throw unauthorized(config);
    return ok(config, full);
  };
  return calls;
}

describe("expired token on the public-with-more routes (#5352)", () => {
  it("platform health refreshes and retries at the root path", async () => {
    setAccessToken("EXPIRED");
    const full = { status: "ok", components: [] };
    const calls = stub(full);
    await expect(platformHealthApi.get()).resolves.toEqual(full);
    expect(calls[0]).toBe("/|/health/platform Bearer EXPIRED");
    expect(calls.at(-1)).toBe("/|/health/platform Bearer FRESH");
    expect(calls.some((c) => c.includes("/auth/refresh"))).toBe(true);
    expect(getAccessToken()).toBe("FRESH");
  });

  it("version refreshes and retries", async () => {
    setAccessToken("EXPIRED");
    const full = { restricted: false, version: "1.1.0" };
    const calls = stub(full);
    await expect(versionApi.get()).resolves.toEqual(full);
    expect(calls.at(-1)).toMatch(/\/version Bearer FRESH$/);
  });
});
