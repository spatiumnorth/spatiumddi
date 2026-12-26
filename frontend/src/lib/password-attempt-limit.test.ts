import { AxiosError, type InternalAxiosRequestConfig } from "axios";
import { afterEach, describe, expect, it } from "vitest";

import { api, factoryResetApi } from "./api";
import { setAccessToken } from "./authToken";

// Factory reset answers 401 for a wrong password. The client must not read
// that as an expired token: a refresh-and-retry would send the same password
// again and count one typo twice against the account's attempt limit.

function refusal(
  config: InternalAxiosRequestConfig,
  detail: string,
): AxiosError {
  return new AxiosError("401", "ERR_BAD_REQUEST", config, null, {
    status: 401,
    statusText: "Unauthorized",
    data: { detail },
    headers: {},
    config,
  });
}

function stub(detail: string) {
  const calls: string[] = [];
  api.defaults.adapter = async (config) => {
    calls.push(String(config.url));
    if (config.url === "/auth/refresh")
      return {
        data: { access_token: "FRESH" },
        status: 200,
        statusText: "OK",
        headers: {},
        config,
      };
    throw refusal(config, detail);
  };
  return calls;
}

const BODY = {
  section_keys: ["dns"],
  password: "nope",
  confirm_phrases: { dns: "x" },
  acknowledge_no_backup: true,
};

afterEach(() => {
  setAccessToken(null);
  api.defaults.adapter = undefined;
});

describe("factory reset refusals", () => {
  it("sends a wrong password once", async () => {
    setAccessToken("LIVE");
    const calls = stub("password does not match this user's account");
    await expect(factoryResetApi.execute(BODY)).rejects.toMatchObject({
      response: { status: 401 },
    });
    expect(calls).toEqual(["/system/factory-reset/execute"]);
  });

  it("still refreshes for an expired token", async () => {
    setAccessToken("EXPIRED");
    const calls = stub("Invalid or expired token");
    await expect(factoryResetApi.execute(BODY)).rejects.toBeTruthy();
    expect(calls).toContain("/auth/refresh");
  });
});
