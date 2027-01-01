import { AxiosError, type InternalAxiosRequestConfig } from "axios";
import { afterEach, describe, expect, it, vi } from "vitest";

import { api } from "./api";
import { getAccessToken, setAccessToken } from "./authToken";

function unauthorized(config: InternalAxiosRequestConfig): AxiosError {
  return new AxiosError("401", "ERR_BAD_REQUEST", config, null, {
    status: 401,
    statusText: "Unauthorized",
    data: {},
    headers: {},
    config,
  });
}

afterEach(() => {
  setAccessToken(null);
  api.defaults.adapter = undefined;
  vi.unstubAllGlobals();
});

describe("401 interceptor (#2960)", () => {
  it("retries with the token another tab already moved this tab to, without refreshing", async () => {
    setAccessToken("T1");
    const urls: string[] = [];
    api.defaults.adapter = async (config) => {
      urls.push(`${config.url} ${String(config.headers.Authorization)}`);
      if (config.url === "/auth/refresh") throw new Error("must not refresh");
      if (config.headers.Authorization === "Bearer T1") {
        // A broadcast from another tab lands while this request is in flight.
        setAccessToken("T2");
        throw unauthorized(config);
      }
      return {
        data: { ok: true },
        status: 200,
        statusText: "OK",
        headers: {},
        config,
      };
    };
    const res = await api.get("/x");
    expect(res.data).toEqual({ ok: true });
    expect(urls).toEqual(["/x Bearer T1", "/x Bearer T2"]);
    expect(getAccessToken()).toBe("T2");
  });

  it("treats a 200 refresh with no token as signed out, not as a new token (#5204)", async () => {
    // The default node environment has no ``window``; the sign-out path
    // redirects through it.
    const location = { pathname: "/dashboard", href: "/dashboard" };
    vi.stubGlobal("window", { location });
    setAccessToken("T1");
    const urls: string[] = [];
    api.defaults.adapter = async (config) => {
      urls.push(String(config.url));
      if (config.url === "/auth/refresh") {
        return {
          data: { access_token: null, token_type: "bearer" },
          status: 200,
          statusText: "OK",
          headers: {},
          config,
        };
      }
      throw unauthorized(config);
    };
    await expect(api.get("/x")).rejects.toBeInstanceOf(AxiosError);
    expect(urls).toEqual(["/x", "/auth/refresh"]);
    expect(getAccessToken()).toBeNull();
    expect(location.href).toBe("/login");
  });

  it("reloads rather than carrying on when the refresh answers for another person", async () => {
    const token = (sub: string) =>
      `h.${btoa(JSON.stringify({ sub, exp: 4_000_000_000 }))}.s`;
    const assign = vi.fn();
    vi.stubGlobal("window", {
      location: { pathname: "/ipam", href: "/ipam", assign },
    });
    setAccessToken(token("alice"));
    const urls: string[] = [];
    api.defaults.adapter = async (config) => {
      urls.push(String(config.url));
      if (config.url === "/auth/refresh") {
        return {
          data: { access_token: token("bob"), token_type: "bearer" },
          status: 200,
          statusText: "OK",
          headers: {},
          config,
        };
      }
      throw unauthorized(config);
    };
    await expect(api.post("/x", {})).rejects.toBeInstanceOf(AxiosError);
    // The first person's request is not sent again under the second's token.
    expect(urls).toEqual(["/x", "/auth/refresh"]);
    expect(getAccessToken()).toBe(token("alice"));
    expect(assign).toHaveBeenCalledWith("/");
  });
});
