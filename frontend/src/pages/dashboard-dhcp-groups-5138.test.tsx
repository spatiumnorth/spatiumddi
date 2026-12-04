/**
 * @vitest-environment jsdom
 *
 * The Overview's DHCP tab does not draw a failed server-groups read as
 * "0 groups", every server "ungrouped" and no HA pairs (#5138).
 */
import { act, cleanup, render } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const calls: Record<string, () => Promise<unknown>> = {};

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const pending = () => new Promise(() => {});
  const stubs = Object.fromEntries(
    Object.entries(actual)
      .filter(([name, v]) => name.endsWith("Api") && typeof v === "object")
      .map(([name]) => [
        name,
        new Proxy(
          {},
          {
            get: (_t, method) => {
              if (typeof method === "symbol") return undefined;
              if (name === "authApi" && method === "myPermissions")
                return () =>
                  Promise.resolve({ is_superadmin: true, grants: [] });
              const k = `${name}.${String(method)}`;
              if (calls[k]) return calls[k];
              return pending;
            },
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { DashboardPage } = await import("@/pages/DashboardPage");

beforeEach(() => {
  for (const k of Object.keys(calls)) delete calls[k];
  localStorage.clear();
});
afterEach(cleanup);

const kea1 = {
  id: "s1",
  name: "kea1",
  host: "10.0.0.1",
  port: 8000,
  driver: "kea",
  agent_approved: true,
  status: "active",
  server_group_id: "g1",
};

async function draw(
  groups: () => Promise<unknown>,
  servers: unknown[] = [kea1],
  tab = "dhcp",
) {
  calls["dhcpApi.listServers"] = () => Promise.resolve(servers);
  calls["dhcpApi.listGroups"] = groups;
  localStorage.setItem("dashboard-tab", tab);
  const qc = new QueryClient({
    defaultOptions: { queries: { retry: false } },
  });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <DashboardPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  await act(async () => {
    await new Promise((r) => setTimeout(r, 400));
  });
  await act(async () => {
    await new Promise((r) => setTimeout(r, 50));
  });
  return document.body.textContent ?? "";
}

describe("failed DHCP groups read (#5138)", () => {
  it("shows the read error, not 0 groups / ungrouped", async () => {
    const text = await draw(() => Promise.reject(new Error("Network Error")));
    expect(text).toContain("kea1");
    expect(document.querySelector('[role="alert"]')?.textContent).toMatch(
      /DHCP groups/i,
    );
    expect(text).not.toMatch(/0 groups/);
    expect(text).not.toContain("ungrouped");
  });

  it("a true empty groups list still reads 0 groups", async () => {
    const text = await draw(() => Promise.resolve([]));
    expect(
      document.querySelector('[data-testid="dhcp-groups-error"]'),
    ).toBeNull();
    expect(text).toMatch(/0 groups/);
    expect(text).toContain("ungrouped");
  });

  it("a server with no group still reads ungrouped when the read failed", async () => {
    const text = await draw(
      () => Promise.reject(new Error("Network Error")),
      [kea1, { ...kea1, id: "s2", name: "kea2", server_group_id: null }],
    );
    expect(text).toContain("kea2");
    // kea1 names a group the failed read cannot name; kea2 names none.
    expect(text.match(/ungrouped/g)?.length).toBe(1);
    expect(text).toContain("—");
  });

  it("the attention panel does not call a grouped server ungrouped", async () => {
    const text = await draw(
      () => Promise.reject(new Error("Network Error")),
      [{ ...kea1, status: "unreachable" }],
      "overview",
    );
    expect(text).toMatch(/Agents needing attention \(1\)/);
    expect(text).toContain("kea1");
    expect(text).not.toContain("ungrouped");
  });
});
