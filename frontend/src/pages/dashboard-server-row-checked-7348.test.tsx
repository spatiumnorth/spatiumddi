/**
 * @vitest-environment jsdom
 *
 * The time at the end of a server's Dashboard row is the last health check,
 * and says so (#7348).
 */
import { act, cleanup, render } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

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
              return calls[`${name}.${String(method)}`] ?? pending;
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

afterEach(cleanup);

async function draw(tab: string) {
  localStorage.setItem("dashboard-tab", tab);
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <DashboardPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  for (const ms of [50, 400, 50]) {
    await act(async () => {
      await new Promise((r) => setTimeout(r, ms));
    });
  }
  return document.body.textContent ?? "";
}

const server = {
  id: "s1",
  name: "ns-gone",
  host: "192.0.2.9",
  driver: "bind9",
  status: "unreachable",
  is_enabled: true,
  last_health_check_at: new Date().toISOString(),
};

describe("Dashboard server rows (#7348)", () => {
  it.each(["dns", "dhcp"])("%s: the time is labelled", async (tab) => {
    calls[`${tab}Api.listGroups`] = () =>
      Promise.resolve([{ id: "g1", name: "default" }]);
    calls[`${tab}Api.listServers`] = () =>
      Promise.resolve([{ ...server, group_id: "g1", server_group_id: "g1" }]);
    const text = await draw(tab);
    expect(text).toContain("ns-gone");
    expect(text).toMatch(/checked (just now|\d+s ago)/);
  });
});
