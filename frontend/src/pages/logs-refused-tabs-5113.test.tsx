/**
 * @vitest-environment jsdom
 *
 * A reader whose `read` on `server` is scoped to one server passes
 * /logs/agent-sources, so the Logs page draws its tab bar, and is refused
 * (403) the Windows source read and every DNS threat read. Those tabs must
 * say the read was refused, not "No Windows servers configured" or "No data
 * to score yet" (#5113).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const refused = () =>
  Promise.reject({
    response: {
      status: 403,
      data: { detail: "Permission denied: need 'read' on 'server'" },
    },
  });

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ enabled: () => true, ready: true }),
}));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: { ...actual.authApi, me: async () => ({ is_superadmin: false }) },
    dnsThreatApi: new Proxy({}, { get: () => refused }),
    logsApi: new Proxy(actual.logsApi, {
      get(_t, prop) {
        if (prop === "listSources") return refused;
        if (prop === "listAgentSources")
          return () =>
            Promise.resolve([
              {
                server_id: "d1",
                server_name: "bind-1",
                server_kind: "dns",
                driver: "bind9",
                host: "bind-1",
                group_id: null,
                group_name: null,
              },
            ]);
        return () => new Promise(() => {});
      },
    }),
  };
});

const { LogsPage } = await import("./LogsPage");

afterEach(cleanup);

function renderAt(tab: string) {
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter initialEntries={[`/logs?tab=${tab}`]}>
        <LogsPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("Logs tabs whose read was refused (#5113)", () => {
  it("Event Log says the Windows read was refused", async () => {
    renderAt("events");
    expect(
      await screen.findByText(
        /You don't have permission to see Windows log sources/,
      ),
    ).toBeTruthy();
    expect(screen.queryByText("No Windows servers configured")).toBeNull();
  });

  it("DHCP Audit says the Windows read was refused", async () => {
    renderAt("audit");
    expect(
      await screen.findByText(
        /You don't have permission to see Windows DHCP servers/,
      ),
    ).toBeTruthy();
    expect(screen.queryByText("No Windows DHCP servers configured")).toBeNull();
  });

  it("DNS Threat says its reads were refused, not that nothing was scored", async () => {
    renderAt("dns-threat");
    expect(
      await screen.findByText(
        /You don't have permission to see DNS threat analytics/,
      ),
    ).toBeTruthy();
    expect(screen.queryByText("No data to score yet")).toBeNull();
    expect(screen.queryByText(/No blocklist activity recorded yet/)).toBeNull();
    expect(screen.queryByText("No clients are muted.")).toBeNull();
  });
});
