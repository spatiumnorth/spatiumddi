/**
 * @vitest-environment jsdom
 *
 * The Overview's tab strip, DNS import's source tabs and the IPAM template
 * editor's sections say which tab is shown to a screen reader, not only by
 * colour (#5409): a tablist whose shown tab carries aria-selected.
 */
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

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
              if (name === "logsApi" && method === "listAgentSources")
                return () =>
                  Promise.resolve([
                    {
                      server_id: "s1",
                      server_name: "dns1",
                      server_kind: "dns",
                      driver: "bind9",
                      host: "h",
                    },
                  ]);
              if (name === "logsApi" && method === "listSources")
                return () => Promise.resolve([]);
              if (name === "authApi" && method === "myPermissions")
                return () =>
                  Promise.resolve({ is_superadmin: true, grants: [] });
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
const { DNSImportPage } = await import("@/pages/admin/DNSImportPage");
const { LogsPage } = await import("@/pages/LogsPage");
const { ServerDetailModal: DnsServerModal } =
  await import("@/pages/dns/ServerDetailModal");
const { ServerDetailModal: DhcpServerModal } =
  await import("@/pages/dhcp/ServerDetailModal");
const { IPAMTemplatesPage } = await import("@/pages/admin/IPAMTemplatesPage");

afterEach(() => {
  cleanup();
  localStorage.clear();
});

async function show(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
  await act(async () => {
    await new Promise((r) => setTimeout(r, 100));
  });
}

function selected(list: HTMLElement) {
  return screen
    .getAllByRole("tab")
    .filter(
      (t) => list.contains(t) && t.getAttribute("aria-selected") === "true",
    )
    .map((t) => t.textContent?.trim());
}

describe("tab strips announce the shown tab (#5409)", () => {
  it("Overview: a tablist, the shown tab selected, following a press", async () => {
    await show(<DashboardPage />);
    const list = screen.getByRole("tablist", { name: "Dashboard sections" });
    expect(screen.getAllByRole("tab")).toHaveLength(9);
    expect(selected(list)).toEqual(["Overview"]);
    fireEvent.click(screen.getByRole("tab", { name: "Security" }));
    expect(selected(list)).toEqual(["Security"]);
  });

  it("DNS import: source tabs are tabs, one selected", async () => {
    await show(<DNSImportPage />);
    const list = screen.getByRole("tablist", { name: "Import source" });
    expect(selected(list)).toHaveLength(1);
  });

  it("IPAM template editor: sections are tabs, one selected", async () => {
    await show(<IPAMTemplatesPage />);
    fireEvent.click(screen.getByRole("button", { name: /New template/ }));
    const list = screen.getByRole("tablist", { name: "Template sections" });
    expect(selected(list)).toEqual(["General"]);
    fireEvent.click(screen.getByRole("tab", { name: "Stamp values" }));
    expect(selected(list)).toEqual(["Stamp values"]);
  });

  it("Logs: Event Log is the one selected tab after a press", async () => {
    await show(<LogsPage />);
    const list = await screen.findByRole("tablist", { name: "Log sources" });
    expect(selected(list)).toEqual(["DNS Queries1"]);
    fireEvent.click(screen.getByRole("tab", { name: /Event Log/ }));
    expect(selected(list)).toEqual(["Event Log"]);
  });

  it("DNS and DHCP server dialogs: sections are tabs, Events selected after a press", async () => {
    for (const [ui, kind] of [
      [
        <DnsServerModal
          key="d"
          server={{ id: "s1", name: "dns1", roles: [] } as never}
          onClose={() => {}}
        />,
        "dns",
      ],
      [
        <DhcpServerModal
          key="h"
          server={{ id: "s1", name: "dhcp1", roles: [] } as never}
          onClose={() => {}}
        />,
        "dhcp",
      ],
    ] as const) {
      await show(ui);
      const list = screen.getByRole("tablist", { name: "Server sections" });
      expect(selected(list), kind).toEqual(["Overview"]);
      fireEvent.click(screen.getByRole("tab", { name: "Events" }));
      expect(selected(list), kind).toEqual(["Events"]);
      cleanup();
    }
  });
});
