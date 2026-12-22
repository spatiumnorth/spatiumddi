/**
 * @vitest-environment jsdom
 *
 * #6052: the Blocking Lists tab names the group's servers that do not apply
 * its lists, and the server dialog says so before the move is saved.
 */
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

const list = vi.fn();
const listServers = vi.fn();
const blocklistCoverage = vi.fn();

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
    },
    dnsBlocklistApi: {
      ...actual.dnsBlocklistApi,
      list: (...a: unknown[]) => list(...a),
    },
    dnsApi: {
      ...actual.dnsApi,
      listViews: () => Promise.resolve([]),
      listServers: (...a: unknown[]) => listServers(...a),
      listGroups: () =>
        Promise.resolve([
          { id: "g1", name: "Plain", server_drivers: ["powerdns"] },
          { id: "g2", name: "Filtered", server_drivers: [] },
        ]),
      blocklistCoverage: (...a: unknown[]) => blocklistCoverage(...a),
    },
  };
});

const { BlocklistsTab, ServerModal } = await import("./DNSPage");

const server = (name: string, driver: string, applies: boolean) => ({
  id: name,
  group_id: "g1",
  name,
  driver,
  host: "192.0.2.1",
  port: 53,
  api_port: null,
  roles: [],
  notes: "",
  is_enabled: true,
  is_primary: false,
  has_credentials: false,
  applies_blocklists: applies,
});

const applied = {
  id: "l1",
  name: "ads-list",
  description: "",
  category: "ads",
  source_type: "manual",
  block_mode: "nxdomain",
  enabled: true,
  entry_count: 0,
  applied_group_ids: ["g1"],
  applied_view_ids: [],
  feed_parse_skipped: null,
  last_synced_at: null,
};

const wrap = (ui: React.ReactElement) => {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
};

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("blocklists a server does not apply (#6052)", () => {
  it("names those servers on the tab, and only those", async () => {
    list.mockResolvedValue([applied]);
    listServers.mockResolvedValue([
      server("ns-bind", "bind9", true),
      server("ns-pdns", "powerdns", false),
    ]);
    wrap(<BlocklistsTab group={{ id: "g1", name: "Plain" } as never} />);
    const note = await screen.findByText(/Blocklists are not applied by/);
    expect(note.textContent).toContain("ns-pdns (powerdns)");
    expect(note.textContent).not.toContain("ns-bind");
  });

  it("warns in the server dialog once a group with lists is picked", async () => {
    listServers.mockResolvedValue([server("ns-pdns", "powerdns", false)]);
    blocklistCoverage.mockResolvedValue({
      warning: "Group 'Filtered' has blocklists (ads-list).",
    });
    wrap(
      <ServerModal
        groupId="g1"
        server={server("ns-pdns", "powerdns", false) as never}
        onClose={() => {}}
      />,
    );
    const picker = await screen.findByRole("combobox", {
      name: "Server group",
    });
    expect(blocklistCoverage).not.toHaveBeenCalled();
    await screen.findByRole("option", { name: "Filtered" });
    await userEvent.selectOptions(picker, "g2");
    await screen.findByText("Group 'Filtered' has blocklists (ads-list).");
    expect(blocklistCoverage).toHaveBeenCalledWith("g2", "powerdns");
  });

  it("warns when adding such a server to a group with lists", async () => {
    blocklistCoverage.mockImplementation((_group: string, driver: string) =>
      Promise.resolve({
        warning:
          driver === "powerdns" ? "Group 'Plain' has blocklists (ads)." : null,
      }),
    );
    wrap(<ServerModal groupId="g1" onClose={() => {}} />);
    await userEvent.selectOptions(
      await screen.findByRole("combobox", { name: "Driver" }),
      "powerdns",
    );
    await screen.findByText("Group 'Plain' has blocklists (ads).");
    expect(blocklistCoverage).toHaveBeenCalledWith("g1", "powerdns");
  });
});
