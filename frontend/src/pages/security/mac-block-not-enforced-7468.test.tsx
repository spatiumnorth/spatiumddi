/**
 * @vitest-environment jsdom
 *
 * A FortiGate is never told of a MAC block (#7468): the MAC Blocks tab, the New
 * Devices block dialog and the notice after it say so.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const state = { servers: [] as unknown[] };

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({
    modules: [],
    ready: true,
    isLoading: false,
    isError: false,
    refetch: () => {},
    enabled: () => true,
  }),
}));

vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return { ...actual, usePermissions: () => ({ can: () => true }) };
});

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const row = {
    id: "s1",
    ip_address_id: "a1",
    ip_address: "10.0.0.5",
    subnet_id: null,
    subnet_name: null,
    mac_address: "aa:bb:cc:dd:ee:ff",
    oui_vendor: null,
    classification: "new",
    source: "dhcp",
    is_randomized: false,
    first_seen: "2026-01-01T00:00:00Z",
    last_seen: "2026-01-01T00:00:00Z",
    acknowledged_at: null,
  };
  const block = {
    id: "b1",
    group_id: "g1",
    mac_address: "aa:bb:cc:dd:ee:ff",
    reason: "rogue",
    description: "",
    enabled: true,
    expires_at: null,
    created_at: "2026-01-01T00:00:00Z",
    modified_at: "2026-01-01T00:00:00Z",
    vendor: null,
    ipam_matches: [],
  };
  return {
    ...actual,
    ipamApi: { ...actual.ipamApi, listSubnets: async () => [] },
    dhcpApi: {
      ...actual.dhcpApi,
      listServers: async () => state.servers,
      listMacBlocks: async () => [block],
      listServerDenyEntries: async () => [],
    },
    newDeviceApi: {
      ...actual.newDeviceApi,
      summary: async () => ({
        new_count: 1,
        new_randomized_count: 0,
        new_last_24h: 1,
        acknowledged_count: 0,
        known_count: 0,
        allowlist_count: 0,
      }),
      listSightings: async () => ({
        items: [row],
        total: 1,
        page: 1,
        page_size: 50,
      }),
      block: async () => ({
        mac_address: "aa:bb:cc:dd:ee:ff",
        blocked_group_ids: ["g1"],
        already_blocked_group_ids: [],
        upstream_block_created: false,
        upstream_change_request_id: null,
        not_enforced_by: ["fw-1"],
      }),
    },
  };
});

const { NewDevicesPage } = await import("./NewDevicesPage");
const { MacBlocksTab } = await import("@/pages/dhcp/MacBlocksTab");

const server = (name: string, enforces: boolean) => ({
  id: name,
  name,
  server_group_id: "g1",
  enforces_mac_blocks: enforces,
});

function wrap(ui: React.ReactNode) {
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
}

const NOTE = /MAC blocks are not enforced by fw-1:/;

beforeEach(() => {
  state.servers = [];
});
afterEach(cleanup);

describe("MAC Blocks tab (#7468)", () => {
  it("shows a block as not enforced when no member enforces it", async () => {
    state.servers = [server("fw-1", false)];
    wrap(<MacBlocksTab groupId="g1" />);
    expect(await screen.findByText(NOTE)).toBeTruthy();
    expect(await screen.findByText("not enforced")).toBeTruthy();
    expect(screen.queryByText("active")).toBeNull();
  });

  it("names the member that does not, and keeps the block active elsewhere", async () => {
    state.servers = [server("kea-1", true), server("fw-1", false)];
    wrap(<MacBlocksTab groupId="g1" />);
    expect(await screen.findByText(NOTE)).toBeTruthy();
    expect(screen.getByText("active")).toBeTruthy();
  });

  it("says nothing for a group whose members all enforce", async () => {
    state.servers = [server("kea-1", true)];
    wrap(<MacBlocksTab groupId="g1" />);
    expect(await screen.findByText("active")).toBeTruthy();
    expect(screen.queryByRole("note")).toBeNull();
  });
});

describe("New Devices block (#7468)", () => {
  it("says it in the dialog and after the block", async () => {
    state.servers = [server("fw-1", false)];
    wrap(<NewDevicesPage />);
    await screen.findByText("10.0.0.5");
    const boxes = screen.getAllByRole("checkbox");
    fireEvent.click(boxes[boxes.length - 1]);
    await screen.findByText("1 selected");
    fireEvent.click(screen.getByRole("button", { name: /^Block$/ }));
    const note = await screen.findByRole("note");
    expect(note.textContent).toMatch(NOTE);
    const form = note.closest("form") as HTMLFormElement;
    fireEvent.click(within(form).getByRole("button", { name: /^Block$/ }));
    await vi.waitFor(() => expect(screen.queryByRole("note")).toBeNull());
    expect(await screen.findByText(NOTE)).toBeTruthy();
  });
});
