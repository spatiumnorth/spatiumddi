/**
 * @vitest-environment jsdom
 *
 * Windows has no -ServerRole on Set-DhcpServerv4Failover (#6175): a change to
 * hot standby makes the server it runs on Active, so the Edit dialog's role
 * picks the side and no server_role is sent.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const h = vi.hoisted(() => ({ update: vi.fn() }));

const side = (id: string, name: string) => ({
  server_id: id,
  server_name: name,
  partner_server: "peer",
  partner_server_id: null,
  server_role: null,
  state: "Normal",
  load_balance_percent: 50,
  reserve_percent: null,
  modified_at: "2026-10-01T00:00:00Z",
});
const report = {
  group_id: "g-1",
  windows_member_count: 2,
  kea_members: [],
  members: [],
  relationships: [
    {
      name: "dhcp1-dhcp2",
      mode: "LoadBalance",
      max_client_lead_time_seconds: 3600,
      state_switch_interval_seconds: null,
      auto_state_transition: false,
      enable_auth: false,
      scope_ids: ["10.1.2.0"],
      sides: [side("a", "dhcp1"), side("b", "dhcp2")],
      complete: true,
      partner_outside_group: null,
    },
  ],
  scopes: [],
};

vi.mock("./windowsFailover", () => ({
  GROUP_FAILOVER_QUERY_KEY: "dhcp-group-failover",
  useGroupFailover: () => ({ data: report, isLoading: false }),
}));
vi.mock("@/lib/api", () => ({
  dhcpApi: {
    getGroupFailover: async () => report,
    updateFailoverRelationship: (...a: unknown[]) => {
      h.update(...a);
      return Promise.resolve({
        action: "update",
        relationship: "dhcp1-dhcp2",
        ran_on_server_id: "a",
        ran_on_server_name: "dhcp1",
        partner_server_id: "b",
        partner_server_name: "dhcp2",
        scope_ids: [],
        warnings: [],
        failover: report,
      });
    },
  },
}));
vi.mock("@/hooks/usePermissions", () => ({
  usePermissions: () => ({ isSuperadmin: true, can: () => true }),
}));

const { WindowsFailoverPanel } = await import("./WindowsFailoverPanel");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Changing a relationship to hot standby", { timeout: 30000 }, () => {
  it.each([
    ["Active", "a"],
    ["Standby", "b"],
  ])("with dhcp1 as %s it runs on side %s", async (role, serverId) => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <WindowsFailoverPanel groupId="g-1" />
      </QueryClientProvider>,
    );
    fireEvent.click(
      await screen.findByRole("button", { name: "Edit" }, { timeout: 10000 }),
    );
    fireEvent.change(await screen.findByDisplayValue("Load balance"), {
      target: { value: "HotStandby" },
    });
    fireEvent.change(screen.getByDisplayValue("Active"), {
      target: { value: role },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() => expect(h.update).toHaveBeenCalled(), {
      timeout: 10000,
    });
    expect(h.update).toHaveBeenCalledWith("g-1", "dhcp1-dhcp2", {
      mode: "HotStandby",
      reserve_percent: 5,
      server_id: serverId,
    });
  });
});
