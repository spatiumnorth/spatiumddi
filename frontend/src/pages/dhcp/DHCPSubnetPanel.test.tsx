/**
 * @vitest-environment jsdom
 *
 * The IPAM subnet's DHCP tab offers only the writes the caller's grants
 * pass (#1155).
 *
 * The server refuses a scope or pool write without `write` (or `delete`) on
 * `dhcp_scope` / `dhcp_pool`, and audits the denial; the console used to
 * offer every control anyway, so a read-only operator filled in a form and
 * met "Permission denied" at submit. These run the real `usePermissions`
 * hook against the permission set `GET /auth/me/permissions` returns.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { MyPermissions } from "@/lib/api";

const myPermissions = vi.fn<() => Promise<MyPermissions>>();
// #1238 — the scope's family and its group's Kea member count, per test.
const fixture = { family: "ipv4", keaMembers: 2 };
const listGroups = vi.fn(() =>
  Promise.resolve([
    { id: "grp-1", name: "pair", kea_member_count: fixture.keaMembers },
  ]),
);

vi.mock("@/lib/api", () => ({
  authApi: { myPermissions: () => myPermissions() },
  dhcpApi: {
    listScopesBySubnet: () =>
      Promise.resolve([
        {
          id: "scope-1",
          name: "staff",
          subnet_id: "sub-1",
          group_id: "grp-1",
          address_family: fixture.family,
          lease_time: 86400,
          enabled: true,
          ddns_enabled: false,
        },
      ]),
    listGroups: () => listGroups(),
    listStatics: () =>
      Promise.resolve([
        { id: "st-1", ip_address: "10.78.21.5" },
        { id: "st-2", ip_address: "10.78.21.6" },
      ]),
    listPools: () =>
      Promise.resolve([
        {
          id: "pool-1",
          name: "default",
          start_ip: "10.78.21.10",
          end_ip: "10.78.21.254",
          pool_type: "dynamic",
        },
      ]),
  },
}));
vi.mock("./WindowsFailoverPanel", () => ({ ScopeServingStrip: () => null }));
vi.mock("./CreateScopeModal", () => ({ CreateScopeModal: () => null }));
vi.mock("./CreatePoolModal", () => ({ CreatePoolModal: () => null }));

const { DHCPSubnetPanel } = await import("./DHCPSubnetPanel");

function grants(...g: [string, string][]): MyPermissions {
  return {
    is_superadmin: false,
    grants: g.map(([action, resource_type]) => ({
      action,
      resource_type,
      resource_id: null,
    })),
  } as MyPermissions;
}

async function openPanel(perms: MyPermissions) {
  myPermissions.mockResolvedValue(perms);
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <DHCPSubnetPanel subnetId="sub-1" />
    </QueryClientProvider>,
  );
  // The pool row is the last thing to render; by then the permission set
  // has been asked for too.
  await screen.findByText("10.78.21.10");
  await waitFor(() => expect(myPermissions).toHaveBeenCalled());
  // Let the answer land: while it is loading every gate is closed
  // (usePermissions fails closed), which would pass the Viewer case for
  // the wrong reason.
  await act(async () => {});
}

/** A refused icon-only button is named by its action (aria-label, #3395) and
 *  carries the refusal reason as its tooltip: find it by either. */
function gated(name: string | RegExp): HTMLElement {
  const byRole = screen.queryAllByRole("button", { name });
  if (byRole.length === 1) return byRole[0];
  // Only the icon buttons carry an aria-label; a text button's title is
  // the same reason and must not make the lookup ambiguous.
  const byTitle = screen
    .queryAllByTitle(name)
    .filter((el) => el.hasAttribute("aria-label"));
  if (byTitle.length !== 1) return screen.getByTitle(name);
  return byTitle[0];
}

function button(name: string | RegExp): HTMLButtonElement {
  return gated(name) as HTMLButtonElement;
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  fixture.family = "ipv4";
  fixture.keaMembers = 2;
});

describe("DHCPSubnetPanel HA coverage (#1238)", () => {
  it("flags a DHCPv6 scope on a two-Kea group, which HA does not cover", async () => {
    fixture.family = "ipv6";
    await openPanel(grants(["read", "*"]));
    const tag = await screen.findByText("v6: no HA");
    expect(tag.getAttribute("title")).toContain("HA covers DHCPv4 only");
  });

  // The negative cases wait for the group list to land, or they would pass
  // before the tag had any chance to render.
  async function groupsLoaded() {
    await waitFor(() => expect(listGroups).toHaveBeenCalled());
    await act(async () => {});
  }

  it("leaves a DHCPv4 scope on the same group alone", async () => {
    await openPanel(grants(["read", "*"]));
    await groupsLoaded();
    expect(screen.queryByText("v6: no HA")).toBeNull();
  });

  it("leaves a DHCPv6 scope on a single-Kea group alone", async () => {
    fixture.family = "ipv6";
    fixture.keaMembers = 1;
    await openPanel(grants(["read", "*"]));
    await groupsLoaded();
    expect(screen.queryByText("v6: no HA")).toBeNull();
  });
});

describe("DHCPSubnetPanel write controls (#1155)", () => {
  it("offers a Viewer none of them, and says why", async () => {
    // The built-in Viewer role: read on everything.
    await openPanel(grants(["read", "*"]));
    await waitFor(() => expect(button(/Create Scope/).disabled).toBe(true));
    expect(button(/Create Scope/).title).toBe(
      "Requires write permission on DHCP scopes",
    );
    expect(button(/Add Pool/).disabled).toBe(true);
    // The icon buttons carry the reason as their tooltip while denied (and
    // keep their action as the name, #3395): edit + delete scope and pool,
    // and Suggest a range (#5767).
    const denied = screen
      .getAllByTitle(
        /^Requires (write|delete) permission on DHCP (scopes|pools)$/,
      )
      .filter((el) => el.hasAttribute("aria-label")) as HTMLButtonElement[];
    expect(denied).toHaveLength(5);
    expect(denied.every((b) => b.disabled)).toBe(true);
    const toggle = screen.getByRole("checkbox", { name: /Enabled/ });
    expect((toggle as HTMLInputElement).disabled).toBe(true);
  });

  it("disables Suggest a range for a Viewer, as Edit pool is (#5767)", async () => {
    await openPanel(grants(["read", "*"]));
    const b = button("Suggest a range");
    expect(b.disabled).toBe(true);
    expect(b.title).toBe("Requires write permission on DHCP pools");
  });

  it("leaves Suggest a range open to a user who may write pools (#5767)", async () => {
    await openPanel(grants(["read", "*"], ["write", "dhcp_pool"]));
    expect(button("Suggest a range").disabled).toBe(false);
  });

  it("offers an operator who may write but not delete exactly the writes", async () => {
    await openPanel(
      grants(["read", "*"], ["write", "dhcp_scope"], ["write", "dhcp_pool"]),
    );
    await waitFor(() => expect(button(/Create Scope/).disabled).toBe(false));
    expect(button(/Add Pool/).disabled).toBe(false);
    expect(button("Edit scope").disabled).toBe(false);
    expect(button("Edit pool").disabled).toBe(false);
    expect(button("Requires delete permission on DHCP scopes").disabled).toBe(
      true,
    );
    expect(button("Requires delete permission on DHCP pools").disabled).toBe(
      true,
    );
  });

  it("offers the built-in DHCP Editor every write, which the server now accepts (#1861)", async () => {
    // The role's grants: admin on every DHCP type. The scope and pool routes
    // took SuperAdmin until #1861, so this role filled in New DHCP Scope and
    // met "Superadmin required"; they now check the role's own grants.
    await openPanel(
      grants(
        ["admin", "dhcp_server"],
        ["admin", "dhcp_scope"],
        ["admin", "dhcp_pool"],
        ["admin", "dhcp_static"],
        ["admin", "dhcp_client_class"],
        ["admin", "dhcp_option_template"],
        ["admin", "dhcp_mac_block"],
      ),
    );
    await waitFor(() => expect(button(/Create Scope/).disabled).toBe(false));
    for (const name of [
      /Add Pool/,
      "Edit scope",
      "Delete scope",
      "Edit pool",
      "Delete pool",
    ]) {
      expect(button(name).disabled).toBe(false);
    }
    const toggle = screen.getByRole("checkbox", { name: /Enabled/ });
    expect((toggle as HTMLInputElement).disabled).toBe(false);
  });

  it("offers a superadmin everything", async () => {
    await openPanel({ is_superadmin: true, grants: [] } as MyPermissions);
    await waitFor(() => expect(button(/Create Scope/).disabled).toBe(false));
    for (const name of [
      /Add Pool/,
      "Edit scope",
      "Delete scope",
      "Edit pool",
      "Delete pool",
    ]) {
      expect(button(name).disabled).toBe(false);
    }
  });
});

describe("DHCPSubnetPanel delete scope (#2446)", () => {
  it("names the reservations and the Trash, not just the pools", async () => {
    const user = (await import("@testing-library/user-event")).default.setup();
    await openPanel(grants(["read", "*"], ["delete", "dhcp_scope"]));
    await user.click(screen.getByTitle(/Delete scope/i));
    await screen.findByText(/This scope currently has:/);
    expect(screen.getByText("1 pool")).toBeTruthy();
    expect(screen.getByText("2 reservations")).toBeTruthy();
    expect(
      screen.getByText(
        /A superadmin can restore them as a set from Administration/,
      ),
    ).toBeTruthy();
    expect(screen.queryByText(/cannot be undone/)).toBeNull();
  });
});
