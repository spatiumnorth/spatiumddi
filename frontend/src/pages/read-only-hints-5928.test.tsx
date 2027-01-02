/**
 * @vitest-environment jsdom
 *
 * Three hints name a control only to a reader who is offered it (#5928): the
 * DHCP server's Server Options tab, the Looking Glass with no collector, and a
 * subnet's Reconciliation report. Real ``usePermissions``.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { ReactNode } from "react";
import type { DHCPServer, Subnet } from "@/lib/api";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {};
function answer(api: string, method: string, value: unknown) {
  (answers[api] ??= {})[method] = () => Promise.resolve(value);
}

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
            get: (_t, method) =>
              typeof method === "symbol"
                ? undefined
                : (...args: unknown[]) =>
                    (answers[name]?.[method] ?? pending)(...args),
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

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

const { SubnetDetail } = await import("./ipam/IPAMPage");
const { ServerDetailView } = await import("./dhcp/DHCPPage");
const { SessionsTab } = await import("./network/looking-glass/SessionsTab");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
});

function signIn(superadmin: boolean) {
  answer("authApi", "myPermissions", {
    is_superadmin: superadmin,
    grants: superadmin
      ? []
      : [{ action: "read", resource_type: "*", resource_id: null }],
  });
}

async function open(ui: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
  // Let the permission answer land: every gate is closed while it loads.
  await act(async () => {
    await new Promise((r) => setTimeout(r, 50));
  });
}

async function serverOptions(superadmin: boolean, readOnly = false) {
  signIn(superadmin);
  const server = {
    id: "srv-1",
    name: "dhcp1",
    driver: "isc",
    host: "192.0.2.1",
    port: 67,
    status: "active",
    server_group_id: null,
    is_read_only: readOnly,
  } as unknown as DHCPServer;
  await open(
    <ServerDetailView
      server={server}
      group={null}
      onEdit={() => {}}
      onDelete={() => {}}
    />,
  );
  fireEvent.click(screen.getByText("Server Options"));
  return screen.getByText(/Server-level default options/).textContent ?? "";
}

async function sessions(superadmin: boolean) {
  signIn(superadmin);
  answer("lookingGlassApi", "listSessions", []);
  answer("lookingGlassApi", "listPeers", []);
  await open(
    <SessionsTab collectors={[]} onEdit={() => {}} onViewRoutes={() => {}} />,
  );
  return (
    (await screen.findByText(/collector has registered yet/)).textContent ?? ""
  );
}

async function reconciliation(superadmin: boolean) {
  signIn(superadmin);
  answer("ipamApi", "listAddresses", []);
  answer("dhcpApi", "listScopesBySubnet", []);
  answer("ipamApi", "getReconciliation", {
    last_discovery_at: null,
    counts: {
      in_ipam_not_seen: 0,
      discovered_not_allocated: 0,
      status_mismatch: 0,
    },
    in_ipam_not_seen: [],
    discovered_not_allocated: [],
    status_mismatch: [],
  });
  const subnet = {
    id: "sub-1",
    space_id: "sp-1",
    block_id: "blk-1",
    network: "10.1.0.0/24",
    name: "lab",
    total_ips: 254,
    allocated_ips: 0,
    utilization_percent: 0,
    dns_group_ids: [],
  } as unknown as Subnet;
  await open(<SubnetDetail subnet={subnet} onSubnetEdited={() => {}} />);
  fireEvent.click(await screen.findByRole("button", { name: /Tools/ }));
  fireEvent.click(await screen.findByText("Reconcile (IP discovery)"));
  return (
    (await screen.findByText(/never formally allocated/)).textContent ?? ""
  );
}

describe("a read-only reader is not told to use a control (#5928)", () => {
  it("Server Options names who may Force Sync", async () => {
    const text = await serverOptions(false);
    expect(text).toContain("A superadmin pushes changes with Force Sync.");
  });

  it("Server Options of a read-only server names no Force Sync", async () => {
    expect(await serverOptions(true, true)).not.toContain("Force Sync");
  });

  it("Looking Glass says only that no collector has registered", async () => {
    expect(await sessions(false)).not.toContain("add a peer");
  });

  it("Reconciliation does not send the reader to Edit", async () => {
    expect(await reconciliation(false)).not.toContain("Edit");
  });
});

describe("a reader who may use the control is still told to (#5928)", () => {
  it("Server Options", async () => {
    expect(await serverOptions(true)).toContain(
      "Push changes with Force Sync.",
    );
  });

  it("Looking Glass", async () => {
    expect(await sessions(true)).toContain("add a peer");
  });

  it("Reconciliation", async () => {
    expect(await reconciliation(true)).toContain("Promote via Edit");
  });
});
