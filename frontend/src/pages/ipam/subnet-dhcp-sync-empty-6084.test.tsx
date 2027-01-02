/**
 * @vitest-environment jsdom
 *
 * The DHCP half of Sync says why there is no server to ask (#6084): no scope,
 * a scope whose server group has no server, a read refused or failed, or the
 * reads not back yet.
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
import type { Subnet } from "@/lib/api";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {};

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

const { SubnetDetail, DhcpSyncModal } = await import("./IPAMPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
});

const SCOPE = { id: "sc-1", group_id: "g-1" };
const NO_SCOPE = /No DHCP scopes are attached/;

const refused = (detail: string) =>
  Promise.reject(
    Object.assign(new Error("Request failed with status code 403"), {
      response: { status: 403, data: { detail } },
    }),
  );

function dhcp(reads: Record<string, Answer>) {
  answers.dhcpApi = {
    listScopesBySubnet: () => Promise.resolve([SCOPE]),
    listServers: () => Promise.resolve([]),
    listGroups: () => Promise.resolve([{ id: "g-1", name: "branch" }]),
    ...reads,
  };
}

function wrap(node: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{node}</MemoryRouter>
    </QueryClientProvider>,
  );
}

const open = () => wrap(<DhcpSyncModal subnetId="sub-1" onClose={() => {}} />);
const text = () => document.body.textContent ?? "";

describe("DHCP sync with no server to ask (#6084)", () => {
  it("names the server group that has no server", async () => {
    dhcp({});
    open();
    expect(
      await screen.findByText(/server group “branch” has no server/),
    ).toBeTruthy();
    expect(text()).not.toMatch(NO_SCOPE);
  });

  it("still says there is no scope when there is none", async () => {
    dhcp({ listScopesBySubnet: () => Promise.resolve([]) });
    open();
    expect(await screen.findByText(NO_SCOPE)).toBeTruthy();
  });

  it("says a refused server read is a refusal, with the permission", async () => {
    dhcp({
      listServers: () =>
        refused("Permission denied: need 'read' on 'dhcp_server'"),
    });
    open();
    expect(
      await screen.findByText(
        /don't have permission to see the DHCP servers.*dhcp_server/,
      ),
    ).toBeTruthy();
    expect(text()).not.toMatch(NO_SCOPE);
  });

  it("says a failed scope read failed", async () => {
    dhcp({
      listScopesBySubnet: () => Promise.reject(new Error("Network Error")),
    });
    open();
    expect(
      await screen.findByText(/Couldn't load this subnet's DHCP scopes/),
    ).toBeTruthy();
    expect(text()).not.toMatch(NO_SCOPE);
  });

  it.each(["listScopesBySubnet", "listServers"])(
    "does not say nothing to sync while %s is pending",
    async (read) => {
      dhcp({ [read]: () => new Promise(() => {}) });
      open();
      await act(async () => {
        await new Promise((r) => setTimeout(r, 30));
      });
      expect(text()).toMatch(/Checking DHCP scopes/);
      expect(text()).not.toMatch(/nothing to sync/);
    },
  );

  it("syncs the group that has a server and notes the one that has none", async () => {
    dhcp({
      listScopesBySubnet: () =>
        Promise.resolve([SCOPE, { id: "sc-2", group_id: "g-2" }]),
      listServers: () =>
        Promise.resolve([{ id: "s", name: "kea1", server_group_id: "g-2" }]),
    });
    open();
    expect(await screen.findByText("kea1")).toBeTruthy();
    expect(
      await screen.findByText(/server group “branch” has no server/),
    ).toBeTruthy();
  });

  it("says the same under Sync All", async () => {
    dhcp({});
    answers.ipamApi = {
      listAddresses: () => Promise.resolve([]),
      dnsSyncSummary: () => Promise.resolve({ has_drift: false }),
    };
    answers.authApi = {
      myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
    };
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
      created_at: "2026-10-22T00:00:00Z",
      modified_at: "2026-10-22T00:00:00Z",
    } as unknown as Subnet;
    wrap(<SubnetDetail subnet={subnet} onSubnetEdited={() => {}} />);
    await act(async () => {
      await new Promise((r) => setTimeout(r, 80));
    });
    fireEvent.click(screen.getByRole("button", { name: /Sync/ }));
    fireEvent.click((await screen.findByText("All")).closest("button")!);
    expect(
      await screen.findByText(/server group “branch” has no server/),
    ).toBeTruthy();
  });
});
