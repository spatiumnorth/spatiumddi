/**
 * @vitest-environment jsdom
 *
 * #5099 — a DHCP tab tells a reader to attach the server to a group, or to
 * create a scope, only when the reader may. Attaching is the server's Edit
 * (`PUT /dhcp/servers/{id}` takes a superadmin); a scope takes write on
 * `dhcp_scope` and a reservation write on `dhcp_static`.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ReactNode } from "react";

const who = vi.hoisted(() => ({
  superadmin: false,
  grants: new Set<string>(),
}));

vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return {
    ...actual,
    usePermissions: () => ({
      can: (action: string, rtype: string) =>
        who.superadmin || who.grants.has(`${action}:${rtype}`),
      isSuperadmin: who.superadmin,
      isLoading: false,
    }),
  };
});

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dhcpApi: {
      ...actual.dhcpApi,
      listScopesByGroup: () => Promise.resolve([]),
    },
    ipamApi: { ...actual.ipamApi, listSubnets: () => Promise.resolve([]) },
  };
});

const { ClientClassesTab, OptionTemplatesTab, ServerPoolsOrStaticsTab } =
  await import("./DHCPPage");
const { MacBlocksTab } = await import("./MacBlocksTab");
const { PhoneProfilesTab } = await import("./PhoneProfilesTab");

afterEach(() => {
  cleanup();
  who.superadmin = false;
  who.grants = new Set();
});

function wrap(node: ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={qc}>{node}</QueryClientProvider>);
}

const UNGROUPED: Array<[string, () => ReactNode]> = [
  ["Client classes", () => <ClientClassesTab groupId="" />],
  ["Option templates", () => <OptionTemplatesTab groupId="" />],
  ["MAC blocks", () => <MacBlocksTab groupId="" />],
  ["Phone profiles", () => <PhoneProfilesTab groupId="" />],
];

describe("a server in no group (#5099)", () => {
  for (const [what, tab] of UNGROUPED) {
    it(`${what}: a reader is not told to attach the server`, () => {
      who.grants = new Set(["read:*", "write:dhcp_server"]);
      wrap(tab());
      const text = document.body.textContent ?? "";
      expect(text).toContain(`${what} are configured on the server group`);
      expect(text).not.toMatch(/attach this server to a group first/);
      expect(text).toContain("A superadmin can attach it to a group.");
    });

    it(`${what}: a superadmin still is`, () => {
      who.superadmin = true;
      wrap(tab());
      expect(document.body.textContent).toContain(
        `${what} are configured on the server group — attach this server to a group first.`,
      );
    });
  }
});

describe("a group's Static Assignments with no scope (#5099)", () => {
  const NO_SCOPE = "No DHCP scopes in this group yet";

  it("a reader is not told to create a scope", async () => {
    who.grants = new Set(["read:dhcp_scope", "read:dhcp_static"]);
    wrap(<ServerPoolsOrStaticsTab groupId="g1" kind="statics" />);
    await screen.findByText(new RegExp(NO_SCOPE));
    expect(document.body.textContent).not.toMatch(/create a scope first/);
  });

  it("a static writer who may not create a scope is not told to either", async () => {
    who.grants = new Set(["write:dhcp_static"]);
    wrap(<ServerPoolsOrStaticsTab groupId="g1" kind="statics" />);
    await screen.findByText(new RegExp(NO_SCOPE));
    expect(document.body.textContent).not.toMatch(/create a scope first/);
  });

  it("a user who may take both steps is", async () => {
    who.grants = new Set(["write:dhcp_scope", "write:dhcp_static"]);
    wrap(<ServerPoolsOrStaticsTab groupId="g1" kind="statics" />);
    await screen.findByText(
      `${NO_SCOPE} — create a scope first, then add reservations here.`,
    );
  });
});
