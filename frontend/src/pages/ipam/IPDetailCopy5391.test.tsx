/**
 * @vitest-environment jsdom
 *
 * #5391 — the address detail's two empty lines point at controls with gates
 * of their own. "the button above" is Re-profile now, drawn only when the
 * dialog may edit the address; "Enable lists" is each list's Enable, which
 * takes write on dnsbl.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const who = vi.hoisted(() => ({ superadmin: false }));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: async () =>
        who.superadmin
          ? { is_superadmin: true, grants: [] }
          : {
              is_superadmin: false,
              grants: [
                { action: "read", resource_type: "*", resource_id: null },
              ],
            },
    },
    dnsblApi: {
      ...actual.dnsblApi,
      byIp: () =>
        Promise.resolve({ ip: "192.0.2.10", listed_count: 0, entries: [] }),
    },
  };
});

vi.mock("@/hooks/useModuleOn", () => ({ useModuleOn: () => true }));
vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ enabled: () => true, ready: true }),
}));

const { DeviceProfileSection, ReputationSection } =
  await import("./IPDetailModal");

afterEach(() => {
  cleanup();
  who.superadmin = false;
});

const ADDR = {
  id: "a1",
  subnet_id: "s1",
  address: "192.0.2.10",
  last_profile_scan_id: null,
  last_profiled_at: null,
} as never;

function wrap(node: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={qc}>{node}</QueryClientProvider>);
}

describe("Device profile empty line (#5391)", () => {
  it("does not point a user who may not edit at a button it is not drawn", async () => {
    wrap(<DeviceProfileSection addr={ADDR} canEdit={false} />);
    const line = await screen.findByText(/No active profile yet/);
    await vi.waitFor(() =>
      expect(line.textContent).toContain(
        "A user with write permission on the address can run one ad-hoc.",
      ),
    );
    expect(line.textContent).not.toContain("button above");
  });

  it("names no one for an address the dialog never offers a scan on", async () => {
    // A network / broadcast / orphan / lease-mirrored address has no
    // Re-profile now for anyone, a superadmin included (IPAMPage canEdit).
    who.superadmin = true;
    wrap(
      <DeviceProfileSection
        addr={{ ...(ADDR as object), status: "network" } as never}
        canEdit={false}
      />,
    );
    const line = await screen.findByText(/No active profile yet/);
    await vi.waitFor(() =>
      expect(line.textContent).toContain("Auto-profiling"),
    );
    expect(line.textContent).not.toContain("ad-hoc");
    expect(line.textContent).not.toContain("button above");
  });

  it("keeps pointing at the button for a user who may edit", async () => {
    who.superadmin = true;
    wrap(<DeviceProfileSection addr={ADDR} canEdit={true} />);
    const line = await screen.findByText(/No active profile yet/);
    await vi.waitFor(() =>
      expect(line.textContent).toContain("via the button above"),
    );
  });
});

describe("Reputation empty line (#5391)", () => {
  it("names who may enable lists to a read-only user", async () => {
    wrap(<ReputationSection address="192.0.2.10/32" />);
    const line = await screen.findByText(/No blocklists are enabled/);
    expect(line.textContent).toContain(
      "A user with write permission on DNS blocklists can enable lists",
    );
    expect(line.textContent).not.toContain("blocklists are enabled. Enable");
  });

  it("keeps the instruction for a user with write on dnsbl", async () => {
    who.superadmin = true;
    wrap(<ReputationSection address="192.0.2.10/32" />);
    await vi.waitFor(() =>
      expect(
        screen.getByText(/No blocklists are enabled/).textContent,
      ).toContain("enabled. Enable lists in Administration"),
    );
  });
});
