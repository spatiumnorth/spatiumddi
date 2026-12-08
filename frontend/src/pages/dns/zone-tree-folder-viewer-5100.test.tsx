/**
 * @vitest-environment jsdom
 *
 * A zone-tree folder opens Add Zone only for a user who may write zones
 * (#5100); for a read-only user it just expands.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { DNSZone } from "@/lib/api";

const ZONES = [{ id: "z", name: "a.b.example.test" } as unknown as DNSZone];

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    settingsApi: { ...actual.settingsApi, get: () => Promise.resolve({}) },
    dnsApi: {
      ...actual.dnsApi,
      listZones: () => Promise.resolve(ZONES),
      listViews: () => Promise.resolve([]),
      listGroups: () => Promise.resolve([]),
    },
  };
});

const { ZoneTreeRows } = await import("./DNSPage");

// The user's permissions are already read when the tree draws, as they are
// on the page (the sidebar and Zones tab read them first). Seeded into the
// query cache rather than waited for, so the setup does not depend on the
// tree itself asking for them: on the unfixed tree the can-write case passes
// and the read-only case fails at its assertion, not in setup.
async function openFolder(grants: string[][]) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  qc.setQueryData(["my-permissions"], {
    is_superadmin: false,
    grants: grants.map(([action, resource_type]) => ({
      action,
      resource_type,
      resource_id: null,
    })),
  });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <ZoneTreeRows
          groupId="g1"
          selectedZoneId={null}
          onSelectZone={() => {}}
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  fireEvent.click(await screen.findByRole("button", { name: "Expand test" }));
  fireEvent.click(screen.getByRole("button", { name: "Expand example.test" }));
  fireEvent.click(await screen.findByText("b.example.test"));
}

beforeEach(() => sessionStorage.clear());
afterEach(cleanup);

describe("zone tree folder (#5100)", () => {
  it("opens no Add Zone for a read-only user", async () => {
    await openFolder([["read", "dns_zone"]]);
    // The click expanded the folder instead.
    expect(await screen.findByText("a.b.example.test")).toBeTruthy();
    expect(screen.queryByText("Add Zone")).toBeNull();
    expect(screen.queryByTitle(/Create zone/)).toBeNull();
  });

  it("opens Add Zone for a user who may write zones", async () => {
    await openFolder([["write", "dns_zone"]]);
    expect((await screen.findAllByText("Add Zone")).length).toBeGreaterThan(0);
  });
});
