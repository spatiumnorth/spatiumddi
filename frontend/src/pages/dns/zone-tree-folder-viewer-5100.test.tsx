/**
 * @vitest-environment jsdom
 *
 * A zone-tree folder opens Add Zone only for a user who may write zones
 * (#5100); for a read-only user it just expands.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { DNSZone } from "@/lib/api";

const ZONES = [{ id: "z", name: "a.b.example.test" } as unknown as DNSZone];
const myPermissions = vi.fn();

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: { ...actual.authApi, myPermissions: () => myPermissions() },
    dnsApi: {
      ...actual.dnsApi,
      listZones: () => Promise.resolve(ZONES),
      listViews: () => Promise.resolve([]),
    },
  };
});

const { ZoneTreeRows } = await import("./DNSPage");

function signInAs(grants: string[][]) {
  myPermissions.mockResolvedValue({
    is_superadmin: false,
    grants: grants.map(([action, resource_type]) => ({
      action,
      resource_type,
      resource_id: null,
    })),
  });
}

async function openFolder() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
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
  await waitFor(() => expect(myPermissions).toHaveBeenCalled());
  await act(async () => {});
  fireEvent.click(await screen.findByRole("button", { name: "Expand test" }));
  fireEvent.click(screen.getByRole("button", { name: "Expand example.test" }));
  fireEvent.click(await screen.findByText("b.example.test"));
}

beforeEach(() => sessionStorage.clear());
afterEach(() => {
  cleanup();
  myPermissions.mockReset();
});

describe("zone tree folder (#5100)", () => {
  it("opens no Add Zone for a read-only user", async () => {
    signInAs([["read", "dns_zone"]]);
    await openFolder();
    expect(screen.queryByText("Add Zone")).toBeNull();
    expect(screen.queryByTitle(/Create zone/)).toBeNull();
  });

  it("opens Add Zone for a user who may write zones", async () => {
    signInAs([["write", "dns_zone"]]);
    await openFolder();
    expect((await screen.findAllByText("Add Zone")).length).toBeGreaterThan(0);
  });
});
