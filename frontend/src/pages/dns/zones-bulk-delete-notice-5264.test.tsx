/**
 * @vitest-environment jsdom
 *
 * The server group's zones bulk delete notice (an approval policy queued the
 * deletes) is announced as a status, and a repeat delete drops the old one
 * while it runs so its outcome is announced again (#5264).
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { DNSServerGroup, DNSZone } from "@/lib/api";

const deleteZone = vi.fn();

const z = (id: string, name: string) =>
  ({
    id,
    name,
    zone_type: "primary",
    name_scope: "",
    ttl: 3600,
    tags: {},
  }) as unknown as DNSZone;

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dnsApi: {
      ...actual.dnsApi,
      listZones: () =>
        Promise.resolve([z("f1", "a.example.com"), z("f2", "b.example.com")]),
      listViews: () => Promise.resolve([]),
      deleteZone: (...a: unknown[]) => deleteZone(...a),
    },
  };
});

vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return {
    ...actual,
    usePermissions: () => ({
      can: () => true,
      hasAnyGrantFor: () => true,
      isSuperadmin: true,
      isLoading: false,
    }),
  };
});

const { ZonesTab } = await import("./DNSPage");
const group = { id: "g1", name: "edge" } as DNSServerGroup;

const queued = () => ({
  status: 202,
  data: { change_request_id: "cr1", status: "pending" },
});

async function deleteBoth() {
  fireEvent.click(screen.getAllByRole("checkbox")[0]);
  fireEvent.click(await screen.findByRole("button", { name: /^Delete 2$/ }));
  fireEvent.click(await screen.findByRole("button", { name: "Continue" }));
  fireEvent.click(await screen.findByLabelText(/I understand 2 zones/));
  fireEvent.click(screen.getByRole("button", { name: "Move to Trash" }));
}

beforeEach(() => sessionStorage.clear());
afterEach(() => {
  cleanup();
  deleteZone.mockReset();
});

describe("zones bulk delete notice (#5264)", () => {
  it("is a status holding its words, dropped while a repeat runs", async () => {
    deleteZone.mockResolvedValue(queued());
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <ZonesTab group={group} onSelectZone={() => {}} />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    await screen.findByText("a.example.com");
    await deleteBoth();
    const status = await screen.findByRole("status");
    expect(status.textContent).toContain("Submitted for approval");

    deleteZone.mockImplementation(() => new Promise(() => {}));
    await deleteBoth();
    await waitFor(() =>
      expect(screen.queryByText(/Submitted for approval/)).toBeNull(),
    );
  });
});
