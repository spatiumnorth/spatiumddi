/**
 * @vitest-environment jsdom
 */
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, describe, expect, it, vi } from "vitest";

import { DanglingRecordsPage } from "@/pages/dns/DanglingRecordsPage";
import { dnsApi } from "@/lib/api";

const denied = new Set<string>();

vi.mock("@/hooks/usePermissions", async (orig) => {
  const mod = await orig<typeof import("@/hooks/usePermissions")>();
  return {
    ...mod,
    usePermissions: () => ({
      can: (_action: string, resource: string) => !denied.has(resource),
    }),
  };
});

vi.mock("@/lib/api", async (orig) => {
  const mod = await orig<typeof import("@/lib/api")>();
  return {
    ...mod,
    dnsApi: {
      ...mod.dnsApi,
      getDanglingRecords: vi.fn(),
      bulkDeleteRecords: vi.fn(),
    },
  };
});

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <DanglingRecordsPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

afterEach(() => {
  cleanup();
  denied.clear();
});

describe("DanglingRecordsPage (#4723)", () => {
  it("lists flagged records with the reason and the view", async () => {
    vi.mocked(dnsApi.getDanglingRecords).mockResolvedValue({
      generated_at: "2026-01-01T00:00:00Z",
      stale_days: 90,
      include_never_seen: false,
      counts: { no_subnet: 0, unallocated: 0, decommissioned: 1, dead: 0 },
      total: 1,
      page: 1,
      page_size: 100,
      items: [
        {
          record_id: "r1",
          group_id: "g",
          zone_id: "z",
          zone_name: "corp.example.",
          view_id: "v",
          view_name: "internal",
          name: "old",
          fqdn: "old.corp.example.",
          record_type: "A",
          value: "10.0.0.5",
          reason: "decommissioned",
          ip_address_id: "i",
          subnet_id: "s",
          subnet: "10.0.0.0/24",
          ip_status: "deprecated",
          decom_date: null,
          last_seen_at: null,
          days_stale: null,
        },
      ],
    });
    renderPage();
    expect(await screen.findByText("old.corp.example.")).toBeTruthy();
    expect(screen.getByText("(internal)")).toBeTruthy();
    expect(screen.getByText("Marked deprecated")).toBeTruthy();
  });

  it("does not word blanked IPAM detail as fact without IPAM read", async () => {
    denied.add("ip_address");
    denied.add("subnet");
    const blank = {
      group_id: "g",
      zone_id: "z",
      zone_name: "corp.example.",
      view_id: null,
      view_name: null,
      record_type: "A",
      ip_address_id: null,
      subnet_id: null,
      subnet: null,
      ip_status: null,
      decom_date: null,
      last_seen_at: null,
      days_stale: null,
    };
    const reasons = ["decommissioned", "dead", "unallocated"] as const;
    vi.mocked(dnsApi.getDanglingRecords).mockResolvedValue({
      generated_at: "2026-01-01T00:00:00Z",
      stale_days: 90,
      include_never_seen: false,
      counts: { no_subnet: 0, unallocated: 1, decommissioned: 1, dead: 1 },
      total: 3,
      page: 1,
      page_size: 100,
      items: reasons.map((reason, i) => ({
        ...blank,
        record_id: reason,
        name: reason,
        fqdn: `${reason}.corp.example.`,
        value: `10.0.0.${i}`,
        reason,
      })),
    });
    renderPage();
    expect(
      await screen.findByText("decommissioned.corp.example."),
    ).toBeTruthy();
    expect(screen.queryByText(/Marked null/)).toBeNull();
    expect(screen.queryByText(/Never seen on the wire/)).toBeNull();
    expect(screen.queryByText(/No IPAM row/)).toBeNull();
  });

  it("previews the selection and deletes through the zone's bulk-delete", async () => {
    vi.mocked(dnsApi.getDanglingRecords).mockResolvedValue({
      generated_at: "2026-01-01T00:00:00Z",
      stale_days: 90,
      include_never_seen: false,
      counts: { no_subnet: 1, unallocated: 0, decommissioned: 0, dead: 0 },
      total: 1,
      page: 1,
      page_size: 100,
      items: [
        {
          record_id: "r1",
          group_id: "g1",
          zone_id: "z1",
          zone_name: "corp.example.",
          view_id: null,
          view_name: null,
          name: "old",
          fqdn: "old.corp.example.",
          record_type: "A",
          value: "10.9.9.9",
          reason: "no_subnet",
          ip_address_id: null,
          subnet_id: null,
          subnet: null,
          ip_status: null,
          decom_date: null,
          last_seen_at: null,
          days_stale: null,
        },
      ],
    });
    vi.mocked(dnsApi.bulkDeleteRecords).mockResolvedValue({
      deleted: 1,
      skipped: [],
      deletion_batch_id: "b",
    });
    renderPage();
    const link = await screen.findByRole("link", { name: "corp.example." });
    expect(link.getAttribute("href")).toBe("/dns?group=g1&zone=z1");
    fireEvent.click(screen.getByLabelText("Select old.corp.example. 10.9.9.9"));
    fireEvent.click(screen.getByText(/Delete selected \(1\)/));
    fireEvent.click(await screen.findByText("Move to Trash"));
    await waitFor(() =>
      expect(dnsApi.bulkDeleteRecords).toHaveBeenCalledWith("g1", "z1", ["r1"]),
    );
  });
});
