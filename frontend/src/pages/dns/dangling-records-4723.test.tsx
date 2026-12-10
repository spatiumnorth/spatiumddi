/**
 * @vitest-environment jsdom
 */
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, describe, expect, it, vi } from "vitest";

import { DanglingRecordsPage } from "@/pages/dns/DanglingRecordsPage";
import { dnsApi } from "@/lib/api";

vi.mock("@/lib/api", async (orig) => {
  const mod = await orig<typeof import("@/lib/api")>();
  return { ...mod, dnsApi: { ...mod.dnsApi, getDanglingRecords: vi.fn() } };
});

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <DanglingRecordsPage />
    </QueryClientProvider>,
  );
}

afterEach(cleanup);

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
});
