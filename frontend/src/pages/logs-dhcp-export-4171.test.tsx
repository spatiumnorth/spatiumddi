/**
 * @vitest-environment jsdom
 *
 * Logs → DHCP Activity: an Export control that sends the current filters to
 * the export endpoint (#4171), the way the DNS Queries tab does.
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
import { api, logsApi, type AgentLogSource } from "@/lib/api";
import { DHCPActivityTab } from "./LogsPage";

const sources: AgentLogSource[] = [
  {
    server_id: "k1",
    server_name: "kea1",
    server_kind: "dhcp",
    driver: "kea",
    host: "192.0.2.1",
    group_id: "g1",
    group_name: "Default",
  },
];

function renderTab() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <DHCPActivityTab sources={sources} />
    </QueryClientProvider>,
  );
}

beforeEach(() => {
  vi.spyOn(logsApi, "listAgentSources").mockResolvedValue(sources);
  vi.spyOn(logsApi, "dhcpActivity").mockResolvedValue({
    server_id: null,
    group_id: "g1",
    server_ids: ["k1"],
    events: [],
    truncated: false,
  });
  vi.spyOn(logsApi, "exportDhcpActivity").mockResolvedValue({
    filename: "x.csv",
    rows: 3,
    truncated: false,
    rowCap: 100000,
  });
  vi.spyOn(logsApi, "exportDnsQueries").mockResolvedValue({
    filename: "dns.csv",
    rows: 0,
    truncated: false,
    rowCap: 100000,
  });
});
afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("DHCP activity export (#4171)", () => {
  it("sends the current filters, and never the DNS export", async () => {
    renderTab();
    fireEvent.change(await screen.findByPlaceholderText("aa:bb:cc:dd:ee:ff"), {
      target: { value: "AA:BB:CC:00:00:01" },
    });
    fireEvent.change(screen.getByPlaceholderText("DHCP4_LEASE_ALLOC"), {
      target: { value: "dhcp4_packet_drop" },
    });
    await waitFor(() =>
      expect(
        (
          screen.getByRole("button", {
            name: /Export CSV/,
          }) as HTMLButtonElement
        ).disabled,
      ).toBe(false),
    );
    fireEvent.click(screen.getByRole("button", { name: /Export CSV/ }));
    await waitFor(() => expect(logsApi.exportDhcpActivity).toHaveBeenCalled());
    expect(logsApi.exportDhcpActivity).toHaveBeenCalledWith(
      expect.objectContaining({
        server_id: "k1",
        mac_address: "aa:bb:cc:00:00:01",
        code: "DHCP4_PACKET_DROP",
      }),
      "csv",
    );
    fireEvent.click(screen.getByRole("button", { name: /Export JSONL/ }));
    await waitFor(() =>
      expect(logsApi.exportDhcpActivity).toHaveBeenLastCalledWith(
        expect.anything(),
        "jsonl",
      ),
    );
    expect(logsApi.exportDnsQueries).not.toHaveBeenCalled();
  });

  it("says so when the export was capped", async () => {
    vi.mocked(logsApi.exportDhcpActivity).mockResolvedValue({
      filename: "x.csv",
      rows: 100000,
      truncated: true,
      rowCap: 100000,
    });
    renderTab();
    const btn = (await screen.findByRole("button", {
      name: /Export CSV/,
    })) as HTMLButtonElement;
    await waitFor(() => expect(btn.disabled).toBe(false));
    fireEvent.click(btn);
    const note = await screen.findByRole("status");
    expect(note.textContent).toContain("capped at 100,000");
  });
});

describe("logsApi.exportDhcpActivity", () => {
  it("GETs .../dhcp-activity/export.<format> with only the set filters", async () => {
    vi.mocked(logsApi.exportDhcpActivity).mockRestore();
    const get = vi.spyOn(api, "get").mockResolvedValue({
      data: "ts\n",
      headers: {
        "content-disposition": 'attachment; filename="dhcp-activity-k-1.csv"',
        "x-export-rows": "1",
        "x-export-truncated": "false",
        "x-export-row-cap": "100000",
      },
    } as never);
    URL.createObjectURL = vi.fn(() => "blob:x");
    URL.revokeObjectURL = vi.fn();
    const out = await logsApi.exportDhcpActivity(
      { server_id: "k1", severity: "WARN", q: null, code: "" },
      "csv",
    );
    expect(get).toHaveBeenCalledWith(
      "/logs/dhcp-activity/export.csv",
      expect.objectContaining({
        params: { server_id: "k1", severity: "WARN" },
        responseType: "blob",
      }),
    );
    expect(out).toEqual({
      filename: "dhcp-activity-k-1.csv",
      rows: 1,
      truncated: false,
      rowCap: 100000,
    });
  });
});
