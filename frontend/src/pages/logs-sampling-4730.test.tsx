/**
 * @vitest-environment jsdom
 *
 * Logs → DNS Queries marks a sampled log (#4730): the analytics strip says
 * "sampled 1 in N · exact counters", the list carries a notice, and each row
 * shows how many queries it stands for. An unsampled log shows none of it.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { dnsApi, logsApi, type AgentLogSource } from "@/lib/api";
import { DNSQueriesTab } from "./LogsPage";

const sources: AgentLogSource[] = [
  {
    server_id: "s1",
    server_name: "ns1",
    server_kind: "dns",
    driver: "bind9",
    host: "192.0.2.1",
    group_id: "g1",
    group_name: "Default",
  },
];

const row = (id: number, rate: number, weight: number) => ({
  id,
  ts: "2026-10-20T09:12:33.123Z",
  server_id: "s1",
  server_name: "ns1",
  client_ip: "192.0.2.5",
  client_port: 1000 + id,
  qname: `h${id}.example.test`,
  qclass: "IN",
  qtype: "A",
  flags: "+",
  view: null,
  rcode: null,
  answer_count: null,
  sample_rate: rate,
  sample_weight: weight,
  raw: "raw",
});

function setup(rate: number) {
  vi.spyOn(logsApi, "dnsQueries").mockResolvedValue({
    server_id: null,
    group_id: "g1",
    server_ids: ["s1"],
    events: [row(1, rate, rate), row(2, rate, 1)],
    truncated: false,
  } as never);
  vi.spyOn(logsApi, "dnsQueryAnalytics").mockResolvedValue({
    total_queries: 12345,
    top_qnames: [],
    top_clients: [],
    qtype_distribution: [],
    top_views: [],
    rcode_distribution: [],
    sampled: rate > 1,
    sample_rate: rate,
  } as never);
  vi.spyOn(dnsApi, "listViews").mockResolvedValue([] as never);
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <DNSQueriesTab sources={sources} />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

afterEach(() => {
  cleanup();
  vi.restoreAllMocks();
});

describe("sampled query log (#4730)", () => {
  beforeEach(() => undefined);

  it("says the log is sampled and shows each row's weight", async () => {
    setup(100);
    expect(await screen.findByText(/sampled 1 in 100/)).toBeTruthy();
    expect(await screen.findByText(/this log keeps one query in/)).toBeTruthy();
    expect(await screen.findByText("×100")).toBeTruthy();
    expect(screen.getByText("×1")).toBeTruthy();
    expect(screen.getByText(/12,345 queries in window/)).toBeTruthy();
  });

  it("shows no sampling marks on an unsampled log", async () => {
    setup(1);
    await screen.findByText("h1.example.test");
    expect(screen.queryByText(/sampled 1 in/)).toBeNull();
    expect(screen.queryByText(/this log keeps one query in/)).toBeNull();
    expect(screen.queryByText("×1")).toBeNull();
  });
});
