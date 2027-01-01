/**
 * @vitest-environment jsdom
 *
 * DNS threat analytics gives an all-clear only as far as the queries were
 * scored (#7104). An hour that nobody scored has no row, so with the scoring
 * at a standstill the numbers stay those of the hours before, and the tab and
 * the Security card showed them in green.
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const HOUR = 3_600_000;
const hourStart = (hoursAgo: number) =>
  new Date((Math.floor(Date.now() / HOUR) - hoursAgo) * HOUR).toISOString();
// As the Window column of the tab shows it: in the reader's own zone.
const shown = (iso: string) => new Date(iso).toLocaleString();

const answer = vi.hoisted(() => ({
  summary: {} as Record<string, unknown>,
  windows: [] as Record<string, unknown>[],
}));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      me: async () => ({ is_superadmin: true }),
      myPermissions: async () => ({ is_superadmin: true, grants: [] }),
    },
    dnsThreatApi: {
      ...actual.dnsThreatApi,
      summary: async () => answer.summary,
      listWindows: async () => answer.windows,
      listMutes: async () => [],
      rpzSummary: async () => ({ has_data: false }),
      rpzClients: async () => [],
      rpzHits: async () => [],
    },
  };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

import { DNSThreatCard } from "./DashboardPage";
import { DNSThreatTab } from "./logs/DNSThreatTab";

const quiet = {
  windows_scored: 1,
  clients_seen: 1,
  suspicious_clients: 0,
  peak_score: 0,
  worst_client_ip: null,
  worst_client_score: null,
  worst_client_parent: null,
  since: hourStart(24),
  has_data: true,
};
const nothing = {
  ...quiet,
  windows_scored: 0,
  clients_seen: 0,
  has_data: false,
};
const stopped = { scored_until: hourStart(8), up_to_date: false };
const running = { scored_until: hourStart(0), up_to_date: true };

const tunnel = {
  id: "w1",
  client_ip: "192.0.2.99",
  window_start: hourStart(8),
  window_end: hourStart(7),
  query_count: 100,
  distinct_qnames: 90,
  distinct_parents: 1,
  top_parent: "evil.example",
  top_parent_subdomains: 90,
  max_label_length: 50,
  mean_label_entropy: 4,
  payload_qtype_count: 1,
  tunnel_score: 73,
  tunnel_signals: [],
  beacon_score: 0,
  beacon_candidates: [],
  beacon_detail: "",
  dga_score: 0,
  dga_candidates: [],
  dga_signals: [],
  dga_detail: "",
  allowlisted: false,
  server_count: 1,
  muted: false,
  mute_reason: null,
  mute_until: null,
};

function show(what: React.ReactElement) {
  return render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter>{what}</MemoryRouter>
    </QueryClientProvider>,
  ).container;
}

/** The tab once both of its answers are drawn. */
async function tab(summary: object, windows: object[] = []) {
  answer.summary = summary as Record<string, unknown>;
  answer.windows = windows as Record<string, unknown>[];
  const page = show(<DNSThreatTab />);
  await screen.findByText(/client(s)? scored|No windows scored/);
  if (windows.length > 0) await screen.findByText("192.0.2.99");
  else await screen.findByRole("heading", { level: 3 });
  return page;
}
const shields = (page: HTMLElement) =>
  page.querySelectorAll("svg.lucide-shield-check").length;

beforeEach(() => sessionStorage.clear());
afterEach(cleanup);

describe("DNS Threat tab: until when it was scored (#7104)", () => {
  it("gives no all-clear when the newest score is hours old", async () => {
    const page = await tab({ ...quiet, ...stopped });
    expect(page.textContent).not.toContain("Nothing scoring above");
    expect(shields(page)).toBe(0);
    expect(screen.getByRole("heading", { level: 3 }).textContent).toContain(
      shown(stopped.scored_until),
    );
    expect(page.textContent).toContain("not the same as an all-clear");
  });

  it("says so above the clients it lists", async () => {
    const page = await tab({ ...quiet, ...stopped }, [tunnel]);
    expect(shields(page)).toBe(0);
    const note = screen.getByRole("note");
    expect(note.textContent).toContain(shown(stopped.scored_until));
    expect(
      note.compareDocumentPosition(screen.getByRole("table")) &
        Node.DOCUMENT_POSITION_FOLLOWING,
    ).toBeTruthy();
  });

  it("names the newest score when the chosen window has none", async () => {
    const page = await tab({ ...nothing, ...stopped });
    expect(page.textContent).toContain(shown(stopped.scored_until));
    expect(page.textContent).not.toMatch(/yet/);
    expect(shields(page)).toBe(0);
  });

  it("keeps the all-clear while the scoring runs, with the newest hour", async () => {
    const page = await tab({ ...quiet, ...running });
    expect(page.textContent).toContain("Nothing scoring above the threshold");
    expect(shields(page)).toBe(2);
    expect(page.textContent).toContain(shown(running.scored_until));
    expect(screen.queryByRole("note")).toBeNull();
  });

  it("still says when nothing was ever scored", async () => {
    const page = await tab({
      ...nothing,
      scored_until: null,
      up_to_date: false,
    });
    expect(page.textContent).toContain("No data to score yet");
    expect(page.textContent).not.toContain("Invalid Date");
  });

  it("reads a server that does not say it as before", async () => {
    // During an upgrade the new console can still meet an old API.
    const page = await tab(quiet);
    expect(page.textContent).toContain("Nothing scoring above the threshold");
    expect(page.textContent).not.toContain("Invalid Date");
  });
});

describe("DNS tunneling card: until when it was scored (#7104)", () => {
  async function card(summary: object) {
    answer.summary = summary as Record<string, unknown>;
    const page = show(<DNSThreatCard />);
    await screen.findByText(/suspicious of/);
    return page;
  }

  it("shows no green zero when the newest score is hours old", async () => {
    const page = await card({ ...quiet, ...stopped });
    expect(page.querySelector('[class*="emerald"]')).toBeNull();
    expect(page.textContent).toContain(shown(stopped.scored_until));
    expect(page.textContent).toMatch(/not an all-clear/);
  });

  it("keeps a finding red and says it as well", async () => {
    const page = await card({
      ...quiet,
      ...stopped,
      suspicious_clients: 1,
      worst_client_ip: "192.0.2.99",
      worst_client_score: 73,
      worst_client_parent: "evil.example",
    });
    expect(page.querySelector('[class*="rose"]')?.textContent).toBe("1");
    expect(page.textContent).toContain(shown(stopped.scored_until));
  });

  it("stays green while the scoring runs", async () => {
    const page = await card({ ...quiet, ...running });
    expect(page.querySelector('[class*="emerald"]')?.textContent).toBe("0");
    expect(page.textContent).not.toMatch(/all-clear/);
  });
});
