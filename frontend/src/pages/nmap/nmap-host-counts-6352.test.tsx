/**
 * @vitest-environment jsdom
 *
 * The counter strip shows nmap's own counts, not the length of the list of
 * hosts that answered, and claims no more than a scan knows (#6352).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: async () => ({ is_superadmin: true, grants: [] }),
    },
  };
});

import type { NmapScanRead, NmapSummary } from "@/lib/api";
import { NmapResultPanel } from "./NmapResultPanel";

type Counts = NmapSummary["host_counts"];

function panelText(
  answered: number,
  counts: Counts,
  extra: Partial<NmapScanRead> = {},
): string {
  const hosts = Array.from({ length: answered }, (_, i) => ({
    address: `10.0.0.${i + 1}`,
    hostname: null,
    host_state: "up",
    ports: [],
    os: null,
  }));
  const scan = {
    id: "s1",
    target_ip: "10.0.0.0/24",
    status: "completed",
    command_line: "nmap -sn -T4 10.0.0.0/24",
    duration_seconds: 2,
    summary: {
      host_state: "up",
      ports: [],
      os: null,
      hosts,
      ...(counts === undefined ? {} : { host_counts: counts }),
    },
    ...extra,
  } as unknown as NmapScanRead;
  render(
    <QueryClientProvider client={new QueryClient()}>
      <NmapResultPanel scan={scan} />
    </QueryClientProvider>,
  );
  return document.body.textContent ?? "";
}
afterEach(cleanup);

describe("NmapResultPanel host counts (#6352)", () => {
  it("shows nmap's counts for a completed sweep", () => {
    const text = panelText(3, { up: 3, down: 251, total: 254 });
    expect(text).toContain("Hosts probed: 254");
    expect(text).toContain("Alive: 3");
    expect(text).toContain("Down: 251");
    expect(text).not.toContain("did not complete");
  });

  it("does not claim the target was probed when the scan stopped", () => {
    const text = panelText(
      2,
      { up: 2, down: 62, total: 64 },
      { status: "failed" },
    );
    expect(text).not.toContain("Hosts probed");
    expect(text).toContain("Addresses covered: 64");
    expect(text).toContain("did not complete");
  });

  it("says the number probed is unknown for a killed scan", () => {
    const text = panelText(0, null, { status: "cancelled" });
    expect(text).not.toContain("Hosts probed");
    expect(text).not.toContain("Down:");
    expect(text).not.toContain("Alive:");
    expect(text).toContain("how many addresses were probed is not known");
    expect(text).not.toContain("No alive hosts");
  });

  it("shows only who answered for a scan stored without counts", () => {
    const text = panelText(3, undefined);
    expect(text).not.toContain("Hosts probed");
    expect(text).not.toContain("Down:");
    expect(text).toContain("Alive: 3");
    expect(text).toContain("only the hosts that answered are known");
  });

  it("does not call unprobed addresses down or absent", () => {
    const text = panelText(
      0,
      { up: 0, down: 0, total: 8 },
      { command_line: "nmap -sL 10.0.0.0/29" },
    );
    expect(text).toContain("without probing them");
    expect(text).not.toContain("No alive hosts");
  });

  it("says --open leaves hosts off the list", () => {
    const text = panelText(
      1,
      { up: 4, down: 12, total: 16 },
      { command_line: "nmap -p 80 --open 10.0.0.0/28" },
    );
    expect(text).toContain("Alive: 4");
    expect(text).toContain("up but not listed: 3");
  });

  it("warns that -Pn counts hosts that never answered", () => {
    const text = panelText(
      8,
      { up: 8, down: 0, total: 8 },
      { command_line: "nmap -Pn -p 80 10.0.0.0/29" },
    );
    expect(text).toContain("without having answered");
  });

  it("says when nmap scanned nothing at all", () => {
    const text = panelText(0, { up: 0, down: 0, total: 0 });
    expect(text).toContain("nmap scanned no addresses");
  });
});
