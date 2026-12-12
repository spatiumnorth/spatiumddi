/**
 * @vitest-environment jsdom
 *
 * The Delegation tab (#4736): a problem is named, a skipped or unchecked zone
 * never reads as healthy, and Check now stores and shows the new result.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { DelegationHealth, DNSServerGroup, DNSZone } from "@/lib/api";

let current: DelegationHealth;
let next: DelegationHealth | null = null;
const check = vi.fn(() => Promise.resolve(next as DelegationHealth));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dnsApi: {
      ...actual.dnsApi,
      getZoneDelegationHealth: () => Promise.resolve(current),
      checkZoneDelegationHealth: () => check(),
    },
  };
});
vi.mock("@/hooks/usePermissions", () => ({
  usePermissions: () => ({ can: () => true }),
}));

const { DelegationView } = await import("./DelegationView");

afterEach(cleanup);

function health(over: Partial<DelegationHealth>): DelegationHealth {
  return {
    zone_id: "z1",
    group_id: "g1",
    zone_name: "dev.example.test.",
    status: "healthy",
    summary: "Delegation matches.",
    source: "group",
    parent_name: "example.test.",
    findings: [],
    parent_ns: ["ns1.dev.example.test"],
    child_ns: ["ns1.dev.example.test"],
    checked_at: "2026-12-10T10:00:00Z",
    ...over,
  };
}

function show() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <DelegationView
        group={{ id: "g1" } as DNSServerGroup}
        zone={{ id: "z1" } as DNSZone}
      />
    </QueryClientProvider>,
  );
}

describe("DelegationView", () => {
  it("names each finding and the lame nameserver", async () => {
    current = health({
      status: "unhealthy",
      summary: "1 delegation problem.",
      findings: [
        {
          code: "lame",
          severity: "error",
          subject: "ns2.dev.example.test",
          message: "Lame delegation: ns2.dev.example.test did not answer.",
        },
      ],
    });
    show();
    expect(await screen.findByText("Unhealthy")).toBeTruthy();
    expect(
      screen.getByText(/ns2\.dev\.example\.test did not answer/),
    ).toBeTruthy();
  });

  it("does not call a skipped or never-checked zone healthy", async () => {
    current = health({
      status: "never_checked",
      summary: "Not checked yet.",
      checked_at: null,
      parent_ns: null,
      child_ns: null,
    });
    show();
    expect(await screen.findByText("Not checked")).toBeTruthy();
    expect(screen.queryByText("Healthy")).toBeNull();
  });

  it("Check now shows the stored result", async () => {
    current = health({ status: "never_checked", checked_at: null });
    next = health({ status: "warning", summary: "1 delegation problem." });
    show();
    await screen.findByText("Not checked");
    fireEvent.click(screen.getByRole("button", { name: /check now/i }));
    expect(await screen.findByText("Warning")).toBeTruthy();
    expect(check).toHaveBeenCalledTimes(1);
  });
});
