/**
 * @vitest-environment jsdom
 *
 * A reserved or unlimited Windows lease shows no renewals, so an address
 * nothing else saw reads "unknown": no age, and not "never seen" (#6155).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { IPAddress } from "@/lib/api";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const pending = () => new Promise(() => {});
  const stubs = Object.fromEntries(
    Object.entries(actual)
      .filter(([name, v]) => name.endsWith("Api") && typeof v === "object")
      .map(([name]) => [name, new Proxy({}, { get: () => pending })]),
  );
  return { ...actual, ...stubs };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({
    modules: [],
    ready: true,
    isLoading: false,
    isError: false,
    refetch: () => {},
    enabled: () => true,
  }),
}));

const { SeenDot } = await import("./SeenDot");
const { IPDetailModal } = await import("./IPDetailModal");

afterEach(cleanup);

const WHY = "Windows does not report renewals for reservations";
const STAMP = "2026-01-02T03:04:05Z";

const address = {
  id: "a1",
  subnet_id: "s1",
  address: "10.0.0.5",
  status: "static_dhcp",
  hostname: "printer",
  fqdn: null,
  description: "",
  mac_address: "aa:bb:cc:dd:ee:ff",
  last_seen_at: STAMP,
  last_seen_method: "dhcp",
  seen_unknown_reason: WHY,
  tags: {},
  custom_fields: {},
} as unknown as IPAddress;

describe("unknown presence (#6155)", () => {
  it("labels the dot unknown, with the reason, whatever the stamp says", () => {
    for (const lastSeenAt of [STAMP, new Date().toISOString(), null]) {
      render(<SeenDot lastSeenAt={lastSeenAt} unknownReason={WHY} withLabel />);
      expect(screen.getByText("unknown")).toBeTruthy();
      expect(screen.getAllByTitle(`Unknown — ${WHY}`).length).toBeGreaterThan(
        0,
      );
      cleanup();
    }
  });

  it("says why in the address details instead of a last-seen time", () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter>
          <IPDetailModal
            address={address}
            canEdit={false}
            onClose={() => {}}
            onEdit={() => {}}
            onScan={() => {}}
          />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(screen.getByText(WHY)).toBeTruthy();
    expect(screen.getByText("Unknown")).toBeTruthy();
    expect(screen.queryByText("via dhcp")).toBeNull();
  });
});
