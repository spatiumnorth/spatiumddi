/**
 * @vitest-environment jsdom
 *
 * A zone whose records are not kept here does not offer to schedule a record
 * change: the server refuses it, and used to do so only after the form was
 * filled in (#6558).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, fireEvent } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

import type { DNSServerGroup, DNSZone } from "@/lib/api";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const stubs = Object.fromEntries(
    Object.entries(actual)
      .filter(([name, v]) => name.endsWith("Api") && typeof v === "object")
      .map(([name]) => [
        name,
        new Proxy(
          {},
          {
            get: (_t, method) =>
              typeof method === "symbol"
                ? undefined
                : () =>
                    method === "myPermissions"
                      ? Promise.resolve({ is_superadmin: true, grants: [] })
                      : method === "listScheduledChanges"
                        ? Promise.resolve({ items: [], total: 0 })
                        : new Promise(() => {}),
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

const { ZoneDetailView } = await import("./DNSPage");

afterEach(cleanup);

async function scheduleButton(zone: Partial<DNSZone>) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <ZoneDetailView
          group={{ id: "grp-1", name: "g" } as DNSServerGroup}
          zone={
            {
              id: "zone-1",
              group_id: "grp-1",
              name: "sheet.test.",
              zone_type: "primary",
              kind: "forward",
              forwarders: [],
              masters: [],
              tailscale_tenant_id: null,
              ...zone,
            } as DNSZone
          }
          onDeleted={() => {}}
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  // #5954 — a zone with a tab strip keeps the panel on its own tab.
  const tab = screen.queryByRole("tab", { name: /^Scheduled/ });
  if (tab) fireEvent.click(tab);
  await screen.findByText(/No changes scheduled\./);
  const button = await screen.findByRole("button", { name: "Schedule change" });
  await vi.waitFor(() =>
    expect(button.title).not.toMatch(/permission|Checking/i),
  );
  return button as HTMLButtonElement;
}

describe("Schedule change (#6558)", () => {
  it.each([
    ["a forward zone", { zone_type: "forward" }, /forwarders/],
    ["a secondary zone", { zone_type: "secondary" }, /masters/],
    ["a stub zone", { zone_type: "stub" }, /masters/],
    ["a Tailscale zone", { tailscale_tenant_id: "t1" }, /Tailscale/],
    ["a NetBird zone", { netbird_instance_id: "n1" }, /NetBird/],
  ] as const)("is disabled with the reason on %s", async (_n, zone, why) => {
    const button = await scheduleButton(zone);
    expect(button.disabled).toBe(true);
    expect(button.title).toMatch(why);
    // The empty panel says why, not how to schedule one.
    expect(screen.queryByText(/Use a record's menu/)).toBeNull();
  });

  it("is offered on a primary zone", async () => {
    const button = await scheduleButton({});
    expect(button.disabled).toBe(false);
    screen.getByText(/Use a record's menu/);
  });
});
