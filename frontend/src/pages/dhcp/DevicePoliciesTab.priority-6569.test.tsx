/**
 * @vitest-environment jsdom
 *
 * The policy list shows each policy's priority, in the API's order, which is
 * the order that decides between two policies (#6569).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const row = (id: string, name: string, priority: number) => ({
  id,
  group_id: "g1",
  name,
  description: "",
  enabled: true,
  class_name: `spatium-device-${name}`,
  device_classes: [],
  options: {},
  lease_time: null,
  match_override: null,
  include_ambiguous: false,
  priority,
  created_at: "",
  modified_at: "",
});

vi.mock("@/lib/api", () => ({
  authApi: {
    myPermissions: () => Promise.resolve({ is_superadmin: true, grants: [] }),
  },
  dhcpApi: {
    listDevicePolicies: () =>
      Promise.resolve([row("p2", "badge", 0), row("p1", "alt", 200)]),
  },
}));

import { DevicePoliciesTab } from "./DevicePoliciesTab";

afterEach(cleanup);

describe("DevicePoliciesTab priority column (#6569)", () => {
  it("shows each priority, in the order the API lists them", async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <DevicePoliciesTab groupId="g1" />
      </QueryClientProvider>,
    );
    await screen.findByText("badge");
    const [head, ...rows] = screen.getAllByRole("row");
    const at = within(head)
      .getAllByRole("columnheader")
      .findIndex((h) => h.textContent === "Priority");
    expect(at).toBeGreaterThanOrEqual(0);
    expect(
      rows.map((r) => within(r).getAllByRole("cell")[at].textContent),
    ).toEqual(["0", "200"]);
  });
});
