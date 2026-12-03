/**
 * @vitest-environment jsdom
 *
 * #5105 — the HA Hook Tuning box called Max Unacked Clients' default of 5
 * "Kea's documented" one; Kea documents 10. Only Max Response Delay and
 * Max Ack Delay match Kea; Heartbeat Delay and Max Unacked Clients are ours.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { DHCPServerGroup } from "@/lib/api";

let stored: unknown;
vi.mock("@/lib/api", () => ({
  dhcpApi: {
    createGroup: vi.fn(),
    updateGroup: vi.fn(),
    getGroup: () => Promise.resolve(stored),
  },
}));

const { CreateServerGroupModal } = await import("./CreateServerGroupModal");
afterEach(cleanup);

describe("HA Hook Tuning default wording (#5105)", () => {
  it("names Max Unacked Clients as SpatiumDDI's own default, not Kea's", async () => {
    const g = { id: "g", name: "ha", mode: "hot-standby" } as DHCPServerGroup;
    stored = g;
    render(
      <QueryClientProvider client={new QueryClient()}>
        <CreateServerGroupModal group={g} onClose={() => {}} />
      </QueryClientProvider>,
    );
    await screen.findByText("HA Hook Tuning");
    const text = (document.body.textContent ?? "").replace(/\s+/g, " ");
    expect(text).toContain(
      "The Max Response Delay and Max Ack Delay defaults are Kea's documented ones.",
    );
    expect(text).toContain("5 Max Unacked Clients (Kea documents 10)");
    expect(text).not.toMatch(/Max Unacked\s+Clients defaults are Kea/);
  });
});
