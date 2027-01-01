/**
 * @vitest-environment jsdom
 *
 * A suggestion put away can be found again on the block's page (#6636). The
 * server leaves snoozed ones out unless they are asked for.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { AggregationCandidatesBadge } from "./AggregationSuggestions";

let until: string | null = null;

vi.mock("@/lib/api", () => ({
  ipamApi: {
    blockAggregationSuggestions: vi.fn(
      async (_id: string, params?: { include_snoozed?: boolean }) =>
        until !== null && !params?.include_snoozed
          ? []
          : [
              {
                supernet: "10.0.0.0/23",
                prefix_len: 23,
                total_size: 512,
                subnet_ids: ["a", "b"],
                subnet_networks: ["10.0.0.0/24", "10.0.1.0/24"],
                candidate_key: "k",
                snoozed_until: until,
              },
            ],
    ),
    snoozeAggregationCandidate: vi.fn(async () => {
      until = "2030-01-01T00:00:00Z";
    }),
    dismissAggregationCandidate: vi.fn(async () => {
      until = "permanent";
    }),
    clearAggregationSnooze: vi.fn(async () => {
      until = null;
    }),
  },
}));
vi.mock("@/hooks/usePermissions", () => ({
  usePermissions: () => ({ can: () => true }),
  permissionGate: () => ({}),
}));

afterEach(() => {
  cleanup();
  sessionStorage.clear();
  until = null;
});

const mount = () =>
  render(
    <QueryClientProvider client={new QueryClient()}>
      <main>
        <AggregationCandidatesBadge blockId="blk" />
      </main>
    </QueryClientProvider>,
  );

describe("aggregation suggestion put away (#6636)", () => {
  it.each(["Don't suggest again", "Snooze 30 days"])(
    "can be found and re-enabled after %s",
    async (press) => {
      mount();
      await userEvent.click(
        await screen.findByRole("button", { name: "1 aggregation suggestion" }),
      );
      await userEvent.click(screen.getByRole("button", { name: press }));
      await screen.findByRole("button", { name: "1 snoozed" });
      expect(screen.queryByText("10.0.0.0/23")).toBeNull();

      // The page opened again.
      cleanup();
      sessionStorage.clear();
      mount();
      await userEvent.click(
        await screen.findByRole("button", { name: "1 snoozed" }),
      );
      await userEvent.click(
        screen.getByRole("button", { name: "Show 1 snoozed" }),
      );
      expect(screen.getByText("10.0.0.0/23")).toBeTruthy();
      await userEvent.click(screen.getByRole("button", { name: "Re-enable" }));
      await screen.findByRole("button", { name: "1 aggregation suggestion" });
    },
  );
});
