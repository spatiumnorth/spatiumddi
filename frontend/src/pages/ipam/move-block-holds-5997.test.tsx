/**
 * @vitest-environment jsdom
 *
 * The block move preview counts the subnet holds that move with it (#5997).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

import { MoveBlockModal } from "./MoveBlockModal";

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    ipamApi: {
      listSpaces: () =>
        Promise.resolve([
          { id: "sp1", name: "spaceOne" },
          { id: "sp2", name: "spaceTwo" },
        ]),
      listBlocks: () => Promise.resolve([]),
      moveBlockPreview: () =>
        Promise.resolve({
          block_id: "b1",
          block_network: "10.0.0.0/16",
          source_space_id: "sp1",
          target_space_id: "sp2",
          target_parent_id: null,
          descendant_blocks_count: 0,
          descendant_subnets_count: 0,
          descendant_ip_addresses_total: 0,
          active_holds_count: 2,
          reparent_chain_block_ids: [],
          integration_blockers: [],
          warnings: [],
        }),
    },
  };
});

vi.mock("@/components/ipam/space-label", () => ({
  spaceOptionLabel: (s: { name: string }) => s.name,
  useTenantNames: () => new Map(),
}));

afterEach(cleanup);

describe("Move block preview", () => {
  it("counts the active holds that move with the block (#5997)", async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <MoveBlockModal
          block={{ id: "b1", space_id: "sp1", network: "10.0.0.0/16" } as never}
          onClose={() => {}}
          onCommitted={() => {}}
        />
      </QueryClientProvider>,
    );
    const dialog = screen.getByRole("dialog");
    await within(dialog).findByRole("option", { name: "spaceTwo" });
    fireEvent.change(within(dialog).getByRole("combobox"), {
      target: { value: "sp2" },
    });
    fireEvent.click(within(dialog).getByText("Preview move"));
    expect(
      await within(dialog).findByText(/2 active subnet holds move with it\./),
    ).toBeTruthy();
  });
});
