/**
 * @vitest-environment jsdom
 *
 * #6991: an address that was on the firewall before its block stays there when
 * the block is lifted. The dialog says so, with the name of the target.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return { ...actual, usePermissions: () => ({ can: () => true }) };
});

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const target = (target_id: string, name: string) => ({
    target_kind: "opnsense",
    target_id,
    name,
    block_sync_enabled: true,
    write_credentials_present: true,
  });
  const push = (target_id: string, there_before: boolean) => ({
    target_kind: "opnsense",
    target_id,
    push_status: "pushed",
    last_pushed_at: "2026-01-01T00:00:00Z",
    last_error: null,
    there_before,
  });
  const block = (id: string, value: string, there_before: boolean) => ({
    id,
    kind: "ip",
    value,
    reason: "",
    description: "",
    source: "manual",
    source_ref: null,
    enabled: true,
    expires_at: null,
    created_at: "2026-01-01T00:00:00Z",
    modified_at: "2026-01-01T00:00:00Z",
    pushes: [push("t1", there_before), push("t2", false)],
  });
  return {
    ...actual,
    blockSyncApi: {
      ...actual.blockSyncApi,
      listTargets: async () => [target("t1", "edge-1"), target("t2", "edge-2")],
      listBlocks: async () => [
        block("b1", "192.0.2.66", true),
        block("b2", "192.0.2.68", false),
      ],
    },
  };
});

const { BlockSyncPage } = await import("./BlockSyncPage");

afterEach(cleanup);

async function lift(row: number) {
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter>
        <BlockSyncPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  fireEvent.click(
    (await screen.findAllByRole("button", { name: "Lift" }))[row],
  );
  return (await screen.findByRole("dialog")).textContent;
}

describe("Lift block with an older entry on the firewall (#6991)", () => {
  it("names the target where the address stays blocked", async () => {
    const said = await lift(0);
    expect(said).toMatch(/stays blocked on edge-1\b/);
    expect(said).not.toMatch(/edge-2/);
  });

  it("says nothing of it when Block Sync put the address there", async () => {
    expect(await lift(1)).not.toMatch(/stays blocked/);
  });
});
