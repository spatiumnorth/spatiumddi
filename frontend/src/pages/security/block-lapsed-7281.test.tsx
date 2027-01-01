/**
 * @vitest-environment jsdom
 *
 * New Devices "Block" says when an earlier block that was switched off or had
 * ended is in force again (#7281).
 */

import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const mods = { off: new Set<string>() };
const block = vi.fn();

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({
    modules: [],
    ready: true,
    isLoading: false,
    isError: false,
    refetch: () => {},
    enabled: (id: string) => !mods.off.has(id),
  }),
}));

vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return { ...actual, usePermissions: () => ({ can: () => true }) };
});

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const row = {
    id: "s1",
    ip_address_id: "a1",
    ip_address: "10.0.0.5",
    subnet_id: null,
    subnet_name: null,
    mac_address: "aa:bb:cc:dd:ee:ff",
    oui_vendor: null,
    classification: "new",
    source: "dhcp",
    is_randomized: false,
    first_seen: "2026-01-01T00:00:00Z",
    last_seen: "2026-01-01T00:00:00Z",
    acknowledged_at: null,
  };
  return {
    ...actual,
    ipamApi: { ...actual.ipamApi, listSubnets: async () => [] },
    newDeviceApi: {
      ...actual.newDeviceApi,
      summary: async () => ({
        new_count: 1,
        new_randomized_count: 0,
        new_last_24h: 1,
        acknowledged_count: 0,
        known_count: 0,
        allowlist_count: 0,
      }),
      listSightings: async () => ({
        items: [row],
        total: 1,
        page: 1,
        page_size: 50,
      }),
      block: (...a: unknown[]) => {
        block(...a);
        return Promise.resolve({
          mac_address: "aa:bb:cc:dd:ee:ff",
          blocked_group_ids: ["g1"],
          already_blocked_group_ids: [],
          reactivated_group_ids: ["g1"],
          upstream_block_created: false,
          upstream_change_request_id: null,
        });
      },
    },
  };
});

const { NewDevicesPage } = await import("./NewDevicesPage");

async function open() {
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter>
        <NewDevicesPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  await screen.findByText("10.0.0.5");
  const boxes = screen.getAllByRole("checkbox");
  fireEvent.click(boxes[boxes.length - 1]);
  await screen.findByText("1 selected");
}

beforeEach(() => {
  mods.off = new Set();
  block.mockReset();
});
afterEach(cleanup);

describe("New Devices block of a lapsed block (#7281)", () => {
  it("says the earlier block is in force again", async () => {
    await open();
    fireEvent.click(screen.getByRole("button", { name: /^Block$/ }));
    const buttons = screen.getAllByRole("button", { name: /^Block$/ });
    fireEvent.click(buttons[buttons.length - 1]);
    expect(
      await screen.findByText(
        /1 earlier block\(s\) that were switched off or had ended are in force again/,
      ),
    ).toBeTruthy();
  });
});
