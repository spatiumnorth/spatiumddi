/**
 * @vitest-environment jsdom
 *
 * A phpIPAM import's keys collapse into the "Imported from …" chip in the
 * subnet header as NetBox's do, and its × removes only them (#6432).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { Subnet } from "@/lib/api";

const custom_fields = {
  phpipam_id: 11,
  phpipam_is_pool: true,
  phpipam_is_full: true,
  phpipam_owner: "a field of the operator's own",
};
const subnet = {
  id: "sub-1",
  space_id: "sp-1",
  block_id: "blk-1",
  network: "10.85.20.0/24",
  name: "lab",
  total_ips: 254,
  allocated_ips: 0,
  utilization_percent: 0,
  custom_fields,
} as unknown as Subnet;
const updateSubnet = vi.fn(() => Promise.resolve(subnet));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const answers: Record<string, () => unknown> = {
    listAddresses: () => Promise.resolve([]),
    getSubnet: () => Promise.resolve(subnet),
  };
  const pending = () => new Promise(() => {});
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
                : method === "updateSubnet"
                  ? updateSubnet
                  : (answers[method] ?? pending),
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return {
    ...actual,
    usePermissions: () => ({
      can: () => true,
      isSuperadmin: true,
      isLoading: false,
    }),
  };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({
    modules: [],
    ready: true,
    enabled: () => true,
  }),
}));

const { SubnetDetail } = await import("./IPAMPage");

afterEach(cleanup);

describe("phpIPAM import provenance in the subnet header (#6432)", () => {
  it("shows one chip, no raw keys, and × removes only the import's", async () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter>
          <SubnetDetail subnet={subnet} onSubnetEdited={() => {}} />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    expect(await screen.findByText("Imported from phpIPAM")).toBeTruthy();
    expect(screen.queryByText("phpipam_id")).toBeNull();
    expect(screen.queryByText("phpipam_is_pool")).toBeNull();
    expect(screen.queryByText("phpipam_is_full")).toBeNull();
    // Not a key the import's header collapses: still drawn as a field.
    expect(screen.getByText("phpipam_owner")).toBeTruthy();

    fireEvent.click(screen.getByLabelText(/Remove import metadata/));
    fireEvent.click(await screen.findByRole("button", { name: "Remove" }));
    await waitFor(() => expect(updateSubnet).toHaveBeenCalled());
    expect(updateSubnet).toHaveBeenCalledWith("sub-1", {
      custom_fields: { phpipam_owner: custom_fields.phpipam_owner },
    });
  });
});
