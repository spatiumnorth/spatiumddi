/**
 * @vitest-environment jsdom
 *
 * #7557: a delete that answers 404 means the row on screen is out of date, so
 * the list is read again behind the dialog.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const listStatics = vi.fn();
const deleteStatic = vi.fn();
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dhcpApi: {
      ...actual.dhcpApi,
      listScopesByGroup: () =>
        Promise.resolve([
          { id: "sc1", name: "lan", subnet_id: "sn1", address_family: "ipv4" },
        ]),
      listStatics: (...args: unknown[]) => listStatics(...args),
      listPools: () => Promise.resolve([]),
      deleteStatic: (...args: unknown[]) => deleteStatic(...args),
      previewDeleteStatic: () =>
        Promise.resolve({ alias_count: 0, aliases: [] }),
    },
  };
});
vi.mock("@/hooks/usePermissions", async () => {
  const actual = await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  );
  return { ...actual, usePermissions: () => ({ can: () => true }) };
});

const { ServerPoolsOrStaticsTab } = await import("./DHCPPage");
afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const ROW = {
  id: "st1",
  scope_id: "sc1",
  mac_address: "02:00:00:00:00:01",
  ip_address: "10.0.0.5",
  hostname: "h1",
  description: "",
  client_id: null,
};

describe("delete of a row that has gone (#7557)", () => {
  it("reads the reservations again on a 404", async () => {
    listStatics.mockResolvedValue([ROW]);
    deleteStatic.mockRejectedValue({
      response: { status: 404, data: { detail: "Reservation not found" } },
    });
    const user = userEvent.setup();
    render(
      <QueryClientProvider client={new QueryClient()}>
        <ServerPoolsOrStaticsTab groupId="g1" kind="statics" />
      </QueryClientProvider>,
    );
    await user.click(
      await screen.findByRole("button", {
        name: "Delete static assignment 10.0.0.5",
      }),
    );
    const reads = listStatics.mock.calls.length;
    await user.click(screen.getByRole("checkbox"));
    await user.click(screen.getByRole("button", { name: /^Delete$/ }));
    await waitFor(() =>
      expect(listStatics.mock.calls.length).toBeGreaterThan(reads),
    );
  });
});
