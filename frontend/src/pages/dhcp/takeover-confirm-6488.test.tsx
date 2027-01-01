/**
 * @vitest-environment jsdom
 *
 * A reservation on another host's address or the gateway asks first, and the
 * second Save sends force (#6488, #6489).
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
import type { DHCPScope } from "@/lib/api";

const listPools = vi.fn(() => Promise.resolve([]));
const createStatic = vi.fn();

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dhcpApi: { ...actual.dhcpApi, listPools, createStatic },
  };
});

const { CreateStaticAssignmentModal } =
  await import("./CreateStaticAssignmentModal");

afterEach(() => {
  cleanup();
  createStatic.mockReset();
});

const HELD = "10.0.0.5 is already held in IPAM by db-primary (allocated).";

describe("reservation on a held address", () => {
  it("shows the reason and Save anyway sends force", async () => {
    createStatic
      .mockRejectedValueOnce({
        response: {
          status: 409,
          data: {
            detail: {
              warnings: [{ kind: "address_held", message: HELD }],
              requires_confirmation: true,
            },
          },
        },
      })
      .mockResolvedValueOnce({ id: "st1", warnings: [] });
    const onClose = vi.fn();
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <CreateStaticAssignmentModal
          scope={
            {
              id: "sc1",
              subnet_id: "s1",
              address_family: "ipv4",
            } as DHCPScope
          }
          onClose={onClose}
        />
      </QueryClientProvider>,
    );
    const [mac] = await screen.findAllByRole("textbox");
    // The IP input has a datalist, which makes it a combobox.
    const ip = screen.getByRole("combobox");
    fireEvent.change(mac, { target: { value: "aa:bb:cc:dd:ee:20" } });
    fireEvent.change(ip, { target: { value: "10.0.0.5" } });
    fireEvent.submit(mac.closest("form")!);
    expect(await screen.findByText(HELD)).toBeTruthy();
    expect(createStatic.mock.calls[0][1]).not.toHaveProperty("force");

    // The banner renders a tick before the mutation leaves "pending".
    const again = screen.getByRole<HTMLButtonElement>("button", {
      name: "Save anyway",
    });
    await waitFor(() => expect(again.disabled).toBe(false));
    fireEvent.click(again);
    await waitFor(() => expect(createStatic).toHaveBeenCalledTimes(2));
    await waitFor(() => expect(onClose).toHaveBeenCalled());
    expect(createStatic.mock.calls[1][1]).toMatchObject({ force: true });
  });
});
