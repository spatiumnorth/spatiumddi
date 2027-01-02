/**
 * @vitest-environment jsdom
 *
 * #7442 — a save that a Windows server did not take in full says so.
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

const createPool = vi.fn();
vi.mock("@/lib/api", () => ({
  dhcpApi: {
    listClientClasses: () => Promise.resolve([]),
    listDevicePolicies: () => Promise.resolve([]),
    createPool: (...a: unknown[]) => createPool(...a),
  },
}));

const { CreatePoolModal } = await import("./CreatePoolModal");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const SAID = "dc1 did not take the excluded range 10.0.0.10-10.0.0.20.";

describe("New Pool warnings (#7442)", () => {
  it("shows what the server did not take before the dialog closes", async () => {
    createPool.mockResolvedValue({ warnings: [SAID] });
    const onClose = vi.fn();
    const scope = {
      id: "s1",
      group_id: "g1",
      address_family: "ipv4",
    } as DHCPScope;
    render(
      <QueryClientProvider client={new QueryClient()}>
        <CreatePoolModal
          scope={scope}
          prefill={{ start_ip: "10.0.0.10", end_ip: "10.0.0.20" }}
          onClose={onClose}
        />
      </QueryClientProvider>,
    );
    const label = await screen.findByText("Restrict to Client Class", {
      selector: "label",
    });
    fireEvent.submit((label.nextElementSibling as HTMLSelectElement).form!);
    await waitFor(() => expect(screen.getByRole("status")).toBeTruthy());
    expect(screen.getByText(SAID)).toBeTruthy();
    expect(onClose).not.toHaveBeenCalled();
    fireEvent.click(screen.getByText("OK"));
    expect(onClose).toHaveBeenCalled();
  });
});
