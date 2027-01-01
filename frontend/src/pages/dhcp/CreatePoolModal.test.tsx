/**
 * @vitest-environment jsdom
 *
 * #2481 — Edit Pool shows a stored class restriction the group's class list
 * does not hold (Kea's KNOWN, generated classes) as itself, and a Save keeps
 * it (an edit sends only what changed, so the restriction is left alone).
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
import type { DHCPPool, DHCPScope } from "@/lib/api";

const updatePool = vi.fn();
const listPools = vi.fn();
vi.mock("@/lib/api", () => ({
  dhcpApi: {
    listClientClasses: () => Promise.resolve([{ id: "c1", name: "voip" }]),
    listDevicePolicies: () =>
      Promise.resolve([
        {
          id: "d1",
          name: "iot",
          class_name: "spatium-device-iot",
          enabled: true,
        },
        {
          id: "d2",
          name: "off",
          class_name: "spatium-device-off",
          enabled: false,
        },
      ]),
    listPools: () => listPools(),
    updatePool: (...a: unknown[]) => updatePool(...a),
    createPool: vi.fn(),
  },
}));

const { CreatePoolModal } = await import("./CreatePoolModal");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("Edit Pool class restriction (#2481)", () => {
  it("shows KNOWN as itself and keeps it when another field is saved", async () => {
    updatePool.mockResolvedValue({});
    const pool = {
      id: "p1",
      name: "p",
      start_ip: "10.0.0.10",
      end_ip: "10.0.0.20",
      pool_type: "dynamic",
      class_restriction: "KNOWN",
    } as unknown as DHCPPool;
    listPools.mockResolvedValue([pool]);
    const scope = {
      id: "s1",
      group_id: "g1",
      address_family: "ipv4",
    } as DHCPScope;
    render(
      <QueryClientProvider client={new QueryClient()}>
        <CreatePoolModal pool={pool} scope={scope} onClose={() => {}} />
      </QueryClientProvider>,
    );
    const sel = (
      await screen.findByText("Restrict to Client Class", {
        selector: "label",
      })
    ).nextElementSibling as HTMLSelectElement;
    await waitFor(() =>
      expect(sel.selectedOptions[0].textContent).toMatch(/KNOWN/),
    );
    expect(sel.value).toBe("KNOWN");
    fireEvent.change(screen.getByDisplayValue("p"), {
      target: { value: "renamed" },
    });
    fireEvent.submit(sel.form!);
    await waitFor(() => expect(updatePool).toHaveBeenCalled());
    // Only the rename goes out: the restriction is not in the body, so the
    // server keeps KNOWN.
    expect(updatePool.mock.calls[0][2]).toEqual({ name: "renamed" });
  });
});

describe("Edit Pool with a class the group does not have (#6740)", () => {
  it("says the pool serves nobody, until another class is picked", async () => {
    const pool = {
      id: "p1",
      name: "p",
      start_ip: "10.0.0.10",
      end_ip: "10.0.0.20",
      pool_type: "dynamic",
      class_restriction: "phones",
      class_missing: true,
    } as unknown as DHCPPool;
    listPools.mockResolvedValue([pool]);
    const scope = {
      id: "s1",
      group_id: "g1",
      address_family: "ipv4",
    } as DHCPScope;
    render(
      <QueryClientProvider client={new QueryClient()}>
        <CreatePoolModal pool={pool} scope={scope} onClose={() => {}} />
      </QueryClientProvider>,
    );
    const sel = (
      await screen.findByText("Restrict to Client Class", {
        selector: "label",
      })
    ).nextElementSibling as HTMLSelectElement;
    await waitFor(() => expect(sel.options.length).toBe(5));
    expect(sel.selectedOptions[0].textContent).toBe(
      "phones (no such class in this group)",
    );
    expect(screen.getByText(/no client gets an address/)).toBeTruthy();
    fireEvent.change(sel, { target: { value: "voip" } });
    expect(screen.queryByText(/no client gets an address/)).toBeNull();
  });
});

describe("Add Pool offers device-policy classes (#2752)", () => {
  it("lists each policy's generated class, labelled, and selectable", async () => {
    const createPool = vi.mocked(
      (await import("@/lib/api")).dhcpApi.createPool,
    );
    createPool.mockResolvedValue({} as never);
    const scope = {
      id: "s1",
      group_id: "g1",
      address_family: "ipv4",
    } as DHCPScope;
    render(
      <QueryClientProvider client={new QueryClient()}>
        <CreatePoolModal scope={scope} onClose={() => {}} />
      </QueryClientProvider>,
    );
    const sel = screen.getByText("Restrict to Client Class", {
      selector: "label",
    }).nextElementSibling as HTMLSelectElement;
    await waitFor(() => expect(sel.options.length).toBe(4));
    const opts = Array.from(sel.options).map((o) => [o.value, o.textContent]);
    expect(opts).toContainEqual([
      "spatium-device-iot",
      "spatium-device-iot (device policy iot)",
    ]);
    expect(opts).toContainEqual([
      "spatium-device-off",
      "spatium-device-off (device policy off, disabled)",
    ]);
    fireEvent.change(sel, { target: { value: "spatium-device-iot" } });
    expect(sel.value).toBe("spatium-device-iot");
  });
});

describe("Edit Pool shows the existing-IPs notice (#4027)", () => {
  it("names the addresses the update reports and says the pool was saved", async () => {
    updatePool.mockResolvedValue({
      existing_ips_in_range: [
        { address: "10.0.0.60", status: "reserved", hostname: "printer" },
      ],
    });
    const pool = {
      id: "p1",
      name: "p",
      start_ip: "10.0.0.10",
      end_ip: "10.0.0.50",
      pool_type: "dynamic",
    } as unknown as DHCPPool;
    listPools.mockResolvedValue([pool]);
    const scope = {
      id: "s1",
      group_id: "g1",
      address_family: "ipv4",
    } as DHCPScope;
    const onClose = vi.fn();
    render(
      <QueryClientProvider client={new QueryClient()}>
        <CreatePoolModal pool={pool} scope={scope} onClose={onClose} />
      </QueryClientProvider>,
    );
    const end = await screen.findByDisplayValue("10.0.0.50");
    fireEvent.change(end, { target: { value: "10.0.0.70" } });
    fireEvent.submit(end.closest("form")!);
    await screen.findByText(/Pool saved — 1 existing IP in this range/);
    expect(screen.getByText(/10\.0\.0\.60/)).toBeTruthy();
    expect(onClose).not.toHaveBeenCalled();
  });
});

describe("Extend from Suggest a range (#5689)", () => {
  it("sends only the extended end, keeping the start the pool has now", async () => {
    updatePool.mockResolvedValue({});
    const stale = {
      id: "p1",
      name: "p",
      start_ip: "10.0.0.50",
      end_ip: "10.0.0.100",
      pool_type: "dynamic",
      class_restriction: null,
    } as unknown as DHCPPool;
    // Another client moved the start while the suggestion was open.
    listPools.mockResolvedValue([{ ...stale, start_ip: "10.0.0.60" }]);
    const scope = {
      id: "s1",
      group_id: "g1",
      address_family: "ipv4",
    } as DHCPScope;
    render(
      <QueryClientProvider client={new QueryClient()}>
        <CreatePoolModal
          pool={stale}
          scope={scope}
          prefill={{ end_ip: "10.0.0.254" }}
          onClose={() => {}}
        />
      </QueryClientProvider>,
    );
    fireEvent.click(await screen.findByRole("button", { name: /save/i }));
    await waitFor(() => expect(updatePool).toHaveBeenCalled());
    expect(updatePool.mock.calls[0][2]).toEqual({ end_ip: "10.0.0.254" });
  });
});
