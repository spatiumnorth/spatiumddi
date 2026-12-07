/**
 * @vitest-environment jsdom
 *
 * Edit pool's Save is one request (#5262). It used to write the pool and each
 * member in its own request, so a refused member left the earlier writes
 * saved and a second Save failed on a member the first had removed.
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
import type { DNSPool, DNSServerGroup, DNSZone } from "@/lib/api";

const member = (id: string, address: string) => ({
  id,
  pool_id: "pool-1",
  address,
  weight: 1,
  enabled: true,
  serving_cidrs: [],
  site_id: null,
});
const STORED = {
  id: "pool-1",
  group_id: "g1",
  zone_id: "z1",
  name: "web",
  description: "",
  record_name: "www",
  record_type: "A",
  ttl: 60,
  enabled: true,
  hc_type: "https",
  hc_target_port: null,
  hc_path: "/",
  hc_method: "GET",
  hc_verify_tls: false,
  hc_expected_status_codes: [200],
  hc_interval_seconds: 30,
  hc_timeout_seconds: 5,
  hc_unhealthy_threshold: 2,
  hc_healthy_threshold: 2,
  members: [member("m1", "192.0.2.10"), member("m2", "192.0.2.11")],
} as unknown as DNSPool;

const editPool = vi.fn((_id: string, _data: unknown) =>
  Promise.resolve(STORED),
);
const updatePool = vi.fn();
const addPoolMember = vi.fn();
const deletePoolMember = vi.fn();
const updatePoolMember = vi.fn();

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dnsApi: {
      ...actual.dnsApi,
      editPool: (id: string, data: unknown) => editPool(id, data),
      updatePool: (...a: unknown[]) => updatePool(...a),
      addPoolMember: (...a: unknown[]) => addPoolMember(...a),
      deletePoolMember: (...a: unknown[]) => deletePoolMember(...a),
      updatePoolMember: (...a: unknown[]) => updatePoolMember(...a),
      getPool: () => Promise.resolve(STORED),
    },
    sitesApi: {
      ...actual.sitesApi,
      list: () => new Promise<never>(() => {}),
    },
  };
});

const { PoolModal } = await import("./PoolsView");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const field = (label: string) =>
  screen.getByText(label, { selector: "label" }).nextElementSibling as
    | HTMLInputElement
    | HTMLSelectElement;

function open() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <PoolModal
        group={{ id: "g1" } as DNSServerGroup}
        zone={{ id: "z1" } as DNSZone}
        pool={STORED}
        onClose={() => {}}
      />
    </QueryClientProvider>,
  );
}

describe("edit pool saves in one request (#5262)", () => {
  it("sends the pool and member changes once, and no per-member calls", async () => {
    open();
    await waitFor(() => screen.getByDisplayValue("192.0.2.10"));
    fireEvent.change(field("TTL (seconds)"), { target: { value: "120" } });
    fireEvent.click(screen.getAllByRole("button", { name: /remove/i })[1]);
    fireEvent.submit(field("Name").form!);
    await waitFor(() => expect(editPool).toHaveBeenCalledTimes(1));
    expect(editPool.mock.calls[0][1]).toEqual({
      pool: { ttl: 120 },
      remove_member_ids: ["m2"],
      update_members: [],
      add_members: [],
    });
    expect(updatePool).not.toHaveBeenCalled();
    expect(deletePoolMember).not.toHaveBeenCalled();
    expect(addPoolMember).not.toHaveBeenCalled();
    expect(updatePoolMember).not.toHaveBeenCalled();
  });

  it("shows a refusal in the dialog and leaves it open", async () => {
    editPool.mockRejectedValueOnce({
      isAxiosError: true,
      response: {
        status: 409,
        data: { detail: "Member with address 'x' already exists" },
      },
    });
    open();
    await waitFor(() => screen.getByDisplayValue("192.0.2.10"));
    fireEvent.change(field("TTL (seconds)"), { target: { value: "120" } });
    fireEvent.submit(field("Name").form!);
    await waitFor(() =>
      screen.getByText(/Member with address 'x' already exists/),
    );
    expect(screen.getByText("TTL (seconds)")).toBeTruthy();
  });
});
