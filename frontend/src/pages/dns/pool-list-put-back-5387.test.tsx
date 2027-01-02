/**
 * @vitest-environment jsdom
 *
 * Edit pool applies the operator's own added and removed CIDRs and status
 * codes onto a fresh read, so another client's entry survives (#5387).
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
import { AxiosError } from "axios";
import type { DNSPool, DNSServerGroup, DNSZone } from "@/lib/api";

const mk = (cidrs: string[], codes: number[], members = true) =>
  ({
    id: "pool-1",
    group_id: "g1",
    zone_id: "z1",
    name: "web",
    description: "",
    record_name: "www",
    record_type: "A",
    ttl: 60,
    enabled: false,
    hc_type: "http",
    hc_target_port: null,
    hc_path: "/",
    hc_method: "GET",
    hc_verify_tls: false,
    hc_expected_status_codes: codes,
    hc_interval_seconds: 30,
    hc_timeout_seconds: 5,
    hc_unhealthy_threshold: 2,
    hc_healthy_threshold: 2,
    members: members
      ? [
          {
            id: "m1",
            pool_id: "pool-1",
            address: "192.0.2.11",
            weight: 1,
            enabled: true,
            serving_cidrs: cidrs,
            site_id: null,
          },
        ]
      : [],
  }) as unknown as DNSPool;

const OPENED = mk(["198.51.100.0/25"], [200, 204]);
let stored: DNSPool | "gone" | "fail" = OPENED;
const reads = vi.hoisted(() => ({ n: 0 }));

const editPool = vi.fn((_id: string, _d: unknown) => Promise.resolve(OPENED));
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dnsApi: {
      ...actual.dnsApi,
      editPool: (id: string, d: unknown) => editPool(id, d),
      getPool: () => {
        reads.n += 1;
        // First read is the dialog opening; later reads are the Save's.
        if (reads.n === 1) return Promise.resolve(OPENED);
        if (stored === "fail") return Promise.reject(new Error("net"));
        if (stored === "gone")
          return Promise.reject(
            new AxiosError("Not Found", "ERR_BAD_REQUEST", undefined, null, {
              status: 404,
              statusText: "Not Found",
              headers: {},
              config: {} as never,
              data: { detail: "Pool not found" },
            }),
          );
        return Promise.resolve(stored);
      },
    },
    sitesApi: { ...actual.sitesApi, list: () => new Promise<never>(() => {}) },
  };
});

const { PoolModal } = await import("./PoolsView");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  stored = OPENED;
  reads.n = 0;
});

const field = (label: string) =>
  screen.getByText(label, { selector: "label" }).nextElementSibling as
    | HTMLInputElement
    | HTMLSelectElement;

async function open() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <PoolModal
        group={{ id: "g1" } as DNSServerGroup}
        zone={{ id: "z1" } as DNSZone}
        pool={OPENED}
        onClose={() => {}}
      />
    </QueryClientProvider>,
  );
  await waitFor(() => screen.getByDisplayValue("192.0.2.11"));
}
const cidrBox = () => screen.getByDisplayValue("198.51.100.0/25");
const submit = () => fireEvent.submit(field("Name").form!);

describe("edit pool keeps another client's list entries (#5387)", () => {
  it("keeps a CIDR another client added to the member", async () => {
    stored = mk(["198.51.100.0/25", "198.51.100.128/25"], [200, 204]);
    await open();
    fireEvent.change(cidrBox(), {
      target: { value: "198.51.100.0/25, 203.0.113.0/25" },
    });
    submit();
    await waitFor(() => expect(editPool).toHaveBeenCalledTimes(1));
    expect(editPool.mock.calls[0][1]).toMatchObject({
      update_members: [
        {
          id: "m1",
          serving_cidrs: [
            "198.51.100.0/25",
            "198.51.100.128/25",
            "203.0.113.0/25",
          ],
        },
      ],
    });
  });

  it("keeps a status code another client added to the pool", async () => {
    stored = mk(["198.51.100.0/25"], [200, 204, 301]);
    await open();
    fireEvent.change(field("Expected status codes"), {
      target: { value: "200,204,302" },
    });
    submit();
    await waitFor(() => expect(editPool).toHaveBeenCalledTimes(1));
    expect(editPool.mock.calls[0][1]).toMatchObject({
      pool: { hc_expected_status_codes: [200, 204, 301, 302] },
    });
  });

  it("sends no list when nothing in it changed", async () => {
    await open();
    fireEvent.change(field("TTL (seconds)"), { target: { value: "120" } });
    submit();
    await waitFor(() => expect(editPool).toHaveBeenCalledTimes(1));
    expect(editPool.mock.calls[0][1]).toEqual({
      pool: { ttl: 120 },
      remove_member_ids: [],
      update_members: [],
      add_members: [],
    });
  });

  it("says so when the member was removed meanwhile, and sends nothing", async () => {
    stored = mk([], [200, 204], false);
    await open();
    fireEvent.change(cidrBox(), {
      target: { value: "198.51.100.0/25, 203.0.113.0/25" },
    });
    submit();
    await waitFor(() => screen.getByText(/was removed by someone else/));
    expect(editPool).not.toHaveBeenCalled();
  });

  it("says so when the pool was deleted (404), and sends nothing", async () => {
    stored = "gone";
    await open();
    fireEvent.change(cidrBox(), {
      target: { value: "198.51.100.0/25, 203.0.113.0/25" },
    });
    submit();
    await waitFor(() => screen.getByText(/may have been deleted/));
    expect(editPool).not.toHaveBeenCalled();
  });
});
