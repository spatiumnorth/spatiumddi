/**
 * @vitest-environment jsdom
 *
 * A new pool's Expected status codes box opens holding the API's default
 * list, not 200, so a pool saved as the dialog opens stores what the hint
 * promises (#5951). An existing pool still shows what it stored.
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

const STORED = {
  id: "pool-1",
  group_id: "g1",
  zone_id: "z1",
  name: "web",
  description: "",
  record_name: "www",
  record_type: "A",
  ttl: 30,
  enabled: true,
  hc_type: "http",
  hc_target_port: null,
  hc_path: "/",
  hc_method: "GET",
  hc_verify_tls: false,
  hc_expected_status_codes: [200],
  hc_interval_seconds: 30,
  hc_timeout_seconds: 5,
  hc_unhealthy_threshold: 2,
  hc_healthy_threshold: 2,
  members: [],
} as unknown as DNSPool;

const createPool = vi.fn((_g: string, _z: string, data: unknown) =>
  Promise.resolve({ id: "pool-1", ...(data as object) }),
);

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dnsApi: {
      ...actual.dnsApi,
      createPool: (g: string, z: string, data: unknown) =>
        createPool(g, z, data),
      getPool: () => Promise.resolve(STORED),
    },
    sitesApi: { ...actual.sitesApi, list: () => new Promise<never>(() => {}) },
  };
});

const { PoolModal } = await import("./PoolsView");

function open(pool?: DNSPool) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <PoolModal
        group={{ id: "g1" } as DNSServerGroup}
        zone={{ id: "z1" } as DNSZone}
        pool={pool}
        onClose={() => {}}
      />
    </QueryClientProvider>,
  );
}

const field = (label: string) =>
  screen.getByText(label, { selector: "label" }).nextElementSibling as
    | HTMLInputElement
    | HTMLSelectElement;

afterEach(() => {
  cleanup();
  createPool.mockClear();
});

describe("pool Expected status codes default (#5951)", () => {
  it("a new pool opens holding the API default list", async () => {
    open();
    await waitFor(() => screen.getByText("Name", { selector: "label" }));
    fireEvent.change(field("Type"), { target: { value: "http" } });
    expect((field("Expected status codes") as HTMLInputElement).value).toBe(
      "200,201,202,204,301,302,304",
    );
  });

  it("an existing pool shows the list it stored", async () => {
    open(STORED);
    await waitFor(() => screen.getByText("Expected status codes"));
    expect((field("Expected status codes") as HTMLInputElement).value).toBe(
      "200",
    );
  });
});
