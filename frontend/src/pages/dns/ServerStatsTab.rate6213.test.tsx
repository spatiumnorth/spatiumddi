/**
 * @vitest-environment jsdom
 *
 * The Stats tab's rates divide by the seconds a point covers, not by the bucket
 * width: the newest five-minute bucket holds only what was reported so far
 * (#6213).
 */
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, describe, expect, it, vi } from "vitest";

const h = vi.hoisted(() => ({ data: [] as { qps: number }[] }));

// jsdom gives a ResponsiveContainer no size, so read what the chart is handed.
vi.mock("recharts", async () => {
  const actual = await vi.importActual<typeof import("recharts")>("recharts");
  return {
    ...actual,
    ResponsiveContainer: ({ children }: { children: React.ReactNode }) =>
      children,
    LineChart: ({ data }: { data: { qps: number }[] }) => {
      h.data = data;
      return null;
    },
  };
});

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  const pending = () => new Promise(() => {});
  const stubs = Object.fromEntries(
    Object.entries(actual)
      .filter(([name, v]) => name.endsWith("Api") && typeof v === "object")
      .map(([name]) => [
        name,
        new Proxy(
          {},
          {
            get: (_t, method) => {
              if (typeof method === "symbol") return undefined;
              if (name === "authApi" && method === "myPermissions")
                return async () => ({ is_superadmin: true, grants: [] });
              if (name === "metricsApi" && method === "dnsTimeseries")
                return async () => ({
                  window: "24h",
                  bucket_seconds: 300,
                  points: [300, 60].map((covered, i) => ({
                    t: `2026-12-22T10:0${i * 5}:00Z`,
                    covered_seconds: covered,
                    queries_total: covered * 5,
                    noerror: covered * 5,
                    nxdomain: 0,
                    servfail: 0,
                    recursion: 0,
                    rate_dropped: 0,
                    rate_slipped: 0,
                  })),
                });
              return pending;
            },
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

import { ServerDetailModal } from "./ServerDetailModal";
import type { DNSServer } from "@/lib/api";

const SERVER = {
  id: "s1",
  group_id: "g1",
  name: "ns1",
  driver: "bind9",
  roles: [],
  host: "192.0.2.53",
  port: 53,
  is_primary: true,
  is_enabled: true,
  status: "active",
} as unknown as DNSServer;

afterEach(cleanup);

describe("DNS server Stats tab query rate", () => {
  it("draws the partly reported newest bucket at its real rate", async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <ServerDetailModal server={SERVER} onClose={() => {}} />
      </QueryClientProvider>,
    );
    await act(async () => {});
    fireEvent.click(screen.getByRole("tab", { name: /^Stats/ }));
    await act(async () => {});
    await vi.waitFor(() => expect(h.data.map((p) => p.qps)).toEqual([5, 5]));
  });
});
