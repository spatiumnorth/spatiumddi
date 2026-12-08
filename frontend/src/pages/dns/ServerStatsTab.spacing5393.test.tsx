/**
 * @vitest-environment jsdom
 *
 * The Stats tab keeps a space between the query count's noun and the word
 * after it: "1,234 queries in window.", not "1,234 queriesin window." (#5393).
 *
 * Neither that line nor the empty Logs tab states a fixed "24 h" retention,
 * which is an admin setting (`log_retention_hours`).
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

const h = vi.hoisted(() => ({ total: 0 }));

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
              if (name === "logsApi" && method === "dnsQueryAnalytics")
                return async () => ({
                  total_queries: h.total,
                  top_clients: [],
                  top_qnames: [],
                  qtype_distribution: [],
                });
              if (name === "logsApi" && method === "dnsQueries")
                return async () => ({ events: [], truncated: false });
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

async function line(total: number) {
  h.total = total;
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <ServerDetailModal server={SERVER} onClose={() => {}} />
    </QueryClientProvider>,
  );
  await act(async () => {});
  fireEvent.click(screen.getByRole("button", { name: /^Stats/ }));
  await act(async () => {});
  return await screen.findByText(/Top-N rollups/);
}

describe("DNS server Stats tab", () => {
  it("separates a plural count from 'in window.'", async () => {
    const el = await line(1234);
    expect(el.textContent).toContain("1,234 queries in window.");
  });

  it("separates a singular count from 'in window.'", async () => {
    const el = await line(1);
    expect(el.textContent).toContain("1 query in window.");
  });

  // The retention is the admin's `log_retention_hours` setting (1-168 h),
  // so the tab names the setting rather than a fixed "24 h".
  it("does not state a fixed retention in the Stats line", async () => {
    const el = await line(5);
    expect(el.textContent).not.toMatch(/24\s*h/);
    expect(el.textContent).toContain("Settings → Data Retention");
  });

  it("does not state a fixed retention in the empty Logs tab", async () => {
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <ServerDetailModal server={SERVER} onClose={() => {}} />
      </QueryClientProvider>,
    );
    await act(async () => {});
    fireEvent.click(screen.getByRole("button", { name: /^Logs/ }));
    const el = await screen.findByText(/No query log entries match/);
    expect(el.textContent).not.toMatch(/24\s*h/);
    expect(el.textContent).toContain("Settings → Data Retention");
  });
});
