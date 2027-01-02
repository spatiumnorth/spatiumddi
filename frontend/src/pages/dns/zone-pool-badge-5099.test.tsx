/**
 * @vitest-environment jsdom
 *
 * #5099 — a DNS pool's record row tells a reader to manage the pool only
 * when the reader may: every pool write route takes a superadmin.
 */

import {
  afterAll,
  afterEach,
  beforeAll,
  describe,
  expect,
  it,
  vi,
} from "vitest";
import { act, cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {};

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
            get: (_t, method) =>
              typeof method === "symbol"
                ? undefined
                : (...args: unknown[]) =>
                    (answers[name]?.[method] ?? pending)(...args),
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({
    modules: [],
    ready: true,
    isLoading: false,
    isError: false,
    refetch: () => {},
    enabled: () => true,
  }),
}));

const { ZoneDetailView } = await import("./DNSPage");

vi.setConfig({ testTimeout: 30_000 });

globalThis.ResizeObserver ??= class {
  observe() {}
  unobserve() {}
  disconnect() {}
} as unknown as typeof ResizeObserver;
Element.prototype.scrollIntoView ??= () => {};
const realMatches = Element.prototype.matches;
beforeAll(() => {
  Element.prototype.matches = function (sel: string) {
    if (sel === ":popover-open" || sel === ":modal") return false;
    return realMatches.call(this, sel);
  };
});
afterAll(() => {
  Element.prototype.matches = realMatches;
});

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
});

const STAMP = "2026-11-03T00:00:00Z";

const base = {
  zone_id: "z1",
  view_id: null,
  record_type: "A",
  ttl: null,
  priority: null,
  weight: null,
  port: null,
  auto_generated: false,
  tailscale_tenant_id: null,
  pool_member_id: null,
  created_at: STAMP,
  modified_at: STAMP,
};
const plain = {
  ...base,
  id: "r1",
  name: "plain",
  fqdn: "plain.example.com.",
  value: "192.0.2.51",
};
const pooled = {
  ...base,
  id: "r2",
  name: "www",
  fqdn: "www.example.com.",
  value: "192.0.2.50",
  pool_member_id: "m1",
};

const settle = () =>
  act(async () => {
    await new Promise((r) => setTimeout(r, 50));
  });

async function openZone(superadmin: boolean) {
  answers.authApi = {
    myPermissions: () =>
      Promise.resolve({
        is_superadmin: superadmin,
        grants: [
          ["read", "*"],
          ["write", "dns_record"],
          ["delete", "dns_record"],
        ].map(([action, resource_type]) => ({
          action,
          resource_type,
          resource_id: null,
        })),
      }),
  };
  answers.dnsApi = {
    listRecords: () => Promise.resolve({ items: [plain, pooled], total: 2 }),
  };
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <ZoneDetailView
          group={{ id: "g1", name: "default", driver: "bind9" } as never}
          zone={
            {
              id: "z1",
              group_id: "g1",
              name: "example.com.",
              zone_type: "primary",
              view_id: null,
            } as never
          }
          onDeleted={() => {}}
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  await screen.findByText("192.0.2.50");
  await settle();
}

function badgeAndButton() {
  const row = screen.getByText("192.0.2.50").closest("tr") as HTMLElement;
  const badge = row.querySelector("span[title*='DNS pool']") as HTMLElement;
  const info = row.querySelector("button[aria-label$='Pools tab']")!;
  return {
    badge: badge.title,
    info: info.getAttribute("aria-label"),
    infoTip: (info as HTMLElement).title,
  };
}

describe(
  "a pool record's badge and info button (#5099)",
  { timeout: 30_000 },
  () => {
    it("does not tell a user who is not a superadmin to manage the pool", async () => {
      await openZone(false);
      const { badge, info, infoTip } = badgeAndButton();
      expect(badge).not.toMatch(/Manage it from the Pools tab/);
      expect(badge).toMatch(/A superadmin manages the pool/);
      expect(info).toBe("View in Pools tab");
      // The longer hover text (#4211) keeps the same promise.
      expect(infoTip).toMatch(/A superadmin manages it/);
      expect(infoTip).not.toMatch(/is managed/);
    });

    it("still does a superadmin", async () => {
      await openZone(true);
      const { badge, info, infoTip } = badgeAndButton();
      expect(badge).toMatch(/Manage it from the Pools tab/);
      expect(info).toBe("Manage in Pools tab");
      expect(infoTip).toMatch(/is managed/);
    });
  },
);
