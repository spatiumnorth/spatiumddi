/**
 * @vitest-environment jsdom
 *
 * #3785: the IPv4 totals count every subnet, /30 included. #3796: the
 * ASNs / VRFs / Domains cards say a refusal, not "Failed to load".
 */
import { act, cleanup, render } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const calls: Record<string, () => Promise<unknown>> = {};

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
                return () =>
                  Promise.resolve({ is_superadmin: true, grants: [] });
              const k = `${name}.${String(method)}`;
              if (calls[k]) return calls[k];
              return pending;
            },
          },
        ),
      ]),
  );
  return { ...actual, ...stubs };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ ready: true, enabled: () => true }),
}));

const { DashboardPage } = await import("@/pages/DashboardPage");

beforeEach(() => {
  for (const k of Object.keys(calls)) delete calls[k];
  try {
    localStorage.clear();
  } catch {
    /* jsdom without storage */
  }
});
afterEach(cleanup);

async function show(tab: string) {
  localStorage.setItem("dashboard-tab", tab);
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <DashboardPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  // The permissions answer first, then the reads it allows (#6365).
  await act(async () => {
    await new Promise((r) => setTimeout(r, 50));
  });
  await act(async () => {
    await new Promise((r) => setTimeout(r, 400));
  });
  return document.body.textContent ?? "";
}

const sub = (id: string, network: string, total: number, alloc: number) => ({
  id,
  network,
  name: id,
  total_ips: total,
  allocated_ips: alloc,
  utilization_percent: (alloc / total) * 100,
  space_id: "sp",
  block_id: "b",
});

describe("Dashboard IPv4 totals (#3785)", () => {
  it("count a /30's addresses", async () => {
    calls["ipamApi.listSubnets"] = () =>
      Promise.resolve([
        sub("a", "10.0.0.0/29", 8, 3),
        sub("b", "10.0.1.0/30", 4, 2),
      ]);
    const text = await show("ipam");
    expect(text).toContain("5 / 12");
  });

  // #6427: an imported /29 with its network and broadcast addresses reads
  // 8 of 6. It has no free address, and takes none from the /24.
  it("never count an over-full subnet as negative free", async () => {
    calls["ipamApi.listSubnets"] = () =>
      Promise.resolve([sub("a", "10.0.0.0/29", 6, 8)]);
    const text = await show("ipam");
    expect(text).toContain("0 free");
    expect(text).not.toContain("-2 free");
  });
});

describe("refused ASN / VRF / Domain cards (#3796)", () => {
  it("say the refusal, not Failed to load", async () => {
    const refused = () =>
      Promise.reject({
        response: { status: 403, data: { detail: "Forbidden" } },
      });
    calls["asnsApi.list"] = refused;
    calls["vrfsApi.list"] = refused;
    calls["domainsApi.list"] = refused;
    const text = await show("overview");
    expect(text).not.toContain("Failed to load ASN data");
    expect(text).not.toContain("Failed to load VRF data");
    expect(text).not.toContain("Failed to load domain data");
    expect(text).toContain("You don't have permission to see ASNs");
    expect(text).toContain("You don't have permission to see VRFs");
    expect(text).toContain("You don't have permission to see domains");
  });

  it("still show a real (non-403) failure as an error", async () => {
    const broken = () =>
      Promise.reject({
        response: { status: 500, data: { detail: "boom" } },
      });
    calls["asnsApi.list"] = broken;
    calls["vrfsApi.list"] = broken;
    calls["domainsApi.list"] = broken;
    const text = await show("overview");
    expect(text).not.toContain("You don't have permission to see ASNs");
    expect(text).not.toContain("You don't have permission to see VRFs");
    expect(text).not.toContain("You don't have permission to see domains");
    expect(text).toContain("Couldn't load ASNs: boom");
    expect(text).toContain("Couldn't load VRFs: boom");
    expect(text).toContain("Couldn't load domains: boom");
  });
});
