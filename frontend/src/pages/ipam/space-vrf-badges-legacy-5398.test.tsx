/**
 * @vitest-environment jsdom
 *
 * #5398 — a space linked to a VRF carries the pre-#86 freeform columns,
 * which a relink never updates. The header must not present them as the
 * space's VRF / RD / targets to a user who cannot read VRFs.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { IPSpace } from "@/lib/api";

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

const { SpaceVrfBadges } = await import("./IPAMPage");

afterEach(() => {
  cleanup();
  for (const name of Object.keys(answers)) delete answers[name];
});

function signInAs(grants: [string, string][]) {
  answers.authApi = {
    myPermissions: () =>
      Promise.resolve({
        is_superadmin: false,
        grants: grants.map(([action, resource_type]) => ({
          action,
          resource_type,
          resource_id: null,
        })),
      }),
  };
}

function wrap(node: React.ReactNode) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>{node}</MemoryRouter>
    </QueryClientProvider>,
  );
}

const RELINKED = {
  id: "sp1",
  name: "lab",
  vrf_id: "vB",
  vrf_name: "VRF_A",
  route_distinguisher: "64512:20612",
  route_targets: ["64512:1"],
  asn_id: null,
} as unknown as IPSpace;

describe("Space VRF line, linked space with old columns", () => {
  it("shows no old name, RD or targets to a user who cannot read VRFs", async () => {
    signInAs([["read", "ip_space"]]);
    wrap(<SpaceVrfBadges space={RELINKED} />);
    await waitFor(() =>
      expect(document.body.textContent).toContain("linked, not shown"),
    );
    const t = document.body.textContent ?? "";
    expect(t).not.toContain("VRF_A");
    expect(t).not.toContain("64512:20612");
    expect(t).not.toContain("64512:1");
    expect(t).not.toContain("legacy");
  });

  it("shows no RD for a readable linked VRF that has none", async () => {
    signInAs([["read", "vrf"]]);
    answers.vrfsApi = {
      list: () =>
        Promise.resolve([
          {
            id: "vB",
            name: "VRF_B",
            route_distinguisher: null,
            import_targets: [],
            export_targets: [],
          },
        ]),
    };
    wrap(<SpaceVrfBadges space={RELINKED} />);
    await waitFor(() =>
      expect(document.body.textContent).toContain("VRF: VRF_B"),
    );
    const t = document.body.textContent ?? "";
    expect(t).not.toContain("RD:");
    expect(t).not.toContain("RT (legacy)");
  });

  it("still shows the old columns for a space with no link", async () => {
    signInAs([["read", "ip_space"]]);
    wrap(<SpaceVrfBadges space={{ ...RELINKED, vrf_id: null }} />);
    await waitFor(() =>
      expect(document.body.textContent).toContain("VRF_A (legacy)"),
    );
    expect(document.body.textContent).toContain("RD: 64512:20612");
  });
});
