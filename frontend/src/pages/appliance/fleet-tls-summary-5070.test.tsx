/**
 * @vitest-environment jsdom
 *
 * #5070 — Fleet's side-list entry for the certificate store summarises what
 * it can do. Let's Encrypt is only there while the security.certificates
 * module is on, so the summary drops it when the module is off.
 *
 * The API objects are replaced by recorders that never answer, as in
 * ``storage-refused-3231.test.tsx``, except ``/me``: the side list is the
 * superadmin view.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const mods = vi.hoisted(() => ({ off: new Set<string>() }));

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
                : name === "authApi" && method === "me"
                  ? () => Promise.resolve({ is_superadmin: true })
                  : pending,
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
    enabled: (id: string) => !mods.off.has(id),
  }),
}));

const { FleetTab } = await import("./FleetTab");

afterEach(() => {
  cleanup();
  mods.off = new Set();
});

function open(isApplianceHost: boolean) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <FleetTab isApplianceHost={isApplianceHost} />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

describe("Fleet certificate entry summary (#5070)", () => {
  it.each([
    [true, "TLS upload / CSR / Let's Encrypt."],
    [false, "Certificate store: upload / CSR / Let's Encrypt."],
  ])(
    "module on (appliance=%s) offers Let's Encrypt",
    async (appliance, text) => {
      open(appliance);
      expect(await screen.findByText(text)).toBeTruthy();
    },
  );

  it.each([
    [true, "TLS upload / CSR."],
    [false, "Certificate store: upload / CSR."],
  ])("module off (appliance=%s) does not", async (appliance, text) => {
    mods.off = new Set(["security.certificates"]);
    open(appliance);
    expect(await screen.findByText(text)).toBeTruthy();
    expect(screen.queryByText(/Let's Encrypt/)).toBeNull();
  });
});
