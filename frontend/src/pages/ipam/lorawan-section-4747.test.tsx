/**
 * @vitest-environment jsdom
 *
 * #4747 — the address detail's LoRaWAN gateway section: shown for an address
 * a gateway is anchored to, and silent (and asking nothing) otherwise.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const state = vi.hoisted(() => ({
  moduleOn: true,
  grants: [{ action: "read", resource_type: "*", resource_id: null }],
  byAddress: vi.fn(),
}));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: async () => ({
        is_superadmin: false,
        grants: state.grants,
      }),
    },
    lorawanApi: { ...actual.lorawanApi, byAddress: state.byAddress },
  };
});

vi.mock("@/hooks/useFeatureModules", () => ({
  useFeatureModules: () => ({ enabled: () => state.moduleOn, ready: true }),
}));

const { LoRaWANGatewaySection } = await import("./IPDetailModal");

afterEach(() => {
  cleanup();
  state.moduleOn = true;
  state.grants = [{ action: "read", resource_type: "*", resource_id: null }];
  state.byAddress.mockReset();
});

function open() {
  const qc = new QueryClient();
  return render(
    <QueryClientProvider client={qc}>
      <LoRaWANGatewaySection addressId="a1" />
    </QueryClientProvider>,
  );
}

const GATEWAY = {
  gateway_eui: "00800000a0000001",
  name: "roof",
  vendor: "Acme",
  model_name: "GW-8",
  location: "Building A",
  port: 1700,
  channel_plan: "AS923-2",
};

describe("LoRaWAN gateway on the IP panel (#4747)", () => {
  it("shows the gateway anchored to the address", async () => {
    state.byAddress.mockResolvedValue(GATEWAY);
    open();
    await screen.findByText("00800000a0000001");
    expect(screen.getByText("roof")).toBeTruthy();
    expect(screen.getByText("Acme · GW-8 · Building A")).toBeTruthy();
    expect(screen.getByText("Port 1700 · AS923-2")).toBeTruthy();
    expect(state.byAddress).toHaveBeenCalledWith("a1");
  });

  it("shows nothing for an address with no gateway", async () => {
    state.byAddress.mockRejectedValue({ response: { status: 404 } });
    const { container } = open();
    await vi.waitFor(() => expect(state.byAddress).toHaveBeenCalled());
    expect(container.textContent).toBe("");
  });

  it.each([
    ["the module is off", () => (state.moduleOn = false)],
    ["the user may not read the registry", () => (state.grants = [])],
  ])("asks nothing when %s", async (_, arrange) => {
    arrange();
    const { container } = open();
    await new Promise((r) => setTimeout(r, 20));
    expect(state.byAddress).not.toHaveBeenCalled();
    expect(container.textContent).toBe("");
  });
});
