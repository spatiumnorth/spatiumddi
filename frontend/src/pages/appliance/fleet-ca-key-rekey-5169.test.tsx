/**
 * @vitest-environment jsdom
 *
 * #5169: Re-key refused with the coded "CA key unreadable" error leaves the
 * notice, and its superadmin Regenerate action, on the Fleet page after the
 * Re-key dialog is closed. Closing the dialog resets the Re-key mutation, so
 * a notice fed from that mutation's error vanished with it.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  within,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

type Answer = (...args: unknown[]) => unknown;
const answers: Record<string, Record<string, Answer>> = {
  authApi: { me: () => Promise.resolve({ is_superadmin: true }) },
  applianceApprovalApi: {
    listFleet: () =>
      Promise.resolve({
        appliances: [
          {
            id: "a-1",
            hostname: "node-a",
            state: "approved",
            appliance_variant: "appliance",
            capabilities: {},
            assigned_roles: [],
            tags: {},
            port_conflicts: {},
            firewall_state: {},
            role_health: {},
            host_config_health: {},
            host_migration_health: {},
            cluster_health: {},
            storage_findings: [],
          },
        ],
      }),
    getMetalLBConfig: () =>
      Promise.resolve({ enabled: false, control_plane_vip: null }),
    rekey: () =>
      Promise.reject({
        response: {
          status: 409,
          data: {
            detail: {
              code: "appliance_ca_key_unreadable",
              message: "The appliance CA private key cannot be decrypted.",
            },
          },
        },
      }),
  },
};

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

const { FleetTab } = await import("./FleetTab");

afterEach(cleanup);

describe("Fleet: Re-key refused for an unreadable CA key (#5169)", () => {
  it("keeps the notice and Regenerate after the Re-key dialog closes", async () => {
    const qc = new QueryClient({
      defaultOptions: {
        queries: { retry: false },
        mutations: { retry: false },
      },
    });
    render(
      <QueryClientProvider client={qc}>
        <MemoryRouter>
          <FleetTab />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    fireEvent.click(
      await screen.findByTitle("Issue a fresh cert against the same pubkey"),
    );
    await screen.findByText("Re-key appliance?");
    const dialog = within(screen.getByRole("dialog"));
    fireEvent.click(dialog.getByRole("button", { name: "Re-key" }));
    // The dialog shows the message inline ...
    await dialog.findByText(/cannot be decrypted/);
    fireEvent.click(dialog.getByRole("button", { name: "Cancel" }));
    expect(screen.queryByText("Re-key appliance?")).toBeNull();
    // ... and the page keeps it, with the recovery action, once it is closed.
    expect(screen.getByText(/cannot be decrypted/)).toBeTruthy();
    expect(screen.getByText("Regenerate appliance CA…")).toBeTruthy();
  });
});
