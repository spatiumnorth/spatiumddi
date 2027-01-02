/**
 * @vitest-environment jsdom
 *
 * The revoke and permanent-delete dialogs say how long to wait when the
 * password attempt limit is reached, under the password field.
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

const WAIT = "Too many incorrect attempts. Try again in 15 minute(s).";
const refused = () =>
  Promise.reject({ response: { status: 429, data: { detail: WAIT } } });

let state = "approved";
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
            state,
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
    dependents: () => Promise.resolve({ dns: [], dhcp: [] }),
    remove: refused,
    permanentDelete: refused,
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

describe("Fleet: the password attempt limit is shown in the dialog", () => {
  it.each([
    ["approved", /^Revoke — /, "Revoke appliance?", "Revoke"],
    [
      "revoked",
      "Permanently delete this row — cannot be undone",
      "Delete appliance?",
      "Delete",
    ],
  ])("%s row", async (rowState, opener, heading, confirm) => {
    state = rowState;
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
    fireEvent.click(await screen.findByTitle(opener));
    await screen.findByText(heading);
    const dialog = within(screen.getByRole("dialog"));
    fireEvent.click(dialog.getByRole("checkbox"));
    fireEvent.change(dialog.getByLabelText("Confirm with your password"), {
      target: { value: "nope" },
    });
    fireEvent.click(dialog.getByRole("button", { name: confirm }));
    expect((await dialog.findByRole("alert")).textContent).toBe(WAIT);
  });
});
