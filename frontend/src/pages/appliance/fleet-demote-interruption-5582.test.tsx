/**
 * @vitest-environment jsdom
 *
 * #5582: demoting a member can move the database's primary, and sign-in and
 * the API stop while it does. The dialog says so before the click, once a
 * member is picked.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { ApplianceRow } from "@/lib/api";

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
              typeof method === "symbol" ? undefined : pending,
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

const { ClusterMembershipModal } = await import("./FleetTab");

afterEach(cleanup);

function node(hostname: string, role: "primary" | "member"): ApplianceRow {
  return {
    id: hostname,
    hostname,
    state: "approved",
    deployment_kind: "appliance",
    appliance_variant: role === "primary" ? "control-plane" : "appliance",
    cluster_role: role,
    desired_cluster_role: role,
    cluster_join_state: null,
    last_seen_at: new Date().toISOString(),
  } as unknown as ApplianceRow;
}

function openDialog() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <ClusterMembershipModal
          rows={[
            node("ddi-1", "primary"),
            node("ddi-2", "member"),
            node("ddi-3", "member"),
          ]}
          onClose={() => {}}
        />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

const interruption = () => screen.queryByText(/Sign-in and the API can stop/);

describe("Fleet: what a demote interrupts (#5582)", () => {
  it("says it once a member is picked, beside the count that remains", () => {
    openDialog();
    expect(interruption()).toBeNull();

    fireEvent.click(screen.getByLabelText("ddi-2"));
    fireEvent.click(screen.getByLabelText("ddi-3"));

    expect(interruption()?.textContent).toMatch(/up to about 20 seconds/);
    expect(interruption()?.textContent).toMatch(/primary runs on a node/);
    expect(screen.getByText(/Remaining members: 1/)).toBeTruthy();
    expect(
      screen.getByRole("button", { name: "Demote 2" }).hasAttribute("disabled"),
    ).toBe(false);
  });

  it("takes it back when the last pick is cleared", () => {
    openDialog();
    fireEvent.click(screen.getByLabelText("ddi-2"));
    expect(interruption()).toBeTruthy();
    fireEvent.click(screen.getByLabelText("ddi-2"));
    expect(interruption()).toBeNull();
  });
});
