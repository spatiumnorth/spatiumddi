/**
 * @vitest-environment jsdom
 *
 * A built-in policy's row offers Clone, and Clone calls the clone route and
 * opens the copy for editing (#5419).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const base = {
  description: "",
  framework: "HIPAA",
  reference: null,
  severity: "critical",
  target_kind: "subnet",
  target_filter: {},
  check_kind: "has_field",
  check_args: {},
  enabled: false,
  eval_interval_hours: 24,
  last_evaluated_at: null,
  fail_alert_rule_id: null,
};
const builtin = { ...base, id: "b1", name: "Built-in one", is_builtin: true };
const copy = {
  ...base,
  id: "c1",
  name: "Copy of Built-in one",
  is_builtin: false,
};

const clonePolicy = vi.fn(async () => copy);

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: async () => ({ is_superadmin: true, grants: [] }),
    },
    conformityApi: {
      ...actual.conformityApi,
      listPolicies: async () => [builtin],
      summary: async () => ({
        overall_pass: 0,
        overall_warn: 0,
        overall_fail: 0,
        overall_not_applicable: 0,
        last_evaluated_at: null,
        frameworks: [],
      }),
      listCheckKinds: async () => [],
      listResults: async () => ({ items: [], total: 0 }),
      getPolicy: async () => copy,
      clonePolicy: (...a: unknown[]) => clonePolicy(...(a as [])),
    },
  };
});

const { ConformityPage } = await import("./ConformityPage");

afterEach(cleanup);

describe("Conformity Clone", () => {
  it("clones a built-in policy and opens the copy", async () => {
    render(
      <QueryClientProvider client={new QueryClient()}>
        <MemoryRouter>
          <ConformityPage />
        </MemoryRouter>
      </QueryClientProvider>,
    );
    await userEvent.click(await screen.findByRole("button", { name: "Clone" }));
    expect(clonePolicy).toHaveBeenCalledWith("b1");
    await waitFor(() =>
      expect(screen.getByText("Edit conformity policy")).toBeTruthy(),
    );
  });
});
