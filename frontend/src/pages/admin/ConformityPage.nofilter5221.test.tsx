/**
 * @vitest-environment jsdom
 *
 * Edit draws a policy with no classification filter as "Any", and a Save that
 * changed nothing sends no target_filter (#5221).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  cleanup,
  fireEvent,
  render,
  screen,
  waitFor,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const h = vi.hoisted(() => ({
  update: vi.fn(),
  filter: {} as Record<string, unknown>,
}));

function policy() {
  return {
    id: "p1",
    name: "Custom policy",
    description: "d",
    framework: "custom",
    reference: null,
    severity: "warning",
    target_kind: "subnet",
    target_filter: h.filter,
    check_kind: "has_field",
    check_args: {},
    is_builtin: false,
    enabled: true,
    eval_interval_hours: 24,
    last_evaluated_at: null,
    fail_alert_rule_id: null,
    created_at: "2026-10-01T00:00:00Z",
    modified_at: "2026-10-01T00:00:00Z",
  };
}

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
      listPolicies: async () => [policy()],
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
      updatePolicy: (...a: unknown[]) => {
        h.update(...a);
        return Promise.resolve(policy());
      },
    },
  };
});

const { ConformityPage } = await import("./ConformityPage");

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

async function openEdit() {
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter>
        <ConformityPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  fireEvent.click(await screen.findByTitle("Edit", {}, { timeout: 10000 }));
  await screen.findByDisplayValue("Custom policy", {}, { timeout: 10000 });
}

async function save() {
  fireEvent.click(screen.getByRole("button", { name: "Save" }));
  await waitFor(
    () => expect(screen.queryByRole("button", { name: "Save" })).toBeNull(),
    { timeout: 10000 },
  );
}

describe(
  "Conformity policy Edit keeps the target filter",
  { timeout: 30000 },
  () => {
    it("draws no classification as Any and an untouched Save sends nothing", async () => {
      h.filter = {};
      await openEdit();
      const sel = screen.getByDisplayValue(
        "Any (no filter)",
      ) as HTMLSelectElement;
      expect(sel.value).toBe("");
      await save();
      expect(h.update).not.toHaveBeenCalled();
    });

    it("keeps a subnet_role when only the description changes", async () => {
      h.filter = { classification: "hipaa_scope", subnet_role: "guest" };
      await openEdit();
      fireEvent.change(screen.getByDisplayValue("d"), {
        target: { value: "new" },
      });
      await save();
      expect(h.update).toHaveBeenCalledWith("p1", { description: "new" });
    });

    it("changing the classification keeps the other keys", async () => {
      h.filter = { classification: "hipaa_scope", subnet_role: "guest" };
      await openEdit();
      fireEvent.change(screen.getByDisplayValue("HIPAA scope"), {
        target: { value: "pci_scope" },
      });
      await save();
      expect(h.update).toHaveBeenCalledWith("p1", {
        target_filter: { classification: "pci_scope", subnet_role: "guest" },
      });
    });

    it("choosing Any removes only the classification key", async () => {
      h.filter = { classification: "hipaa_scope", subnet_role: "guest" };
      await openEdit();
      fireEvent.change(screen.getByDisplayValue("HIPAA scope"), {
        target: { value: "" },
      });
      await save();
      expect(h.update).toHaveBeenCalledWith("p1", {
        target_filter: { subnet_role: "guest" },
      });
    });
  },
);
