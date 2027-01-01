/**
 * @vitest-environment jsdom
 *
 * The Compliance tab asks for its own alerts, so newer alerts of other kinds
 * do not make it say that nothing in scope was changed (#6811).
 */
import { act, cleanup, render } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

const calls: Record<string, (...a: never[]) => Promise<unknown>> = {};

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
                  Promise.resolve({
                    is_superadmin: false,
                    grants: [
                      { action: "read", resource_type: "*", resource_id: null },
                    ],
                  });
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
  localStorage.clear();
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
  // The events are asked for once the rules are in, a render later each.
  for (const ms of [400, 100, 100]) {
    await act(async () => {
      await new Promise((r) => setTimeout(r, ms));
    });
  }
  return document.body.textContent ?? "";
}

const event = (id: string, subject_type: string, subject_display: string) => ({
  id,
  rule_id: "r1",
  subject_type,
  subject_id: id,
  subject_display,
  severity: "warning",
  message: subject_display,
  fired_at: "2026-12-01T00:00:00Z",
  resolved_at: null,
});

describe("compliance-change events behind newer alerts (#6811)", () => {
  it("lists the change when the newest alerts are all of other kinds", async () => {
    calls["alertsApi.listRules"] = () =>
      Promise.resolve([
        { id: "r1", name: "PCI changes", rule_type: "compliance_change" },
      ]);
    // As the server answers: the rule filter before the window.
    calls["alertsApi.listEvents"] = (params?: { rule_id?: string }) =>
      Promise.resolve(
        params?.rule_id === "r1"
          ? [event("old", "audit:subnet", "the PCI subnet edit")]
          : Array.from({ length: 200 }, (_, i) =>
              event(`n${i}`, "subnet", `other ${i}`),
            ),
      );
    const text = await show("compliance");
    expect(text).toContain("the PCI subnet edit");
    expect(text).not.toContain("No compliance-change events");
  });
});
