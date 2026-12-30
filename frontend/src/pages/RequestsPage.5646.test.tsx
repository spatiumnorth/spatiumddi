/**
 * @vitest-environment jsdom
 *
 * The Approve dialog's refusal and "changed" lines are announced when they
 * are drawn (#5646): a role on the element that is inserted by the answer.
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

import type { ProvisioningRequest } from "@/lib/api";

const listPage = vi.fn();
const currentPreview = vi.fn();

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: { ...actual.authApi, me: async () => ({ id: "u9" }) },
    requestsApi: {
      ...actual.requestsApi,
      listPage: (...a: unknown[]) => listPage(...a),
      catalog: async () => [],
      currentPreview: (...a: unknown[]) => currentPreview(...a),
    },
  };
});

vi.mock("@/hooks/usePermissions", () => ({
  usePermissions: () => ({ can: () => true, isSuperadmin: false }),
}));

import RequestsPage from "./RequestsPage";

const REQ = {
  id: "r1",
  operation: "create_ip_address",
  resource_type: "ip_address",
  resource_display: "10.0.0.5",
  args: {},
  preview_text: "publishes A h.z1.test",
  justification: null,
  state: "pending",
  requested_by_user_id: "u1",
  requested_by_display: "alice",
  decided_by_user_id: null,
  decided_by_display: null,
  decision_note: null,
  result: null,
  error: null,
  expires_at: "2026-12-01T00:00:00Z",
  decided_at: null,
  executed_at: null,
  created_at: "2026-10-01T00:00:00Z",
  modified_at: "2026-10-01T00:00:00Z",
  can_approve: true,
  approve_blocked_reason: null,
} as ProvisioningRequest;

function renderPage() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <RequestsPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
}

afterEach(() => {
  cleanup();
  for (const m of [listPage, currentPreview]) m.mockReset();
});

async function open() {
  listPage.mockResolvedValue({ items: [REQ], total: 1 });
  renderPage();
  fireEvent.click(await screen.findByRole("button", { name: "Approve" }));
}

describe("the Approve dialog announces its re-check answer (#5646)", () => {
  it("a refused re-check is an alert, inserted when the answer lands", async () => {
    currentPreview.mockResolvedValue({
      preview_text: "publishes A h.z1.test",
      ok: false,
      detail: "Subnet 10.0.0.0/24 not found",
      changed: false,
    });
    await open();
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain(
      "This can no longer be provisioned as requested:",
    );
    expect(alert.textContent).toContain("Subnet 10.0.0.0/24 not found");
    expect(alert.textContent).toContain(
      "Approving will mark the request failed",
    );
  });

  it("a changed request is a status, not an alert", async () => {
    currentPreview.mockResolvedValue({
      preview_text: "publishes A h2.z1.test",
      ok: true,
      detail: null,
      changed: true,
    });
    await open();
    const status = await screen.findByRole("status");
    expect(status.textContent).toContain("This request changed since");
    expect(screen.queryByRole("alert")).toBeNull();
  });

  it("an answer that is fine announces nothing", async () => {
    currentPreview.mockResolvedValue({
      preview_text: "publishes A h.z1.test",
      ok: true,
      detail: null,
      changed: false,
    });
    await open();
    await screen.findAllByText(/publishes A h\.z1\.test/);
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.queryByRole("status")).toBeNull();
  });
});
