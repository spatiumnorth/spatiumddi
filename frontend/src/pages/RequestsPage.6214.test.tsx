/**
 * @vitest-environment jsdom
 *
 * What an approved request changed beyond what was asked is shown (#6214).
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

import type { ProvisioningRequest } from "@/lib/api";

const listPage = vi.fn();
const currentPreview = vi.fn();
const approve = vi.fn();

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
      approve: (...a: unknown[]) => approve(...a),
    },
  };
});

vi.mock("@/hooks/usePermissions", () => ({
  usePermissions: () => ({ can: () => true, isSuperadmin: false }),
}));

import RequestsPage from "./RequestsPage";

function req(over: Partial<ProvisioningRequest>): ProvisioningRequest {
  return {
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
    ...over,
  };
}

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
  for (const m of [listPage, currentPreview, approve]) m.mockReset();
});

const NOTE = "The status of 10.0.0.5 was changed from reserved.";
const done = req({
  state: "executed",
  result: { id: "s1", warnings: [NOTE] },
});

const preview = {
  preview_text: "publishes A h.z1.test",
  ok: true,
  detail: null,
  changed: false,
};

async function approveFirst() {
  fireEvent.click(await screen.findByRole("button", { name: "Approve" }));
  const button = await screen.findByRole("button", {
    name: "Approve and provision",
  });
  await waitFor(() => expect(button).toHaveProperty("disabled", false));
  fireEvent.click(button);
}

describe("what an approval changed (#6214)", () => {
  it("is shown on the request's row", async () => {
    listPage.mockResolvedValue({ items: [done], total: 1 });
    renderPage();
    expect(await screen.findByText(NOTE)).toBeTruthy();
  });

  it("is shown to the approver before the dialog closes", async () => {
    listPage.mockResolvedValue({ items: [req({})], total: 1 });
    currentPreview.mockResolvedValue(preview);
    approve.mockResolvedValue(done);
    renderPage();
    await approveFirst();
    expect(await screen.findByText(NOTE)).toBeTruthy();
    expect(screen.getByRole("dialog").textContent).toContain(NOTE);
    expect(
      screen.queryByRole("button", { name: "Approve and provision" }),
    ).toBeNull();
    // The dialog's own × is a second "Close".
    fireEvent.click(screen.getAllByRole("button", { name: "Close" }).at(-1)!);
    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  });

  it.each([null, {}, { warnings: [] }, { warnings: "x" }])(
    "closes the dialog as before for a result of %j",
    async (result) => {
      listPage.mockResolvedValue({ items: [req({})], total: 1 });
      currentPreview.mockResolvedValue(preview);
      approve.mockResolvedValue(req({ state: "executed", result }));
      renderPage();
      await approveFirst();
      await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
      expect(screen.queryByTestId("result-warnings")).toBeNull();
    },
  );
});
