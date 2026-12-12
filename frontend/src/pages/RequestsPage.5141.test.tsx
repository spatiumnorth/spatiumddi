/**
 * @vitest-environment jsdom
 *
 * The Approve dialog says when it cannot re-check, and holds the approval (#5141).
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

function confirm(): HTMLButtonElement {
  return screen.getByRole("button", {
    name: /Approve and provision|Working/,
  }) as HTMLButtonElement;
}

describe("the Approve dialog when the re-check cannot be read (#5141)", () => {
  it("says so and holds Approve when the read fails", async () => {
    listPage.mockResolvedValue({ items: [REQ], total: 1 });
    currentPreview.mockRejectedValue(new Error("network down"));
    renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "Approve" }));
    expect(await screen.findByText(/Couldn't re-check/)).toBeTruthy();
    expect(confirm().disabled).toBe(true);
  });

  it("holds Approve while the read has not answered", async () => {
    listPage.mockResolvedValue({ items: [REQ], total: 1 });
    currentPreview.mockReturnValue(new Promise(() => {}));
    renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "Approve" }));
    expect(await screen.findByText(/Checking what approving/)).toBeTruthy();
    expect(confirm().disabled).toBe(true);
  });

  it("enables Approve once the read answers", async () => {
    listPage.mockResolvedValue({ items: [REQ], total: 1 });
    currentPreview.mockResolvedValue({
      preview_text: "publishes A h.z1.test",
      ok: true,
      detail: null,
      changed: false,
    });
    renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "Approve" }));
    await screen.findAllByText(/publishes A h\.z1\.test/);
    await vi.waitFor(() => expect(confirm().disabled).toBe(false));
  });

  it("offers Retry after a failure that may heal", async () => {
    listPage.mockResolvedValue({ items: [REQ], total: 1 });
    currentPreview.mockRejectedValue(new Error("network down"));
    renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "Approve" }));
    await screen.findByText(/Couldn't re-check/);
    expect(screen.getByRole("button", { name: "Retry" })).toBeTruthy();
  });

  it("says a refused re-check is final, with no Retry, and holds Approve", async () => {
    listPage.mockResolvedValue({ items: [REQ], total: 1 });
    currentPreview.mockRejectedValue({
      isAxiosError: true,
      message: "Request failed with status code 404",
      response: { status: 404, data: { detail: "Request not found" } },
    });
    renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "Approve" }));
    expect(
      await screen.findByText(/cannot be approved from here/),
    ).toBeTruthy();
    expect(screen.getByText(/Request not found/)).toBeTruthy();
    expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
    expect(confirm().disabled).toBe(true);
  });

  it("keeps Reject usable whatever the re-check does", async () => {
    listPage.mockResolvedValue({ items: [REQ], total: 1 });
    currentPreview.mockRejectedValue(new Error("network down"));
    renderPage();
    fireEvent.click(await screen.findByRole("button", { name: "Reject" }));
    const reject = (await screen.findByRole("button", {
      name: "Reject request",
    })) as HTMLButtonElement;
    expect(reject.disabled).toBe(false);
    expect(screen.queryByText(/Couldn't re-check|Checking what/)).toBeNull();
    expect(currentPreview).not.toHaveBeenCalled();
  });
});
