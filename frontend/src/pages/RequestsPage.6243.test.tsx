/**
 * @vitest-environment jsdom
 *
 * The DHCP reservation warning stored with an approved request is shown (#6243).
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

describe("the DHCP reservation warning of an approval (#6243)", () => {
  const DHCP =
    "No DHCP scope serves 10.0.0.5 — no reservation was created. Create a scope for this subnet to pin the reservation.";
  const warned = req({
    state: "executed",
    result: { id: "s1", dhcp_static_warning: DHCP },
  });

  it("is shown on the request's row, also to the requester", async () => {
    listPage.mockResolvedValue({
      items: [{ ...warned, requested_by_user_id: "u9", can_approve: false }],
      total: 1,
    });
    renderPage();
    expect(await screen.findByText(DHCP)).toBeTruthy();
  });

  it("is shown to the approver before the dialog closes", async () => {
    listPage.mockResolvedValue({ items: [req({})], total: 1 });
    currentPreview.mockResolvedValue(preview);
    approve.mockResolvedValue(warned);
    renderPage();
    await approveFirst();
    expect(await screen.findByText(DHCP)).toBeTruthy();
    expect(screen.getByRole("dialog").textContent).toContain(DHCP);
  });

  it("is listed after the other warnings", async () => {
    listPage.mockResolvedValue({
      items: [
        req({
          state: "executed",
          result: { warnings: [NOTE], dhcp_static_warning: DHCP },
        }),
      ],
      total: 1,
    });
    renderPage();
    const list = await screen.findByTestId("result-warnings");
    expect([...list.children].map((c) => c.textContent)).toEqual([NOTE, DHCP]);
  });

  it("shows a DNS record's zone warning (result.warning) too", async () => {
    const zone = "Name server ns1.z1.test. has no address record in the zone.";
    listPage.mockResolvedValue({
      items: [req({ state: "executed", result: { id: "r1", warning: zone } })],
      total: 1,
    });
    renderPage();
    expect(await screen.findByText(zone)).toBeTruthy();
  });
});
