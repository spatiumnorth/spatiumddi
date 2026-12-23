/**
 * @vitest-environment jsdom
 *
 * #6036 — a failing forwarding target is announced to the users who may read
 * the targets, and nobody else is asked (#1864).
 */

import { act, cleanup, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";

const api = { failing: vi.fn(), permissions: vi.fn() };

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    settingsApi: {
      ...actual.settingsApi,
      listFailingAuditTargets: () => api.failing(),
    },
    authApi: {
      ...actual.authApi,
      myPermissions: () => api.permissions(),
    },
  };
});

import { FAILING_FORWARDS_KEY } from "@/lib/forwarding";

import { ForwardingFailureBanner } from "./ForwardingFailureBanner";

const FAILING = {
  id: "1",
  name: "mail relay",
  kind: "smtp",
  failing_since: "2026-12-21T10:00:00Z",
  last_error: "ConnectionRefusedError",
};

async function mount(superadmin: boolean) {
  api.permissions.mockResolvedValue({ is_superadmin: superadmin, grants: [] });
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <MemoryRouter>
        <ForwardingFailureBanner />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  await act(async () => {
    await new Promise((r) => setTimeout(r, 50));
  });
  return qc;
}

afterEach(() => {
  cleanup();
  api.failing.mockReset();
  api.permissions.mockReset();
});

describe("ForwardingFailureBanner", () => {
  it("names the target, links to it, and goes away by itself", async () => {
    api.failing.mockResolvedValue([FAILING]);
    const qc = await mount(true);
    const notice = await screen.findByRole("status");
    expect(notice.textContent).toContain('failing for "mail relay" since');
    expect(
      screen.getByRole("link", { name: "See why" }).getAttribute("href"),
    ).toBe("/settings?section=audit-forward");

    api.failing.mockResolvedValue([]);
    await act(async () => {
      await qc.invalidateQueries({ queryKey: FAILING_FORWARDS_KEY });
    });
    await waitFor(() => expect(screen.queryByRole("status")).toBeNull());
  });

  it("shows nothing while nothing is failing", async () => {
    api.failing.mockResolvedValue([]);
    await mount(true);
    expect(screen.queryByRole("status")).toBeNull();
  });

  it("never asks for a user who may not read the targets", async () => {
    api.failing.mockResolvedValue([FAILING]);
    await mount(false);
    expect(api.failing).not.toHaveBeenCalled();
    expect(screen.queryByRole("status")).toBeNull();
  });
});
