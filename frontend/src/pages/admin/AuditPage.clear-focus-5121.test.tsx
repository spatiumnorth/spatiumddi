/**
 * @vitest-environment jsdom
 *
 * The Audit log's "Clear all filters" X removes itself; focus goes to a
 * control in the page, not the body (#5121).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const entry = vi.hoisted(() => ({
  id: "e1",
  timestamp: "2026-10-16T10:00:00.000Z",
  user_display_name: "alice",
  auth_source: "local",
  action: "appliance.upgrade_scheduled",
  resource_type: "appliance",
  resource_id: "a1",
  resource_display: "node-1",
  result: "success",
  source_ip: null,
}));

const get = vi.fn();

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    auditApi: {
      ...actual.auditApi,
      list: vi.fn().mockResolvedValue({ total: 1, items: [entry] }),
      integrity: vi.fn().mockResolvedValue({
        ok: true,
        rows_checked: 1,
        breaks: [],
      }),
      get: (id: string) => get(id),
      facets: vi.fn().mockResolvedValue({
        actions: ["appliance.self_bootstrap_minted", "dns.server.approve"],
        resource_types: ["pairing_code", "platform_settings"],
      }),
    },
  };
});

import { AuditPage } from "./AuditPage";

afterEach(cleanup);

describe("Audit log Clear all filters (#5121)", () => {
  it("leaves focus inside the page when the X removes itself", async () => {
    render(
      <main>
        <QueryClientProvider client={new QueryClient()}>
          <AuditPage />
        </QueryClientProvider>
      </main>,
    );
    const user = userEvent.setup();
    const box = (await screen.findAllByPlaceholderText("Filter…"))[0];
    await user.type(box, "alice");
    const clear = await screen.findByTitle("Clear all filters");
    clear.focus();
    await user.keyboard("{Enter}");
    expect(screen.queryByTitle("Clear all filters")).toBeNull();
    expect(document.activeElement).not.toBe(document.body);
    expect(document.activeElement?.closest("main")).not.toBeNull();
  });
});
