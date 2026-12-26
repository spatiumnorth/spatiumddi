/**
 * @vitest-environment jsdom
 *
 * The Schedules tab banner's close button removes the banner it sits in;
 * focus goes to a control in the page, not the body (#5320).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const ROW = {
  id: "s1",
  name: "Classroom PCs",
  description: null,
  enabled: true,
  target_selector: {
    mode: "address_tags",
    tags: ["lab"],
    subnet_ids: [],
    address_ids: [],
  },
  schedule_cron: "0 7 * * 1-5",
  timezone: "Europe/Berlin",
  blackout_dates: null,
  active_from: null,
  active_until: null,
  calendar_id: null,
  calendar_mode: "none",
  calendar_match: null,
  vantage: { kind: "server", id: null },
  repeat_count: 2,
  repeat_interval_ms: 150,
  stagger_ms: 40,
  port: 9,
  verify_enabled: false,
  verify_wait_seconds: 60,
  verify_retries: 1,
  verify_alert_enabled: true,
  verify_method: "auto",
  last_run_at: null,
  last_run_status: null,
  last_run_skip_reason: null,
  last_target_count: null,
  next_run_at: null,
  created_by_user_id: null,
  created_at: "2026-01-01T00:00:00Z",
  modified_at: "2026-01-01T00:00:00Z",
};

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    wakeSchedulesApi: {
      ...actual.wakeSchedulesApi,
      list: () => Promise.resolve([ROW]),
      update: () =>
        Promise.reject({
          response: { status: 422, data: { detail: "Toggle refused." } },
        }),
      listRuns: () => Promise.resolve([]),
      listCalendars: () => Promise.resolve([]),
    },
  };
});

vi.mock("@/hooks/usePermissions", async () => ({
  ...(await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  )),
  usePermissions: () => ({ can: () => true, isSuperadmin: true }),
}));

const { WakeSchedulesPage } = await import("./WakeSchedulesPage");

afterEach(cleanup);

describe("Wake Schedules banner close (#5320)", () => {
  it("leaves focus inside the page when the banner goes", async () => {
    render(
      <main>
        <QueryClientProvider
          client={
            new QueryClient({ defaultOptions: { queries: { retry: false } } })
          }
        >
          <WakeSchedulesPage />
        </QueryClientProvider>
      </main>,
    );
    const user = userEvent.setup();
    await user.click(await screen.findByLabelText("Disable"));
    await screen.findByText(/Toggle refused/);
    // #5990 — the refusal is said, not only drawn.
    expect(screen.getByRole("alert").textContent).toMatch(/Toggle refused/);
    const close = screen.getByRole("button", { name: "✕" });
    close.focus();
    await user.keyboard("{Enter}");
    await waitFor(() =>
      expect(screen.queryByText(/Toggle refused/)).toBeNull(),
    );
    expect(document.activeElement).not.toBe(document.body);
    expect(document.activeElement?.closest("main")).not.toBeNull();
  });
});
