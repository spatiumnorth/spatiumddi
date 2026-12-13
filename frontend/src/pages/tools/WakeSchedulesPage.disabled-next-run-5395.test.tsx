/**
 * @vitest-environment jsdom
 *
 * A disabled schedule is never swept, so the table shows no Next run (#5395).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

const ROW: Record<string, unknown> = {
  id: "s1",
  name: "Classroom PCs",
  description: null,
  enabled: false,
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
  next_run_at: "2030-01-01T07:00:00Z",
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

describe("Wake Schedules Next run (#5395)", () => {
  it("shows a dash, not a time, for a disabled schedule", async () => {
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <WakeSchedulesPage />
      </QueryClientProvider>,
    );
    const row = (await screen.findByText("Classroom PCs")).closest("tr")!;
    expect(row.textContent).not.toMatch(/2030/);
    expect(row.textContent).toContain("—");
  });

  it("shows a dash in the detail's Next run field", async () => {
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <WakeSchedulesPage />
      </QueryClientProvider>,
    );
    fireEvent.click(await screen.findByText("Classroom PCs"));
    const field = (await screen.findByText("Next run")).parentElement!;
    expect(field.textContent).not.toMatch(/2030/);
    expect(field.textContent).toBe("Next run—");
  });
});
