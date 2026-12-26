/**
 * @vitest-environment jsdom
 *
 * What a press answers is in a live region, wherever it is drawn: Wake
 * Schedules (#5990), Network Tools and Plan allocation (#5989).
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";
import type { IPBlock } from "@/lib/api";

const SCHEDULE = {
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
  schedule_cron: null,
  timezone: "UTC",
  blackout_dates: null,
  active_from: null,
  active_until: null,
  calendar_id: null,
  calendar_mode: "none",
  calendar_match: null,
  vantage: { kind: "server", id: null },
  last_run_at: null,
  last_run_status: null,
  last_run_skip_reason: null,
  next_run_at: null,
};
const CALENDAR = {
  id: "c1",
  name: "School year",
  kind: "ical_url",
  url: "https://calendar.example/school.ics",
  username: null,
  enabled: true,
  last_synced_at: null,
  last_sync_status: null,
  last_sync_error: null,
  event_count: 0,
};

const m = vi.hoisted(() => ({
  update: vi.fn(),
  runNow: vi.fn(),
  sync: vi.fn(),
  macVendor: vi.fn(),
  whois: vi.fn(),
  plan: vi.fn(),
}));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    wakeSchedulesApi: {
      ...actual.wakeSchedulesApi,
      list: () => Promise.resolve([SCHEDULE]),
      previewScheduleTargets: () => new Promise(() => {}),
      listRuns: () => Promise.resolve([]),
      listCalendars: () => Promise.resolve([CALENDAR]),
      update: m.update,
      runNow: m.runNow,
      syncCalendarNow: m.sync,
    },
    networkToolsApi: {
      ...actual.networkToolsApi,
      macVendor: m.macVendor,
      whois: m.whois,
    },
    ipamApi: { ...actual.ipamApi, planBlockAllocation: m.plan },
  };
});

vi.mock("@/hooks/usePermissions", async () => ({
  ...(await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  )),
  usePermissions: () => ({ can: () => true, isSuperadmin: true }),
}));

const { WakeSchedulesPage } = await import("./WakeSchedulesPage");
const { NetworkToolsPage } = await import("./NetworkToolsPage");
const { PlanAllocationModal } =
  await import("@/components/ipam/PlanAllocationModal");

const refusal = (detail: string) => ({
  response: { status: 404, data: { detail } },
});

function show(ui: React.ReactNode) {
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter>{ui}</MemoryRouter>
    </QueryClientProvider>,
  );
  return userEvent.setup();
}

beforeEach(() => Object.values(m).forEach((f) => f.mockReset()));
afterEach(() => {
  cleanup();
  sessionStorage.clear();
});

describe("Wake Schedules answers (#5990)", () => {
  it("draws a repeated refusal again, so it is said again", async () => {
    m.update.mockRejectedValue(refusal("Schedule not found"));
    const user = show(<WakeSchedulesPage />);
    await user.click(await screen.findByLabelText("Disable"));
    const first = await screen.findByRole("alert");
    expect(first.textContent).toContain("Schedule not found");
    await user.click(screen.getByLabelText("Disable"));
    const second = await screen.findByRole("alert");
    expect(second.textContent).toContain("Schedule not found");
    expect(second).not.toBe(first);
  });

  it("draws a refusal of the dialog's own switch in the dialog", async () => {
    m.update.mockRejectedValue(refusal("Schedule not found"));
    const user = show(<WakeSchedulesPage />);
    await user.click(await screen.findByText("Classroom PCs"));
    const dialog = await screen.findByRole("dialog");
    await user.click(within(dialog).getByRole("button", { name: "Disable" }));
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toBe("Schedule not found");
    expect(dialog.contains(alert)).toBe(true);
  });

  it("says Run now's result as a status", async () => {
    m.runNow.mockResolvedValue({
      sent_count: 2,
      skipped_count: 0,
      failed_count: 0,
    });
    const user = show(<WakeSchedulesPage />);
    await user.click(await screen.findByRole("button", { name: "Run now" }));
    await user.click(await screen.findByRole("button", { name: "Wake now" }));
    expect((await screen.findByRole("status")).textContent).toContain(
      "Wake dispatched",
    );
  });

  it("says a calendar sync's result, and a failed one as an alert", async () => {
    m.sync.mockResolvedValueOnce({
      status: "success",
      total: 1,
      added: 1,
      removed: 0,
      error: null,
    });
    m.sync.mockResolvedValueOnce({
      status: "failed",
      total: 0,
      added: 0,
      removed: 0,
      error: "feed unreachable",
    });
    const user = show(<WakeSchedulesPage />);
    await user.click(screen.getByRole("tab", { name: /Calendars/ }));
    await user.click(await screen.findByRole("button", { name: "Sync now" }));
    expect((await screen.findByRole("status")).textContent).toContain(
      "Sync complete",
    );
    await user.click(screen.getByRole("button", { name: "Sync now" }));
    expect((await screen.findByRole("alert")).textContent).toContain(
      "feed unreachable",
    );
    expect(screen.queryByRole("status")).toBeNull();
  });
});

describe("Network Tools answers (#5989)", () => {
  it("says the MAC vendor table, and again on a second press", async () => {
    m.macVendor.mockImplementation(() =>
      Promise.resolve({
        oui_enabled: true,
        entries: [
          { mac: "00:00:5e:00:53:21", vendor: null, is_voip_phone: false },
        ],
      }),
    );
    const user = show(<NetworkToolsPage />);
    await user.click(screen.getByRole("button", { name: /MAC vendor/ }));
    await user.type(
      screen.getByLabelText("MAC addresses"),
      "00:00:5e:00:53:21",
    );
    await user.click(screen.getByRole("button", { name: /Run lookup/ }));
    const first = await screen.findByRole("status");
    expect(first.textContent).toContain("00:00:5e:00:53:21");
    await user.click(screen.getByRole("button", { name: /Run lookup/ }));
    expect(await screen.findByRole("status")).not.toBe(first);
  });

  it("says a tool that could not run once, as an alert", async () => {
    m.whois.mockResolvedValue({
      available: false,
      error: "whois is not installed",
      argv: ["whois"],
      stdout: "",
      stderr: "",
      exit_code: null,
      timed_out: false,
      duration_ms: null,
    });
    const user = show(<NetworkToolsPage />);
    await user.click(screen.getByRole("button", { name: /WHOIS/ }));
    await user.type(screen.getByLabelText("Query"), "example.com{Enter}");
    expect((await screen.findByRole("alert")).textContent).toBe(
      "whois is not installed",
    );
    expect(screen.queryByRole("status")).toBeNull();
  });
});

describe("Plan allocation's answer (#5989)", () => {
  it("is a status", async () => {
    m.plan.mockResolvedValue({
      allocations: [
        {
          network: "192.0.2.0/26",
          first: "192.0.2.0",
          last: "192.0.2.63",
          size: 64,
          size_exact: "64",
          prefix_len: 26,
        },
      ],
      unfulfilled: [],
      remaining_free: [],
    });
    const block = { id: "b1", network: "192.0.2.0/24" } as IPBlock;
    const user = show(<PlanAllocationModal block={block} onClose={() => {}} />);
    await user.click(screen.getByRole("button", { name: "Compute plan" }));
    expect((await screen.findByRole("status")).textContent).toContain(
      "192.0.2.0/26",
    );
  });
});
