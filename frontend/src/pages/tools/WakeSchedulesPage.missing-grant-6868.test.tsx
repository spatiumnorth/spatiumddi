/**
 * @vitest-environment jsdom
 *
 * #6868: waking a host takes write on subnets on top of the right to use the
 * scheduler. The dialog, the list, Run now, its result and History say so.
 */
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { MemoryRouter } from "react-router-dom";

const SCHEDULE = {
  id: "s1",
  name: "Lab PCs",
  description: null,
  enabled: true,
  target_selector: {
    mode: "address_tags",
    tags: ["wake:lab"],
    subnet_ids: [],
    address_ids: [],
  },
  schedule_cron: "0 7 * * *",
  timezone: "UTC",
  blackout_dates: null,
  active_from: null,
  active_until: null,
  calendar_id: null,
  calendar_mode: "none",
  calendar_match: null,
  vantage: { kind: "server", id: null },
  repeat_count: 2,
  repeat_interval_ms: 100,
  stagger_ms: 0,
  port: 9,
  verify_enabled: false,
  verify_wait_seconds: 90,
  verify_retries: 1,
  verify_alert_enabled: true,
  verify_method: "auto",
  last_run_at: null,
  last_run_status: "skipped",
  last_run_skip_reason: "no_permission",
  next_run_at: null,
  created_by_user_id: "u1",
};

const RUN = {
  id: "r1",
  schedule_id: "s1",
  trigger: "schedule",
  started_at: "2026-12-28T07:00:00Z",
  finished_at: "2026-12-28T07:00:00Z",
  status: "skipped",
  skip_reason: "no_permission",
  target_count: 0,
  sent_count: 0,
  skipped_count: 1,
  failed_count: 0,
  verify_state: "none",
  verified_count: 0,
  unverified_count: 0,
  triggered_by_user_id: null,
  error: null,
  created_at: "2026-12-28T07:00:00Z",
};

const preview = (missing: string | null) => ({
  matched_count: 1,
  wake_count: missing ? 0 : 1,
  skipped_count: missing ? 1 : 0,
  mac_less_count: 0,
  missing_permission: missing,
  no_permission_count: missing ? 1 : 0,
  sample: [],
  skipped_sample: [],
  suggested_stagger_ms: 0,
  next_run_at: null,
  gate_verdict: null,
});

const m = vi.hoisted(() => ({
  subnetWrite: true,
  callerMissing: null as string | null,
  ownerMissing: null as string | null,
  runNow: vi.fn(),
}));

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    wakeSchedulesApi: {
      ...actual.wakeSchedulesApi,
      list: () => Promise.resolve([SCHEDULE]),
      previewScheduleTargets: () => Promise.resolve(preview(m.ownerMissing)),
      previewTargets: () => Promise.resolve(preview(m.callerMissing)),
      listRuns: () => Promise.resolve([RUN]),
      listCalendars: () => Promise.resolve([]),
      runNow: m.runNow,
    },
  };
});

vi.mock("@/hooks/usePermissions", async () => ({
  ...(await vi.importActual<typeof import("@/hooks/usePermissions")>(
    "@/hooks/usePermissions",
  )),
  usePermissions: () => ({
    can: (action: string, type: string) =>
      !(action === "write" && type === "subnet") || m.subnetWrite,
    isSuperadmin: false,
  }),
}));

const { WakeSchedulesPage } = await import("./WakeSchedulesPage");

function show() {
  render(
    <QueryClientProvider
      client={
        new QueryClient({ defaultOptions: { queries: { retry: false } } })
      }
    >
      <MemoryRouter>
        <WakeSchedulesPage />
      </MemoryRouter>
    </QueryClientProvider>,
  );
  return userEvent.setup();
}

beforeEach(() => {
  m.subnetWrite = true;
  m.callerMissing = null;
  m.ownerMissing = null;
  m.runNow.mockReset();
});
afterEach(() => {
  cleanup();
  sessionStorage.clear();
});

describe("Wake Schedules without write on subnets (#6868)", () => {
  it("switches Run now off with the reason, and leaves New and Enable", async () => {
    m.subnetWrite = false;
    show();
    const run = await screen.findByRole("button", { name: "Run now" });
    expect((run as HTMLButtonElement).disabled).toBe(true);
    expect(run.getAttribute("title")).toBe(
      "Run now wakes with your rights: requires write on subnets",
    );
    for (const name of ["New schedule", "Disable"]) {
      const button = screen.getByRole("button", { name: new RegExp(name) });
      expect((button as HTMLButtonElement).disabled).toBe(false);
    }
  });

  it("names the grant in the list when the owner lacks it", async () => {
    m.ownerMissing = "write on subnet";
    show();
    expect(
      await screen.findByText(
        /none will wake on schedule: the owner lacks write/,
      ),
    ).toBeTruthy();
    expect(screen.getByText("skip: no write on subnets")).toBeTruthy();
  });

  it("names the grant in the New schedule dialog and lets it save", async () => {
    m.callerMissing = "write on subnet";
    const user = show();
    await user.click(
      await screen.findByRole("button", { name: /New schedule/ }),
    );
    const dialog = await screen.findByRole("dialog");
    await user.selectOptions(
      within(dialog).getByLabelText("Match hosts"),
      "subnet_tags",
    );
    await user.type(within(dialog).getByLabelText("Name"), "Lab");
    await user.type(
      within(dialog).getByPlaceholderText(/tag/i),
      "wake:lab{Enter}",
    );
    expect(
      await within(dialog).findByText(
        /1 host matches, but you need write on subnets to wake it\. You can still create/,
      ),
    ).toBeTruthy();
    const save = within(dialog).getByRole("button", {
      name: "Create schedule",
    });
    expect((save as HTMLButtonElement).disabled).toBe(false);
  });

  it("says in the Edit dialog that the owner's runs are not affected", async () => {
    m.callerMissing = "write on subnet";
    const user = show();
    await user.click(await screen.findByRole("button", { name: "Edit" }));
    const dialog = await screen.findByRole("dialog");
    expect(
      await within(dialog).findByText(/owner's rights, and are not affected/),
    ).toBeTruthy();
  });

  it("says that Run now sent nothing, and why", async () => {
    // The page's own read of the rights can be minutes old.
    m.runNow.mockResolvedValue({ ...RUN, trigger: "manual" });
    const user = show();
    await user.click(await screen.findByRole("button", { name: "Run now" }));
    await user.click(await screen.findByRole("button", { name: "Wake now" }));
    expect((await screen.findByRole("alert")).textContent).toContain(
      "Nothing was sent: waking a host takes write on subnets",
    );
  });

  it("names the grant in History", async () => {
    const user = show();
    await user.click(screen.getByRole("tab", { name: /History/ }));
    expect(await screen.findByText("(no write on subnets)")).toBeTruthy();
  });
});
