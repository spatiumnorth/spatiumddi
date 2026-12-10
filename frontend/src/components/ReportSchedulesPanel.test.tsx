/**
 * @vitest-environment jsdom
 *
 * Scheduled report email panel (#4494): hidden without read on
 * report_schedule, lists schedules, "Send now" calls the API and shows the
 * outcome, and New schedule is disabled without write.
 */
import { cleanup, fireEvent, render, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

let grants: unknown[] = [];
const sendNow = vi.fn();
const sched = {
  id: "s1",
  name: "Weekly subnets",
  report_kind: "top_subnets_by_utilization",
  format: "csv",
  cadence: "weekly",
  day_of_week: 0,
  day_of_month: null,
  hour_utc: 6,
  recipients: ["ops@example.com"],
  smtp_target_id: "t1",
  owner_user_id: "u1",
  enabled: true,
  next_run_at: null,
  last_run_at: null,
  last_status: null,
  last_error: null,
  created_at: "2026-12-10T00:00:00Z",
  modified_at: "2026-12-10T00:00:00Z",
};

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    authApi: {
      ...actual.authApi,
      myPermissions: () => Promise.resolve({ is_superadmin: false, grants }),
    },
    reportSchedulesApi: {
      list: () => Promise.resolve({ total: 1, items: [sched] }),
      kinds: () =>
        Promise.resolve([
          {
            kind: "top_subnets_by_utilization",
            label: "Top subnets by utilization",
            permission: "read:subnet",
          },
        ]),
      smtpTargets: () => Promise.resolve([]),
      sendNow: (id: string) => sendNow(id),
    },
  };
});

const { ReportSchedulesPanel } = await import("./ReportSchedulesPanel");

function show() {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <ReportSchedulesPanel />
    </QueryClientProvider>,
  );
}

beforeEach(() => sendNow.mockReset());
afterEach(cleanup);

describe("ReportSchedulesPanel", () => {
  it("renders nothing without read on report_schedule", async () => {
    grants = [{ action: "read", resource_type: "subnet", resource_id: null }];
    const { container } = show();
    await new Promise((r) => setTimeout(r, 100));
    expect(container.textContent).toBe("");
  });

  it("lists schedules, sends now, and gates New schedule on write", async () => {
    grants = [
      { action: "read", resource_type: "report_schedule", resource_id: null },
    ];
    const { findByText, getByLabelText, getByText } = show();
    await findByText("Weekly subnets");
    expect(document.body.textContent).toContain("Weekly, Monday 06:00 UTC");
    expect(document.body.textContent).toContain("Top subnets by utilization");
    expect(
      getByText("New schedule").closest("button")?.hasAttribute("disabled"),
    ).toBe(true);
    expect(
      getByLabelText("Send Weekly subnets now").hasAttribute("disabled"),
    ).toBe(true);
  });

  it("Send now reports the outcome", async () => {
    grants = [
      { action: "read", resource_type: "report_schedule", resource_id: null },
      { action: "write", resource_type: "report_schedule", resource_id: null },
    ];
    sendNow.mockResolvedValue({ status: "denied", error: "no grant" });
    const { findByLabelText } = show();
    fireEvent.click(await findByLabelText("Send Weekly subnets now"));
    await waitFor(() =>
      expect(document.body.textContent).toContain(
        "Report not sent (denied): no grant",
      ),
    );
    expect(sendNow).toHaveBeenCalledWith("s1");
  });
});
