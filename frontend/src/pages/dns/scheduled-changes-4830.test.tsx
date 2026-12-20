/**
 * @vitest-environment jsdom
 *
 * #4830: scheduling a record change. The form checks what the server would
 * refuse and sends the local time as UTC; the zone's list shows each state and
 * offers Cancel on a pending change only.
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ReactNode } from "react";

import type { DNSScheduledChange } from "@/lib/api";
import { ScheduledChangesPanel } from "./ScheduledChanges";
import {
  buildScheduleBody,
  localToUtcIso,
  validateSchedule,
  type ScheduleForm,
} from "./scheduledChangesForm";

const list = vi.fn();
const cancel = vi.fn();
vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dnsApi: {
      ...actual.dnsApi,
      listScheduledChanges: (...a: unknown[]) => list(...a),
      cancelScheduledChange: (...a: unknown[]) => cancel(...a),
    },
  };
});

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

const wrap = (ui: ReactNode) => (
  <QueryClientProvider client={new QueryClient()}>{ui}</QueryClientProvider>
);

const base: ScheduleForm = {
  kind: "create",
  when: "2099-01-01T02:00",
  name: "www",
  recordType: "A",
  value: "192.0.2.1",
  ttl: "",
  priority: "",
  weight: "",
  port: "",
};

describe("schedule form validation", () => {
  it("refuses what the server would, in order", () => {
    expect(validateSchedule({ ...base, when: "" })).toMatch(/date and time/);
    expect(validateSchedule({ ...base, when: "2001-01-01T00:00" })).toMatch(
      /future/,
    );
    expect(validateSchedule({ ...base, ttl: "abc" })).toMatch(/TTL/);
    expect(validateSchedule({ ...base, name: " " })).toMatch(/name/);
    expect(validateSchedule({ ...base, value: "" })).toMatch(/value/);
    expect(
      validateSchedule({ ...base, kind: "update", value: "", ttl: "" }),
    ).toMatch(/value or the TTL/);
    expect(validateSchedule(base)).toBeNull();
    expect(
      validateSchedule({ ...base, kind: "delete", name: "", value: "" }),
    ).toBeNull();
  });

  it("sends the local wall-clock time as a UTC instant", () => {
    const iso = localToUtcIso("2099-01-01T02:00") as string;
    expect(iso.endsWith("Z")).toBe(true);
    expect(new Date(iso).getTime()).toBe(
      new Date("2099-01-01T02:00").getTime(),
    );
    expect(localToUtcIso("")).toBeNull();
    expect(buildScheduleBody(base, null)).toMatchObject({
      action: "create",
      scheduled_at: iso,
      record: { name: "www", record_type: "A", value: "192.0.2.1" },
    });
    const rec = { id: "r1" } as never;
    expect(buildScheduleBody({ ...base, kind: "delete" }, rec)).toEqual({
      action: "delete",
      scheduled_at: iso,
      record_id: "r1",
    });
  });
});

describe("MX / SRV structured fields (#5683)", () => {
  it("sends priority for an MX and all three for an SRV", () => {
    const mx = {
      ...base,
      recordType: "mx",
      value: "mail.example.",
      priority: "20",
    };
    expect(validateSchedule(mx)).toBeNull();
    expect(buildScheduleBody(mx, null)).toMatchObject({
      record: { record_type: "MX", priority: 20 },
    });
    const srv = {
      ...base,
      recordType: "SRV",
      value: "sip.example.",
      priority: "1",
      weight: "5",
      port: "5060",
    };
    expect(validateSchedule(srv)).toBeNull();
    expect(buildScheduleBody(srv, null)).toMatchObject({
      record: { priority: 1, weight: 5, port: 5060 },
    });
    expect(validateSchedule({ ...srv, port: "" })).toMatch(
      /SRV records require/,
    );
    expect(validateSchedule({ ...mx, priority: "x" })).toMatch(/Priority/);
    expect(validateSchedule({ ...mx, priority: "70000" })).toMatch(/65535/);
    expect(validateSchedule({ ...srv, port: "70000" })).toMatch(/Port.*65535/);
  });

  it("drops struct fields a type does not use", () => {
    const body = buildScheduleBody(
      { ...base, priority: "5", port: "80" },
      null,
    );
    expect(body.record).not.toHaveProperty("priority");
    expect(body.record).not.toHaveProperty("port");
  });

  it("updates only a changed priority", () => {
    const rec = { id: "r1", record_type: "MX", priority: 10 } as never;
    const f = { ...base, kind: "update" as const, value: "", priority: "10" };
    expect(validateSchedule(f, new Date(), rec)).toMatch(
      /Change the value or the TTL/,
    );
    const g = { ...f, priority: "30" };
    expect(validateSchedule(g, new Date(), rec)).toBeNull();
    expect(buildScheduleBody(g, rec)).toMatchObject({
      changes: { priority: 30 },
    });
  });
});

const change = (over: Partial<DNSScheduledChange>): DNSScheduledChange => ({
  id: "c",
  zone_id: "z",
  record_id: null,
  action: "create",
  payload: {},
  record_label: "www.example. A",
  scheduled_at: "2099-01-01T02:00:00Z",
  state: "pending",
  result_message: null,
  started_at: null,
  finished_at: null,
  created_by_user_id: null,
  created_by_display: "x",
  created_at: "2099-01-01T00:00:00Z",
  modified_at: "2099-01-01T00:00:00Z",
  ...over,
});

describe("scheduled changes list", () => {
  it("shows every state and cancels only a pending one", async () => {
    const all = [
      change({ id: "p", state: "pending", record_label: "a.example. A" }),
      change({ id: "d", state: "executed", record_label: "b.example. A" }),
      change({
        id: "f",
        state: "failed",
        record_label: "c.example. A",
        result_message: "Refused: twin",
      }),
      change({ id: "x", state: "cancelled", record_label: "d.example. A" }),
    ];
    list.mockImplementation(
      async (_g: string, _z: string, p: { state?: string }) => {
        const items = p.state === "pending" ? all.slice(0, 1) : all;
        return { items, total: items.length, page: 1, page_size: 100 };
      },
    );
    cancel.mockResolvedValue({});
    render(
      wrap(
        <ScheduledChangesPanel
          groupId="g"
          zoneId="z"
          canWrite
          onSchedule={() => {}}
        />,
      ),
    );
    expect(await screen.findByText("a.example. A")).toBeTruthy();
    expect(screen.getByText("1 pending change")).toBeTruthy();
    expect(screen.getByText("Refused: twin")).toBeTruthy();
    expect(screen.getAllByRole("button", { name: "Cancel" })).toHaveLength(1);

    await userEvent.click(screen.getByRole("button", { name: "Cancel" }));
    await userEvent.click(
      await screen.findByRole("button", { name: "Cancel change" }),
    );
    await waitFor(() => expect(cancel).toHaveBeenCalledWith("g", "z", "p"));
  });

  it("lists a pending change behind a long history of finished ones (#5699)", async () => {
    const finished = Array.from({ length: 100 }, (_, i) =>
      change({
        id: `c${i}`,
        state: "cancelled",
        record_label: `old${i}.example. A`,
      }),
    );
    const late = change({
      id: "late",
      state: "pending",
      record_label: "late.example. A",
    });
    list.mockImplementation(
      async (_g: string, _z: string, p: { state?: string }) =>
        p.state === "pending"
          ? { items: [late], total: 1, page: 1, page_size: 1000 }
          : { items: finished, total: 111, page: 1, page_size: 100 },
    );
    render(
      wrap(
        <ScheduledChangesPanel
          groupId="g"
          zoneId="z"
          canWrite
          onSchedule={() => {}}
        />,
      ),
    );
    expect(await screen.findByText("late.example. A")).toBeTruthy();
    expect(screen.getByText("1 pending change")).toBeTruthy();
    expect(screen.getAllByRole("button", { name: "Cancel" })).toHaveLength(1);
    // The finished ones are asked for latest first, and the rest is one click away.
    expect(list).toHaveBeenCalledWith(
      "g",
      "z",
      expect.objectContaining({ newest_first: true }),
    );
    expect(screen.getByRole("button", { name: "Show more" })).toBeTruthy();
  });

  it("pages through every pending change past the page-size cap (#5699)", async () => {
    const mk = (a: number, b: number) =>
      Array.from({ length: b - a }, (_, i) =>
        change({ id: `p${a + i}`, record_label: `p${a + i}.example. A` }),
      );
    list.mockImplementation(
      async (_g: string, _z: string, p: { state?: string; page?: number }) =>
        p.state === "pending"
          ? p.page === 2
            ? { items: mk(1000, 1005), total: 1005, page: 2, page_size: 1000 }
            : { items: mk(0, 1000), total: 1005, page: 1, page_size: 1000 }
          : { items: [], total: 1005, page: 1, page_size: 100 },
    );
    render(
      wrap(
        <ScheduledChangesPanel
          groupId="g"
          zoneId="z"
          canWrite
          onSchedule={() => {}}
        />,
      ),
    );
    expect(await screen.findByText("p1004.example. A")).toBeTruthy();
    expect(screen.getByText("1005 pending changes")).toBeTruthy();
  });

  it("hides the actions from a reader", async () => {
    list.mockResolvedValue({
      items: [change({})],
      total: 1,
      page: 1,
      page_size: 100,
    });
    render(
      wrap(
        <ScheduledChangesPanel
          groupId="g"
          zoneId="z"
          canWrite={false}
          onSchedule={() => {}}
        />,
      ),
    );
    await screen.findByText("www.example. A");
    expect(screen.queryByRole("button", { name: "Cancel" })).toBeNull();
    expect(
      screen.queryByRole("button", { name: "Schedule change" }),
    ).toBeNull();
  });

  it.each([
    [
      false,
      "No changes scheduled. Scheduling a change needs write permission on DNS records.",
    ],
    [
      true,
      "No changes scheduled. Use a record's menu to schedule an update or deactivation, or Schedule change to activate a new record.",
    ],
  ])(
    "words the empty line by the write gate (#5769), write=%s",
    async (w, want) => {
      list.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 100 });
      render(
        wrap(
          <ScheduledChangesPanel
            groupId="g"
            zoneId="z"
            canWrite={w}
            onSchedule={() => {}}
          />,
        ),
      );
      await screen.findByText(/No changes scheduled\./);
      expect(document.body.textContent).toContain(want);
      if (!w) expect(document.body.textContent).not.toContain("record's menu");
    },
  );
});
