/**
 * @vitest-environment jsdom
 *
 * InfluxDB target form: stored secrets and refused saves (#1989, #1990, #1993).
 */

import { afterEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { InfluxDBTarget } from "@/lib/api";

const api = {
  list: vi.fn(),
  update: vi.fn(),
  create: vi.fn(),
  del: vi.fn(),
  test: vi.fn(),
};

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    settingsApi: {
      ...actual.settingsApi,
      listInfluxTargets: () => api.list(),
      updateInfluxTarget: (id: string, body: unknown) => api.update(id, body),
      createInfluxTarget: (body: unknown) => api.create(body),
      deleteInfluxTarget: (id: string) => api.del(id),
      testInfluxTarget: (id: string) => api.test(id),
    },
  };
});

const { InfluxDBTargets } = await import("@/components/InfluxDBTargets");

const BASE: InfluxDBTarget = {
  id: "t1",
  name: "grafana",
  enabled: true,
  version: "v1",
  url: "http://192.0.2.10:8086",
  verify_tls: true,
  timeout_seconds: 10,
  database: "ddi",
  username: "u",
  password_set: true,
  org: "",
  bucket: "",
  token_set: true,
  measurement_prefix: "spatiumddi_",
  push_interval_seconds: 60,
  push_dns_metrics: true,
  push_dhcp_metrics: true,
  push_subnet_utilization: true,
  push_dhcp_scope_leases: true,
  last_push_at: null,
  last_success_at: null,
  last_push_points: 0,
  last_push_error: null,
  last_dns_bucket_at: null,
  last_dhcp_bucket_at: null,
  created_at: "2026-10-01T00:00:00Z",
  modified_at: "2026-10-01T00:00:00Z",
};

function mount(target: InfluxDBTarget) {
  api.list.mockResolvedValue([target]);
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <InfluxDBTargets isSuperadmin />
    </QueryClientProvider>,
  );
}

async function openEdit(target: InfluxDBTarget) {
  mount(target);
  await screen.findByText("grafana");
  fireEvent.click(screen.getByTitle("Edit"));
  // The dialog reads the target fresh before it draws (#3926).
  await screen.findByText("Save");
}

async function save() {
  await act(async () => {
    fireEvent.click(screen.getByText("Save"));
  });
}

afterEach(() => {
  cleanup();
  api.del.mockReset();
  api.list.mockReset();
  api.update.mockReset();
  api.create.mockReset();
  api.test.mockReset();
});

describe("stored secrets", () => {
  it("typing in the password field and clearing it keeps the secret", async () => {
    await openEdit(BASE);
    const pw = screen.getByPlaceholderText("(stored — leave blank to keep)");
    fireEvent.change(pw, { target: { value: "x" } });
    fireEvent.change(pw, { target: { value: "" } });
    // Something else must change, or Save sends nothing at all (#3926).
    fireEvent.change(screen.getByDisplayValue("60"), {
      target: { value: "90" },
    });
    api.update.mockResolvedValue(BASE);
    await save();
    const body = api.update.mock.calls[0][1] as Record<string, unknown>;
    expect("password" in body).toBe(false);
    expect(body.clear_password).toBeUndefined();
  });

  it("typing in the token field and clearing it keeps the secret", async () => {
    const v2 = { ...BASE, version: "v2" as const, bucket: "b", org: "o" };
    await openEdit(v2);
    const tok = screen.getByPlaceholderText("(stored — leave blank to keep)");
    fireEvent.change(tok, { target: { value: "x" } });
    fireEvent.change(tok, { target: { value: "" } });
    fireEvent.change(screen.getByDisplayValue("60"), {
      target: { value: "90" },
    });
    api.update.mockResolvedValue(v2);
    await save();
    const body = api.update.mock.calls[0][1] as Record<string, unknown>;
    expect("token" in body).toBe(false);
    expect(body.clear_token).toBeUndefined();
  });

  it("clears the password only through the explicit control", async () => {
    await openEdit(BASE);
    fireEvent.click(screen.getByLabelText("Clear stored password"));
    api.update.mockResolvedValue(BASE);
    await save();
    const body = api.update.mock.calls[0][1] as Record<string, unknown>;
    expect(body.clear_password).toBe(true);
    expect("password" in body).toBe(false);
  });

  // The clear checkbox's label must not sit inside the field's label: that
  // renamed the field "Password Clear stored password" (ddi-pg walk of #2001).
  it("keeps the secret fields named exactly Password and Token", async () => {
    await openEdit(BASE);
    const pw = screen.getByLabelText("Password", { exact: true });
    expect(pw.getAttribute("type")).toBe("password");
    expect(screen.getByLabelText("Clear stored password")).toBeTruthy();
    cleanup();
    await openEdit({ ...BASE, version: "v2" as const, bucket: "b", org: "o" });
    const tok = screen.getByLabelText("Token", { exact: true });
    expect(tok.getAttribute("type")).toBe("password");
    expect(screen.getByLabelText("Clear stored token")).toBeTruthy();
  });

  it("sends a newly typed password", async () => {
    await openEdit(BASE);
    fireEvent.change(
      screen.getByPlaceholderText("(stored — leave blank to keep)"),
      { target: { value: "new" } },
    );
    api.update.mockResolvedValue(BASE);
    await save();
    const body = api.update.mock.calls[0][1] as Record<string, unknown>;
    expect(body.password).toBe("new");
  });
});

describe("Edit saves only what changed (#3926)", () => {
  it("reads the target fresh and does not put back another client's change", async () => {
    mount(BASE);
    await screen.findByText("grafana");
    // Another client changed the target after the list loaded.
    const theirs = {
      ...BASE,
      url: "http://192.0.2.11:8086",
      database: "other",
      measurement_prefix: "xq_",
      push_dhcp_metrics: false,
    };
    api.list.mockResolvedValue([theirs]);
    fireEvent.click(screen.getByTitle("Edit"));
    await screen.findByDisplayValue("http://192.0.2.11:8086");
    fireEvent.change(screen.getByDisplayValue("60"), {
      target: { value: "120" },
    });
    api.update.mockResolvedValue(theirs);
    await save();
    expect(api.update).toHaveBeenCalledWith("t1", {
      push_interval_seconds: 120,
    });
  });

  it("sends nothing when nothing changed", async () => {
    await openEdit(BASE);
    await save();
    expect(api.update).not.toHaveBeenCalled();
  });
});

describe("a refused save", () => {
  it("shows the server's reason as text and keeps the dialog open", async () => {
    await openEdit(BASE);
    fireEvent.change(screen.getByDisplayValue("http://192.0.2.10:8086"), {
      target: { value: "192.0.2.10:8086" },
    });
    // The moved URL asks for the stored password again (#4135).
    fireEvent.change(
      screen.getByPlaceholderText(/re-enter for the new address/),
      {
        target: { value: "pw" },
      },
    );
    api.update.mockRejectedValue({
      response: {
        data: {
          detail: [
            {
              type: "value_error",
              loc: ["body", "url"],
              msg: "Value error, url must start with http:// or https://",
              input: "192.0.2.10:8086",
            },
          ],
        },
      },
    });
    await save();
    expect(
      screen.getByText(/url: Value error, url must start with http/),
    ).toBeTruthy();
    expect(screen.queryByText(/\[object Object\]/)).toBeNull();
    expect(screen.getByText("Save")).toBeTruthy();
  });
});

describe("Last push column", () => {
  it("says never for a target whose pushes all failed", async () => {
    mount({
      ...BASE,
      last_push_at: new Date(Date.now() - 31 * 60000).toISOString(),
      last_push_error: "ConnectTimeout",
    });
    await screen.findByText("grafana");
    expect(screen.getByText("never")).toBeTruthy();
    expect(screen.queryByText(/pts/)).toBeNull();
    expect(screen.getByText(/last attempt failed 31m ago/)).toBeTruthy();
  });

  it("shows the last successful push beside a later failure", async () => {
    mount({
      ...BASE,
      last_push_at: new Date(Date.now() - 60000).toISOString(),
      last_success_at: new Date(Date.now() - 3600000).toISOString(),
      last_push_points: 42,
      last_push_error: "HTTP 401",
    });
    await screen.findByText("grafana");
    expect(screen.getByText(/1h ago/)).toBeTruthy();
    expect(screen.getByText("(42 pts)")).toBeTruthy();
    expect(screen.getByText(/last attempt failed 1m ago/)).toBeTruthy();
  });
});

// #2751: an empty stored prefix writes unprefixed names; the field must not
// offer the default "spatiumddi_" as if that were what the target writes.
describe("measurement prefix", () => {
  it("says an empty prefix writes unprefixed names", async () => {
    await openEdit({ ...BASE, measurement_prefix: "" });
    expect(screen.queryByPlaceholderText("spatiumddi_")).toBeNull();
    expect(screen.getByText(/no prefix/i)).toBeTruthy();
  });

  it("shows no empty-prefix note when a prefix is stored", async () => {
    await openEdit(BASE);
    expect(screen.queryByText(/no prefix/i)).toBeNull();
  });
});

describe("a refused delete (#3822)", () => {
  it("says why in an alert and reads the list again", async () => {
    mount(BASE);
    await screen.findByText("grafana");
    api.del.mockRejectedValue({
      response: { status: 404, data: { detail: "Target not found" } },
    });
    fireEvent.click(screen.getByTitle("Delete"));
    const before = api.list.mock.calls.length;
    await act(async () => {
      fireEvent.click(
        screen.getAllByRole("button", { name: "Delete" }).slice(-1)[0],
      );
    });
    const alert = await screen.findByRole("alert");
    expect(alert.textContent).toContain("Target not found");
    expect(api.list.mock.calls.length).toBeGreaterThan(before);
  });
});

describe("header copy (#4779)", () => {
  it("says each target receives the metrics selected on it", async () => {
    mount(BASE);
    await screen.findByText("grafana");
    const text = (document.body.textContent ?? "").replace(/\s+/g, " ");
    expect(text).toMatch(/receives the metrics selected on it/);
    expect(text).not.toMatch(/receives DNS \+ DHCP counter deltas/);
  });
});

describe("a Test result is announced (#4966)", () => {
  it("announces a failed Test and keeps it past the old timeout", async () => {
    api.test.mockResolvedValue({
      ok: false,
      message: "Connection timed out after 2s",
      points: 0,
    });
    mount(BASE);
    await screen.findByText("grafana");
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      await act(async () => {
        fireEvent.click(
          screen.getByTitle("Write one synthetic point to this target"),
        );
      });
      const alert = await screen.findByRole("alert");
      expect(alert.textContent).toContain("timed out after 2s");
      await act(async () => {
        vi.advanceTimersByTime(60_000);
      });
      expect(screen.getByRole("alert").textContent).toContain(
        "timed out after 2s",
      );
    } finally {
      vi.useRealTimers();
    }
  });

  it("announces a successful Test politely, not as an alert (#5358)", async () => {
    api.test.mockResolvedValue({
      ok: true,
      message: "wrote 1 point",
      points: 1,
    });
    mount(BASE);
    await screen.findByText("grafana");
    await act(async () => {
      fireEvent.click(
        screen.getByTitle("Write one synthetic point to this target"),
      );
    });
    await screen.findByText(/wrote 1 point/);
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.getByRole("status").textContent).toContain("wrote 1 point");
  });
});
