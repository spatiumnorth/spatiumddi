/**
 * @vitest-environment jsdom
 *
 * A webhook target's URL and Authorization header are write-only (#1502).
 *
 * The server never returns either (only ``url_set`` / ``url_display`` /
 * ``auth_header_set``), so the edit form always starts with both empty. An
 * empty field on save must therefore mean "keep what's stored": the form
 * used to send nothing for the header, which the server took as "clear",
 * so every edit of a generic target silently wiped it.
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
import type { AuditForwardTarget } from "@/lib/api";

const api = {
  list: vi.fn(),
  update: vi.fn(),
  del: vi.fn(),
  test: vi.fn(),
  dhcpGroups: vi.fn(),
  dhcpServers: vi.fn(),
};

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    dhcpApi: {
      ...actual.dhcpApi,
      listGroups: () => api.dhcpGroups(),
      listServers: () => api.dhcpServers(),
    },
    settingsApi: {
      ...actual.settingsApi,
      listAuditTargets: () => api.list(),
      updateAuditTarget: (id: string, body: unknown) => api.update(id, body),
      deleteAuditTarget: (id: string) => api.del(id),
      testAuditTarget: (id: string) => api.test(id),
    },
  };
});

const { AuditForwardTargets } =
  await import("@/components/AuditForwardTargets");

const TARGET: AuditForwardTarget = {
  id: "t1",
  name: "collector",
  enabled: true,
  kind: "webhook",
  format: "rfc5424_json",
  host: "",
  port: 514,
  protocol: "udp",
  facility: 16,
  ca_cert_pem: null,
  url_set: true,
  url_display: "https://collector.example.test/…",
  auth_header_set: true,
  webhook_flavor: "generic",
  smtp_host: "",
  smtp_port: 587,
  smtp_security: "starttls",
  smtp_username: "",
  smtp_password_set: false,
  smtp_from_address: "",
  smtp_to_addresses: null,
  smtp_reply_to: "",
  min_severity: null,
  resource_types: null,
  stream_dns_query_log: false,
  stream_dhcp_activity_log: false,
  log_stream_filters: null,
  dns_query_sample_percent: 100,
  log_stream_dropped_total: 0,
  log_stream_last_drop_at: null,
  delivery_state: "not_tried",
  last_success_at: null,
  last_failure_at: null,
  failing_since: null,
  last_error: null,
  created_at: "2026-10-01T00:00:00Z",
  modified_at: "2026-10-01T00:00:00Z",
};

async function openEdit() {
  api.list.mockResolvedValue([TARGET]);
  api.update.mockResolvedValue(TARGET);
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <AuditForwardTargets isSuperadmin />
    </QueryClientProvider>,
  );
  // The table shows the host only.
  await screen.findByText("https://collector.example.test/…");
  fireEvent.click(screen.getByTitle("Edit"));
  await screen.findByText(/Stored: https:\/\/collector\.example\.test\/…/);
}

afterEach(() => {
  cleanup();
  api.list.mockReset();
  api.update.mockReset();
  api.del.mockReset();
  api.test.mockReset();
  api.dhcpGroups.mockReset();
  api.dhcpServers.mockReset();
});

describe("webhook secrets in the target form", () => {
  it("keeps the stored URL and header when both are left blank", async () => {
    await openEdit();
    // Something else must change, or Save sends nothing at all (#3926).
    fireEvent.change(screen.getByDisplayValue("collector"), {
      target: { value: "collector2" },
    });
    await act(async () => {
      fireEvent.click(screen.getByText("Save"));
    });
    expect(api.update).toHaveBeenCalledTimes(1);
    const body = api.update.mock.calls[0][1] as Record<string, unknown>;
    expect("url" in body).toBe(false);
    expect("auth_header" in body).toBe(false);
  });

  it("clears the header only when asked to", async () => {
    await openEdit();
    fireEvent.click(screen.getByLabelText("Remove the stored header"));
    await act(async () => {
      fireEvent.click(screen.getByText("Save"));
    });
    const body = api.update.mock.calls[0][1] as Record<string, unknown>;
    expect(body.auth_header).toBe("");
    expect("url" in body).toBe(false);
  });
});

describe("Teams flavor", () => {
  // The Office 365 "Incoming Webhook" connector is retired (#1504); the
  // form must send operators to a Workflows webhook instead.
  it("points at a Workflows webhook, not the retired connector", async () => {
    await openEdit();
    fireEvent.change(screen.getByDisplayValue("Generic JSON"), {
      target: { value: "teams" },
    });
    expect(
      screen.getByRole("option", {
        name: "Microsoft Teams (Workflows / Adaptive Card)",
      }),
    ).toBeTruthy();
    expect(
      screen.getByText(/Workflows app .* “Send webhook alerts to a channel”/),
    ).toBeTruthy();
    expect(screen.queryByText(/MessageCard/)).toBeNull();
  });
});

describe("SMTP password in the target form (#3927)", () => {
  const SMTP = {
    ...TARGET,
    kind: "smtp",
    url_set: false,
    auth_header_set: false,
    smtp_host: "smtp.example.test",
    smtp_username: "u",
    smtp_password_set: true,
    smtp_from_address: "a@example.test",
    smtp_to_addresses: ["b@example.test"],
  };

  async function openSmtp() {
    api.list.mockResolvedValue([SMTP]);
    api.update.mockResolvedValue(SMTP);
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <AuditForwardTargets isSuperadmin />
      </QueryClientProvider>,
    );
    await screen.findByText("collector");
    fireEvent.click(screen.getByTitle("Edit"));
    await screen.findByPlaceholderText(/stored — leave blank/);
  }

  it("does not send a blank password, even after typing and erasing", async () => {
    await openSmtp();
    const input = screen.getByPlaceholderText(/stored — leave blank/);
    fireEvent.change(input, { target: { value: "x" } });
    fireEvent.change(input, { target: { value: "" } });
    fireEvent.change(screen.getByDisplayValue("collector"), {
      target: { value: "collector2" },
    });
    await act(async () => {
      fireEvent.click(screen.getByText("Save"));
    });
    const body = api.update.mock.calls[0][1] as Record<string, unknown>;
    expect("smtp_password" in body).toBe(false);
  });

  it("clears the password only via the explicit checkbox", async () => {
    await openSmtp();
    fireEvent.click(screen.getByLabelText("Remove the stored password"));
    await act(async () => {
      fireEvent.click(screen.getByText("Save"));
    });
    const body = api.update.mock.calls[0][1] as Record<string, unknown>;
    expect(body.smtp_password).toBe("");
  });
});

describe("Email target CA certificate", () => {
  const SMTP = {
    ...TARGET,
    kind: "smtp",
    url_set: false,
    auth_header_set: false,
    smtp_host: "smtp.example.test",
    smtp_security: "starttls",
    smtp_username: "u",
    smtp_password_set: true,
    smtp_from_address: "a@example.test",
    smtp_to_addresses: ["b@example.test"],
  };
  const CA = /BEGIN CERTIFICATE/;

  async function open(over: Partial<AuditForwardTarget> = {}) {
    const row = { ...SMTP, ...over } as AuditForwardTarget;
    api.list.mockResolvedValue([row]);
    api.update.mockReset();
    api.update.mockResolvedValue(row);
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <AuditForwardTargets isSuperadmin />
      </QueryClientProvider>,
    );
    await screen.findByText("collector");
    fireEvent.click(screen.getByTitle("Edit"));
    await screen.findByDisplayValue("smtp.example.test");
  }

  it("is offered for STARTTLS and SSL, not for plain SMTP", async () => {
    await open();
    expect(screen.getByPlaceholderText(CA)).toBeTruthy();
    const security = screen.getByDisplayValue("STARTTLS (587)");
    fireEvent.change(security, { target: { value: "ssl" } });
    expect(screen.getByPlaceholderText(CA)).toBeTruthy();
    fireEvent.change(security, { target: { value: "none" } });
    expect(screen.queryByPlaceholderText(CA)).toBeNull();
  });

  it("asks for the password again and sends both", async () => {
    await open();
    fireEvent.change(screen.getByPlaceholderText(CA), {
      target: { value: "PEM" },
    });
    expect(screen.getByText(/after changing the CA certificate/)).toBeTruthy();
    const password = screen.getByPlaceholderText(
      "re-enter after the CA change",
    ) as HTMLInputElement;
    expect(password.required).toBe(true);
    fireEvent.change(password, { target: { value: "pw" } });
    await act(async () => {
      fireEvent.click(screen.getByText("Save"));
    });
    const body = api.update.mock.calls[0][1] as Record<string, unknown>;
    expect(body).toEqual({ ca_cert_pem: "PEM", smtp_password: "pw" });
  });

  it("does not ask when the stored CA is left alone", async () => {
    await open({ ca_cert_pem: "PEM" });
    expect(screen.getByDisplayValue("PEM")).toBeTruthy();
    expect(screen.queryByText(/Re-enter/)).toBeNull();
  });
});

describe("Edit saves only what changed (#3926)", () => {
  it("reads the target fresh and does not put back another client's change", async () => {
    api.list.mockResolvedValue([TARGET]);
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <AuditForwardTargets isSuperadmin />
      </QueryClientProvider>,
    );
    await screen.findByText("collector");
    // Another client renamed it and switched the flavor after the list loaded.
    const theirs = { ...TARGET, name: "renamed", webhook_flavor: "slack" };
    api.list.mockResolvedValue([theirs]);
    api.update.mockResolvedValue(theirs);
    fireEvent.click(screen.getByTitle("Edit"));
    await screen.findByDisplayValue("renamed");
    fireEvent.change(screen.getByDisplayValue("Enabled"), {
      target: { value: "0" },
    });
    await act(async () => {
      fireEvent.click(screen.getByText("Save"));
    });
    expect(api.update).toHaveBeenCalledWith("t1", { enabled: false });
  });

  it("reads the failure notice again after a save (#6036)", async () => {
    await openEdit();
    const invalidate = vi.spyOn(QueryClient.prototype, "invalidateQueries");
    fireEvent.change(screen.getByDisplayValue("collector"), {
      target: { value: "collector2" },
    });
    await act(async () => {
      fireEvent.click(screen.getByText("Save"));
    });
    expect(invalidate).toHaveBeenCalledWith({
      queryKey: ["forwarding-failing"],
    });
    invalidate.mockRestore();
  });

  it("sends nothing when nothing changed", async () => {
    await openEdit();
    await act(async () => {
      fireEvent.click(screen.getByText("Save"));
    });
    expect(api.update).not.toHaveBeenCalled();
  });
});

describe("a refused delete (#3822)", () => {
  it("says why in an alert and reads the list again", async () => {
    api.list.mockResolvedValue([TARGET]);
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <AuditForwardTargets isSuperadmin />
      </QueryClientProvider>,
    );
    await screen.findByText("collector");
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

describe("Test result wording (#4237)", () => {
  async function runTest(result: { status: string; target: string }) {
    api.list.mockResolvedValue([TARGET]);
    api.test.mockResolvedValue(result);
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <AuditForwardTargets isSuperadmin />
      </QueryClientProvider>,
    );
    await screen.findByText("collector");
    await act(async () => {
      fireEvent.click(
        screen.getByTitle("Send a synthetic event to this target"),
      );
    });
  }

  it("a UDP send is never called delivered", async () => {
    await runTest({ status: "sent", target: "collector" });
    expect(
      screen.getByText(
        "sent to collector over UDP — delivery cannot be confirmed",
      ),
    ).toBeTruthy();
    expect(screen.queryByText(/^delivered to/)).toBeNull();
    // Announced politely, the UDP caveat included (#5358).
    expect(screen.getByRole("status").textContent).toContain(
      "delivery cannot be confirmed",
    );
  });

  it("a confirmed delivery still says delivered", async () => {
    await runTest({ status: "ok", target: "collector" });
    expect(screen.getByText("delivered to collector")).toBeTruthy();
    expect(screen.getByRole("status").textContent).toContain(
      "delivered to collector",
    );
  });
});

describe("a Test result is announced (#4966)", () => {
  it("announces a failed Test and keeps it past the old timeout", async () => {
    api.test.mockRejectedValue({
      response: { status: 502, data: { detail: "delivery failed: refused" } },
    });
    api.list.mockResolvedValue([TARGET]);
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <AuditForwardTargets isSuperadmin />
      </QueryClientProvider>,
    );
    await screen.findByText("https://collector.example.test/…");
    vi.useFakeTimers({ shouldAdvanceTime: true });
    try {
      await act(async () => {
        fireEvent.click(
          screen.getByTitle("Send a synthetic event to this target"),
        );
      });
      const alert = await screen.findByRole("alert");
      expect(alert.textContent).toContain("delivery failed");
      await act(async () => {
        vi.advanceTimersByTime(60_000);
      });
      expect(screen.getByRole("alert").textContent).toContain(
        "delivery failed",
      );
    } finally {
      vi.useRealTimers();
    }
  });

  it("announces a successful Test politely, not as an alert (#5358)", async () => {
    api.test.mockResolvedValue({
      status: "ok",
      target: "collector.example.test",
    });
    api.list.mockResolvedValue([TARGET]);
    render(
      <QueryClientProvider
        client={
          new QueryClient({ defaultOptions: { queries: { retry: false } } })
        }
      >
        <AuditForwardTargets isSuperadmin />
      </QueryClientProvider>,
    );
    await screen.findByText("https://collector.example.test/…");
    await act(async () => {
      fireEvent.click(
        screen.getByTitle("Send a synthetic event to this target"),
      );
    });
    await screen.findByText(/delivered to/);
    expect(screen.queryByRole("alert")).toBeNull();
    expect(screen.getByRole("status").textContent).toContain("delivered to");
  });
});

describe("a format that cannot carry a log stream (#5136)", () => {
  const SYSLOG = {
    ...TARGET,
    kind: "syslog",
    host: "192.0.2.20",
    url_set: false,
    url_display: null,
    auth_header_set: false,
    stream_dns_query_log: true,
  } as unknown as AuditForwardTarget;

  it("draws the stream boxes unticked, says saving turns them off, and saves the format alone", async () => {
    api.list.mockResolvedValue([SYSLOG]);
    api.update.mockResolvedValue(SYSLOG);
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <AuditForwardTargets isSuperadmin />
      </QueryClientProvider>,
    );
    await screen.findByText("collector");
    fireEvent.click(screen.getByTitle("Edit"));
    const dnsBox = (await screen.findByLabelText(
      "Forward the DNS query log",
    )) as HTMLInputElement;
    expect(dnsBox.checked).toBe(true);
    fireEvent.change(screen.getByDisplayValue("RFC 5424 + JSON"), {
      target: { value: "rfc5424_cef" },
    });
    expect(dnsBox.disabled).toBe(true);
    expect(dnsBox.checked).toBe(false);
    expect(
      screen.getByText(/saving in this format turns them off/),
    ).toBeTruthy();
    await act(async () => {
      fireEvent.click(screen.getByText("Save"));
    });
    expect(api.update).toHaveBeenCalledWith("t1", { format: "rfc5424_cef" });
  });
  it("says a switch to a webhook turns the stream off (#5136)", async () => {
    api.list.mockResolvedValue([SYSLOG]);
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <AuditForwardTargets isSuperadmin />
      </QueryClientProvider>,
    );
    await screen.findByText("collector");
    fireEvent.click(screen.getByTitle("Edit"));
    await screen.findByLabelText("Forward the DNS query log");
    expect(screen.queryByRole("note")).toBeNull();
    fireEvent.change(screen.getByDisplayValue("Syslog"), {
      target: { value: "webhook" },
    });
    expect(screen.queryByLabelText("Forward the DNS query log")).toBeNull();
    expect(screen.getByRole("note").textContent).toMatch(
      /turns off its DNS query log stream/,
    );
  });
});

describe("a stream filter naming a deleted group (#5219)", () => {
  it("shows the stored id as deleted and lets the operator clear it", async () => {
    const gone = "11111111-1111-4111-8111-111111111111";
    const t = {
      ...TARGET,
      kind: "syslog" as const,
      host: "192.0.2.10",
      url_set: false,
      auth_header_set: false,
      stream_dhcp_activity_log: true,
      log_stream_filters: { dhcp_server_group_ids: [gone] },
    };
    api.list.mockResolvedValue([t]);
    api.update.mockResolvedValue(t);
    api.dhcpGroups.mockResolvedValue([
      { id: "22222222-2222-4222-8222-222222222222", name: "other" },
    ]);
    api.dhcpServers.mockResolvedValue([]);
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <AuditForwardTargets isSuperadmin />
      </QueryClientProvider>,
    );
    await screen.findByTitle("Edit");
    fireEvent.click(screen.getByTitle("Edit"));
    const stale = await screen.findByTestId("stale-filter-id");
    expect(stale.textContent).toContain(gone);
    expect(stale.textContent).toContain("(deleted)");
    fireEvent.click(stale.querySelector("input") as HTMLInputElement);
    await act(async () => {
      fireEvent.click(screen.getByText("Save"));
    });
    expect(api.update).toHaveBeenCalledWith("t1", {
      log_stream_filters: null,
    });
  });
});

describe("a stream filter list that failed to load (#5654)", () => {
  it("says the DHCP groups and servers could not be read, not drops the lists", async () => {
    const t = {
      ...TARGET,
      kind: "syslog" as const,
      host: "192.0.2.10",
      url_set: false,
      auth_header_set: false,
      stream_dhcp_activity_log: true,
    };
    api.list.mockResolvedValue([t]);
    api.dhcpGroups.mockRejectedValue(new Error("Network Error"));
    api.dhcpServers.mockRejectedValue(new Error("Network Error"));
    const qc = new QueryClient({
      defaultOptions: { queries: { retry: false } },
    });
    render(
      <QueryClientProvider client={qc}>
        <AuditForwardTargets isSuperadmin />
      </QueryClientProvider>,
    );
    await screen.findByTitle("Edit");
    fireEvent.click(screen.getByTitle("Edit"));
    expect(
      (await screen.findAllByText(/Couldn't load the options/)).length,
    ).toBe(2);
    expect(screen.getByText("DHCP server groups (none = all)")).toBeTruthy();
  });
});
