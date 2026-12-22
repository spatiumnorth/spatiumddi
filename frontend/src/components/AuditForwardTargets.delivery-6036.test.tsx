/**
 * @vitest-environment jsdom
 *
 * #6036 — each forwarding target says how its last delivery went.
 */

import { cleanup, render, screen } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuditForwardTarget } from "@/lib/api";

const list = vi.fn();

vi.mock("@/lib/api", async () => {
  const actual = await vi.importActual<typeof import("@/lib/api")>("@/lib/api");
  return {
    ...actual,
    settingsApi: { ...actual.settingsApi, listAuditTargets: () => list() },
  };
});

const { AuditForwardTargets } =
  await import("@/components/AuditForwardTargets");

const row = (over: Partial<AuditForwardTarget>) =>
  ({
    id: "t1",
    name: "collector",
    enabled: true,
    kind: "syslog",
    format: "rfc5424_json",
    host: "siem.example.test",
    port: 514,
    protocol: "tcp",
    resource_types: null,
    delivery_state: "not_tried",
    last_success_at: null,
    last_failure_at: null,
    failing_since: null,
    last_error: null,
    ...over,
  }) as AuditForwardTarget;

async function show(over: Partial<AuditForwardTarget>) {
  list.mockResolvedValue([row(over)]);
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <AuditForwardTargets isSuperadmin />
    </QueryClientProvider>,
  );
  await screen.findByText("collector");
}

afterEach(cleanup);

describe("Delivery result in the target list", () => {
  it("gives the reason and the start of a failure", async () => {
    await show({
      delivery_state: "failing",
      failing_since: "2026-12-21T10:00:00Z",
      last_error: "ConnectionRefusedError: refused",
    });
    expect(screen.getByText(/^Failing since/)).toBeTruthy();
    expect(screen.getByText("ConnectionRefusedError: refused")).toBeTruthy();
  });

  it("puts the result beside the name, not in a column off screen", async () => {
    await show({});
    const result = screen.getByText(
      "Nothing sent since it was added or changed",
    );
    expect(result.closest("td")?.textContent).toContain("collector");
  });

  it("says when it last delivered", async () => {
    await show({
      delivery_state: "ok",
      last_success_at: "2026-12-21T10:00:00Z",
    });
    expect(screen.getByText(/^Last delivered/)).toBeTruthy();
  });

  it("does not call a target that sent nothing healthy", async () => {
    await show({});
    expect(
      screen.getByText("Nothing sent since it was added or changed"),
    ).toBeTruthy();
  });

  it("says UDP cannot be confirmed", async () => {
    await show({ delivery_state: "unconfirmed", protocol: "udp" });
    expect(
      screen.getByText("Cannot tell: UDP does not confirm delivery"),
    ).toBeTruthy();
  });
});
