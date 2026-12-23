/**
 * @vitest-environment jsdom
 *
 * #6094 — an email target's row says where it sends, and is not given a
 * syslog format.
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
    name: "ops mail",
    enabled: true,
    kind: "smtp",
    format: "rfc5424_json",
    host: "",
    port: 514,
    protocol: "udp",
    url_display: "",
    smtp_host: "mail.example.test",
    smtp_port: 587,
    smtp_to_addresses: ["ops@example.test"],
    resource_types: null,
    delivery_state: "not_tried",
    last_success_at: null,
    last_failure_at: null,
    failing_since: null,
    last_error: null,
    ...over,
  }) as AuditForwardTarget;

/** The row's Destination and Format cells. */
async function cells(over: Partial<AuditForwardTarget>) {
  list.mockResolvedValue([row(over)]);
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <AuditForwardTargets isSuperadmin />
    </QueryClientProvider>,
  );
  const tr = (await screen.findByText("ops mail")).closest("tr")!;
  const [, , destination, format] = Array.from(tr.querySelectorAll("td"));
  return [destination.textContent, format.textContent];
}

afterEach(cleanup);

describe("Audit forwarding list, destination and format (#6094)", () => {
  it("shows the mail server, the recipient and Email", async () => {
    expect(await cells({})).toEqual([
      "mail.example.test:587 to ops@example.test",
      "Email",
    ]);
  });

  it.each([
    [2, "and 1 other"],
    [3, "and 2 others"],
  ])("counts the other recipients of %i", async (n, rest) => {
    const to = ["a@example.test", "b@example.test", "c@example.test"];
    const [destination] = await cells({ smtp_to_addresses: to.slice(0, n) });
    expect(destination).toBe(`mail.example.test:587 to a@example.test ${rest}`);
  });

  it("leaves a syslog row as it was", async () => {
    expect(await cells({ kind: "syslog", host: "siem.example.test" })).toEqual([
      "siem.example.test:514 UDP",
      "RFC 5424 JSON",
    ]);
  });

  it("leaves a webhook row as it was", async () => {
    expect(
      await cells({ kind: "webhook", url_display: "https://hooks.test/…" }),
    ).toEqual(["https://hooks.test/…", "JSON (body)"]);
  });
});
