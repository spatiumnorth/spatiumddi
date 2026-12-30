/**
 * Each result line drawn after a press that nothing else announces carries a
 * status role, so a screen reader speaks it (#5834, #5811, #5812, #5813).
 * Source scan: for every line, the opening tag that holds its text must have
 * `role="status"` (or a `role={... ? "status" : "alert"}` expression).
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const PAGES = join(__dirname, "..", "pages");

// [file, text that sits inside the element, label]
const SITES: [string, string, string][] = [
  [
    "ipam/ResizeModals.tsx",
    "{committed.old_cidr} → {committed.new_cidr}",
    "resize",
  ],
  ["ipam/IPAMPage.tsx", "Backfill created", "sync dns backfill"],
  [
    "admin/UsersPage.tsx",
    "Password reset; the user's sessions",
    "reset password",
  ],
  ["admin/UsersPage.tsx", "Linked. The next sign-in", "provider link"],
  [
    "ChangePasswordPage.tsx",
    "Your other sessions were signed out",
    "change password",
  ],
  [
    "admin/DDIMirrorPage.tsx",
    '{tr.ok ? "✓" : "✗"} {tr.message}',
    "mirror row test",
  ],
  [
    "admin/DDIMirrorPage.tsx",
    '{testResult.ok ? "✓" : "✗"} {testResult.message}',
    "mirror modal test",
  ],
  ["admin/DNSImportPage.tsx", "{state.testInfo.daemon_type", "powerdns test"],
  [
    "admin/DNSImportPage.tsx",
    "Connected — {state.testInfo.zone_count}",
    "technitium test",
  ],
  [
    "admin/NetBoxImportPage.tsx",
    "NetBox {state.testInfo.netbox_version",
    "netbox test",
  ],
  [
    "network/DeviceDetailView.tsx",
    "Reachable in {result.elapsed_ms} ms",
    "device page test",
  ],
  [
    "network/DeviceFormModal.tsx",
    "Reachable in {result.elapsed_ms} ms",
    "device form test",
  ],
  [
    "ipam/PopulateFromDnsModal.tsx",
    "Created {done.created}, linked",
    "populate",
  ],
  ["dns/ApplyTemplateModal.tsx", "{done}", "apply template"],
];

/** The opening tag of the nearest enclosing status-bearing element. */
function hasStatusAbove(src: string, anchor: string, occurrence = 0): boolean {
  let at = -1;
  for (let i = 0; i <= occurrence; i++) at = src.indexOf(anchor, at + 1);
  expect(at, `anchor not found: ${anchor}`).toBeGreaterThan(-1);
  const head = src.slice(Math.max(0, at - 700), at);
  // Walk back over the element openings in the window; any of the last three
  // may be the line itself (an icon or inner div sits between).
  const tags = [...head.matchAll(/<(?:div|p|span)\b[^<]*?>/gs)].slice(-3);
  return tags.some((t) => /role=\{?[^}>]*"status"/.test(t[0]));
}

describe("result lines are announced", () => {
  for (const [file, anchor, label] of SITES) {
    it(`${label} (${file})`, () => {
      const src = readFileSync(join(PAGES, file), "utf8");
      expect(hasStatusAbove(src, anchor)).toBe(true);
    });
  }

  it("resize block view too", () => {
    const src = readFileSync(join(PAGES, "ipam/ResizeModals.tsx"), "utf8");
    expect(
      hasStatusAbove(src, "{committed.old_cidr} → {committed.new_cidr}", 1),
    ).toBe(true);
  });
});
