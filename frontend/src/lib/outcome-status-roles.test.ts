/**
 * Each result line drawn after a press that nothing else announces carries a
 * status role, so a screen reader speaks it (#5834, #5811, #5812, #5813).
 * Source scan: for every line, the opening tag that holds its text must have
 * `role="status"` (or a `role={... ? "status" : "alert"}` expression).
 * In the files of ANSWER_BLOCKS, every block drawn from an answer is read,
 * so the next one added there is covered too (#5989).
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
  ["admin/DNSImportPage.tsx", "{testInfo.daemon_type", "powerdns test"],
  [
    "admin/DNSImportPage.tsx",
    "Connected — {testInfo.zone_count}",
    "technitium test",
  ],
  [
    "admin/NetBoxImportPage.tsx",
    "NetBox {testInfo.netbox_version",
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

// [file under src/, the state that holds a press's answer]
const ANSWER_BLOCKS: [string, string][] = [
  ["components/ipam/PlanAllocationModal.tsx", "result"],
  ["pages/network/MulticastGroupsPage.tsx", "preview"],
  ["pages/tools/NetworkToolsPage.tsx", "res"],
];

/** Children that carry the status role on their own root. */
const SPEAKING_CHILD = ["CommandOutput", "TlsCertCard"];

/** Source after each `{name && ...}` that opens markup. */
function answerBlocks(src: string, name: string): string[] {
  const open = new RegExp(`\\{${name} && \\(?\\s*(?=<)`, "g");
  return [...src.matchAll(open)].map((m) => src.slice(m.index + m[0].length));
}

function isSpoken(block: string): boolean {
  // The first three tags: the wrapper, a chip or header, and the child.
  const head = [...block.slice(0, 600).matchAll(/<[A-Za-z][^<]*?>/gs)]
    .slice(0, 3)
    .map((t) => t[0]);
  return head.some(
    (tag) =>
      /role=\{?[^}>]*"status"/.test(tag) ||
      SPEAKING_CHILD.some((c) => tag.startsWith(`<${c} `)),
  );
}

describe("every answer a press draws is announced (#5989)", () => {
  for (const [file, name] of ANSWER_BLOCKS) {
    it(file, () => {
      const src = readFileSync(join(PAGES, "..", file), "utf8");
      const blocks = answerBlocks(src, name);
      // Each state holding an answer has a block this scan can read, so one
      // drawn under another condition fails here instead of being skipped.
      // A `useState`, or the preview hook (`[preview, beginPreview]`).
      const states = src.split(`const [${name}, `).length - 1;
      expect(states).toBeGreaterThan(0);
      expect(blocks.length).toBe(states);
      expect(
        blocks.filter((b) => !isSpoken(b)).map((b) => b.slice(0, 80)),
      ).toEqual([]);
    });
  }

  it("the children that speak for a block carry the role", () => {
    const src = readFileSync(join(PAGES, "tools/NetworkToolsPage.tsx"), "utf8");
    for (const child of SPEAKING_CHILD) {
      const at = src.indexOf(`function ${child}(`);
      const body = src.slice(at, src.indexOf("\n}\n", at));
      expect(body, child).toMatch(/role=\{?[^}>]*"status"/);
    }
  });
});
