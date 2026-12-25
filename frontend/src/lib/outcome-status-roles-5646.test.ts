/**
 * A line drawn after a press that changes what the dialog does next (or says
 * the press did not happen) carries a role, so a screen reader speaks it
 * (#5646). Source scan, same shape as outcome-status-roles.test.ts: the
 * opening tag that holds the text must carry the expected role.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const PAGES = join(__dirname, "..", "pages");

// [file, text inside the element, role, label]
const SITES: [string, string, string, string][] = [
  [
    "RequestsPage.tsx",
    "This can no longer be provisioned as requested:",
    "alert",
    "approve refusal",
  ],
  [
    "RequestsPage.tsx",
    "This request changed since it was submitted.",
    "status",
    "approve changed",
  ],
  [
    "../components/CollisionWarnings.tsx",
    "Heads up — this assignment conflicts",
    "alert",
    "collision warning",
  ],
  [
    "dns/DynamicUpdateAclModal.tsx",
    "Someone changed this ACL since you opened it.",
    "alert",
    "acl version conflict",
  ],
  [
    "dns/DynamicUpdateAclModal.tsx",
    "{savedWarnings.map(",
    "status",
    "acl saved warnings",
  ],
  [
    "dhcp/CreateScopeModal.tsx",
    "<span>{adoptConflict}</span>",
    "alert",
    "scope adopt",
  ],
  [
    "dhcp/DHCPPage.tsx",
    "<span>{adoptConflict}</span>",
    "alert",
    "force sync adopt",
  ],
  ["dhcp/DHCPPage.tsx", "{syncBanner}", "status", "force sync result"],
  [
    "network/NetworkImportExportModal.tsx",
    "{result.error}",
    "alert",
    "import row refused",
  ],
];

/** True when one of the last few openings before the anchor has the role. */
function hasRoleAbove(src: string, anchor: string, role: string): boolean {
  const at = src.indexOf(anchor);
  expect(at, `anchor not found: ${anchor}`).toBeGreaterThan(-1);
  const head = src.slice(Math.max(0, at - 700), at);
  const tags = [...head.matchAll(/<(?:div|p|span)\b[^<]*?>/gs)].slice(-3);
  return tags.some((t) => t[0].includes(`role="${role}"`));
}

describe("refusals and conflict notices are announced (#5646)", () => {
  for (const [file, anchor, role, label] of SITES) {
    it(`${label} (${file})`, () => {
      const src = readFileSync(join(PAGES, file), "utf8");
      expect(hasRoleAbove(src, anchor, role)).toBe(true);
    });
  }
});

// Files whose every `{banner && (` bar holds what a press answered, a refusal
// or a result, so the whole bar is read rather than one anchor (#5990).
const BARS = ["tools/WakeSchedulesPage.tsx"];

describe("every answer bar is announced (#5990)", () => {
  for (const file of BARS) {
    it(file, () => {
      const src = readFileSync(join(PAGES, file), "utf8");
      const bars = [...src.matchAll(/\{banner && \(\s*<div\b[^<]*?>/gs)].map(
        (m) => m[0],
      );
      expect(bars.length).toBe(src.split("{banner &&").length - 1);
      expect(bars.length).toBeGreaterThan(0);
      for (const bar of bars) {
        expect(bar).toMatch(/role=\{[^}]*"alert" : "status"\}/);
      }
    });
  }
});
