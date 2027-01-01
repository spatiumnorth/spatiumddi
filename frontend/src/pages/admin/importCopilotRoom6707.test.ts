/**
 * #6707: the floating "Ask AI" button sits over the bottom right of every
 * page. Every importer's page-level scroll pane leaves room below its last
 * row, so the button there ("Commit import") can be scrolled clear of it.
 */
import { describe, expect, it } from "vitest";

const pages = import.meta.glob<string>(
  [
    "./DHCPImportPage.tsx",
    "./DNSImportPage.tsx",
    "./NetBoxImportPage.tsx",
    "./CutoverPage.tsx",
    "./DDIMirrorPage.tsx",
  ],
  { query: "?raw", import: "default", eager: true },
);

describe("Import pages leave room for the Ask AI button (#6707)", () => {
  it.each(Object.keys(pages).sort())("%s", (name) => {
    // The page's own scroll pane: it fills the column and scrolls.
    const panes = pages[name].match(
      /className="[^"]*flex-1[^"]*overflow-auto[^"]*"/g,
    );
    expect(panes?.length).toBeGreaterThan(0);
    for (const pane of panes!) expect(pane).toContain("pb-24");
  });
});
