/**
 * Two-way and many-way choices that decide what a page shows or sends tell
 * their chosen option in the accessibility tree (#5410, the sites #5220's fix
 * did not reach). A shape test: each choice's onClick must sit beside an
 * aria-pressed that compares the same state. Adding a site means adding a row.
 */
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";

const src = (rel: string) =>
  readFileSync(resolve(__dirname, "..", rel), "utf8");

// [site, file, onClick fragment, aria-pressed fragment that must precede it]
const sites: Array<[string, string, string, string]> = [
  [
    "New Subnet mode",
    "pages/ipam/IPAMPage.tsx",
    "onClick={() => switchMode(m)}",
    "aria-pressed={subnetMode === m}",
  ],
  [
    "Allocate IP mode",
    "pages/ipam/IPAMPage.tsx",
    "onClick={() => {\n                // Carry",
    "aria-pressed={mode === m}",
  ],
  [
    "New Subnet found network",
    "pages/ipam/IPAMPage.tsx",
    "onClick={() => setSelectedNet(net)}",
    "aria-pressed={selectedNet === net}",
  ],
  [
    "Subnet role filter",
    "pages/ipam/IPAMPage.tsx",
    "onClick={() =>\n                  setRoleFilters(",
    "aria-pressed={active}",
  ],
  [
    "Zone picker list entry",
    "pages/ipam/IPAMPage.tsx",
    "onDoubleClick={() => onDouble(z.id)}",
    "aria-pressed={on}",
  ],
  [
    "Allocation map band",
    "pages/ipam/IPAMPage.tsx",
    'onClick={() => setAllocationView("band")}',
    'aria-pressed={allocationView === "band"}',
  ],
  [
    "Allocation map treemap",
    "pages/ipam/IPAMPage.tsx",
    'onClick={() => setAllocationView("treemap")}',
    'aria-pressed={allocationView === "treemap"}',
  ],
  [
    "Looking glass tool",
    "pages/network/looking-glass/QueryTab.tsx",
    "onClick={() => setVantageTool(k)}",
    "aria-pressed={vantageTool === k}",
  ],
  [
    "Sites table",
    "pages/network/SitesPage.tsx",
    'onClick={() => setView("table")}',
    'aria-pressed={view === "table"}',
  ],
  [
    "Sites tree",
    "pages/network/SitesPage.tsx",
    'onClick={() => setView("tree")}',
    'aria-pressed={view === "tree"}',
  ],
  [
    "Top pods mode",
    "pages/appliance/ClusterOverview.tsx",
    "onClick={() => setMode(m)}",
    "aria-pressed={mode === m}",
  ],
  [
    "Metrics window",
    "components/MetricsCharts.tsx",
    "onClick={() => onChange(w.key)}",
    "aria-pressed={value === w.key}",
  ],
  [
    "Network chips all",
    "pages/network/NetworkPage.tsx",
    'onClick={() => onChange("all")}',
    'aria-pressed={value === "all"}',
  ],
  [
    "Network chips",
    "pages/network/NetworkPage.tsx",
    "onClick={() => onChange(opt)}",
    "aria-pressed={value === opt}",
  ],
  [
    "ASN chips all",
    "pages/network/AsnsPage.tsx",
    'onClick={() => onChange("all")}',
    'aria-pressed={value === "all"}',
  ],
  [
    "ASN chips",
    "pages/network/AsnsPage.tsx",
    "onClick={() => onChange(opt)}",
    "aria-pressed={value === opt}",
  ],
  [
    "Custom fields all",
    "pages/admin/CustomFieldsPage.tsx",
    'onClick={() => setFilterType("all")}',
    'aria-pressed={filterType === "all"}',
  ],
  [
    "Custom fields type",
    "pages/admin/CustomFieldsPage.tsx",
    "onClick={() => setFilterType(rt)}",
    "aria-pressed={filterType === rt}",
  ],
];

describe("choices tell which option is chosen (#5410)", () => {
  it.each(sites)("%s", (_name, file, click, pressed) => {
    const text = src(file);
    const at = text.indexOf(click);
    expect(at).toBeGreaterThan(-1);
    const before = text.slice(Math.max(0, at - 160), at);
    expect(before).toContain(pressed);
  });
});
