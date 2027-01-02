// List of routes captured by ``capture.mjs``. Add a new entry here to
// extend coverage; the file name (``<name>.png``) is what lands in
// ``docs/assets/screenshots/``.
//
// Fields:
//   name     — output file stem; matches the README's <img src=…>
//   path     — URL path (no host); navigated to after login
//   waitFor  — optional selector to wait for after navigation. Falls
//              back to ``networkidle`` + the global settle delay if
//              omitted. Loose selectors like ``h1`` or ``table`` are
//              fine — the goal is "page has rendered" not "specific
//              element exists".
//   modules  — optional list of feature-module ids (see
//              backend/app/services/feature_modules.py) the page needs. The
//              capture switches them on through the admin API before it
//              starts, so default-off modules (network.e911, …) render.
//   steps    — optional list of actions run after navigation, before the
//              shot: click a tab / menu / row action, open a dialog, wait for
//              a selector (see ``runStep`` in capture.mjs for the grammar).
//              This is how a feature with no URL of its own gets an id.
//   viewportHeight — a taller window for one route whose card does not fit in 900 px.
//   crop / highlight / cropTo — what goes in the picture (see ``shoot`` in
//              capture.mjs): crop = just that element (a dialog, a panel);
//              highlight = red box round it, page context kept; cropTo trims
//              a highlighted shot to a region. One mode per route.
//   skip     — optional reason string. Skipped routes log a "·" and
//              don't error.
//
// A route's ``name`` is also the id a changelog bullet cites with
// ``Screenshot: <name>`` for the release notes (#5623); ``make
// release-screenshots VERSION=X`` captures just the ones a release names into
// docs/assets/screenshots/releases/X/. ``changelog_assemble.py --check``
// refuses an id that is not in this list.
//
// The first five entries below are the README-referenced screenshots
// and replace the existing files in-place when re-captured. Anything
// after that is documentation / blog material.

// Shared step lists / selectors for the release-note routes below.
const DIALOG = "[role=dialog]";
const SCHEDULED = "section[aria-label='Scheduled changes']";
// DNS page: the seeded group auto-opens; walk the tree to corp.example.com.
const OPEN_CORP_ZONE = [
  { click: { role: "button", name: "Expand com", exact: true }, optional: true },
  { click: { role: "button", name: "Expand example.com", exact: true }, optional: true },
  { click: { text: "corp.example.com", exact: true } },
  { waitFor: { role: "tab", name: "Records" } },
];
// IPAM page: open the seeded 10.10.10.0/24 (Servers) subnet.
const OPEN_SERVERS_SUBNET = [
  { click: { text: "10.10.10.0/24", exact: true } },
  { waitFor: { role: "tab", name: "IP Addresses" } },
];
const OPEN_HQ_BLOCK = [
  { click: { role: "button", name: "HQ 10.0.0.0/8" } },
  { waitFor: { text: "Allocation map" } },
];
// DNS / DHCP page: the seeded group, then one of its tabs.
const dnsGroupTab = (tab) => [{ click: { role: "tab", name: tab, exact: true } }];
const dhcpGroupTab = (tab) => [
  { click: { role: "button", name: "default" } },
  { click: { role: "tab", name: tab, exact: true } },
];

export const routes = [
  // ── README hero screenshots ────────────────────────────────────────
  { name: "dashboard", path: "/", waitFor: "h1, h2" },
  { name: "ipam", path: "/ipam", waitFor: "h1, h2" },
  { name: "dns", path: "/dns", waitFor: "h1, h2" },
  { name: "dhcp", path: "/dhcp", waitFor: "h1, h2" },
  { name: "vlans", path: "/vlans", waitFor: "h1, h2" },
  { name: "dns-simulator", path: "/tools/dns-simulator", waitFor: "h1" },

  // ── Operator surfaces (post-2026.04.26) ────────────────────────────
  { name: "logs", path: "/logs", waitFor: "h1, h2" },
  { name: "trash", path: "/admin/trash", waitFor: "h1, h2" },
  { name: "handbook", path: "/reports/handbook", waitFor: "h1, h2" },
  { name: "platform-insights", path: "/admin/platform-insights", waitFor: "h1, h2" },
  // The sidebar's "Integrations" entry has no page of its own; the roll-up lives on
  // the dashboard's Integrations tab.
  {
    name: "integrations",
    path: "/",
    waitFor: "h1, h2",
    steps: [{ click: { role: "tab", name: "Integrations" } }],
  },


  // ── Release-note screenshots (#5623) ───────────────────────────────
  // Each shows ONE new feature: ``crop`` the dialog / panel, or ``highlight``
  // the control in its page (see ``shoot`` in capture.mjs). Ids a changelog
  // bullet cites with ``Screenshot: <id>``. Needs the demo seed
  // (scripts/seed_demo.py; scripts/seed_demo_history.sql for the forecast).

  // DNS zone page (corp.example.com, seeded by seed_demo.py).
  {
    name: "dns-zone-apply-template",
    path: "/dns",
    waitFor: "h1, h2",
    steps: [
      ...OPEN_CORP_ZONE,
      { click: { role: "button", name: "Data" } },
      { click: { role: "menuitem", name: "Apply template" } },
      { click: { text: "CAA - certificate authority" } },
      { waitFor: { text: "already present", nth: 0 }, optional: true },
    ],
    crop: DIALOG,
  },
  {
    name: "dns-zone-scheduled-changes",
    path: "/dns",
    waitFor: "h1, h2",
    steps: [...OPEN_CORP_ZONE, { scroll: SCHEDULED }, { waitFor: { css: `${SCHEDULED} tbody tr` } }],
    crop: SCHEDULED,
  },
  {
    name: "dns-zone-check-names",
    path: "/dns",
    waitFor: "h1, h2",
    viewportHeight: 1400,
    steps: [
      ...OPEN_CORP_ZONE,
      { click: { role: "button", name: "Zone", exact: true } },
      { click: { role: "menuitem", name: "Edit Zone" } },
      { scroll: { text: "Max records per type" } },
    ],
    crop: DIALOG,
  },
  // DNS group tabs / dialogs.
  // Group Options tab: one card each, so the picture is the new setting.
  {
    name: "dns-group-options",
    path: "/dns",
    waitFor: "h1, h2",
    steps: [...dnsGroupTab("Options"), { scroll: { role: "heading", name: "DNSSEC Validation" } }],
    crop: { role: "heading", name: "DNSSEC Validation", up: 2 },
  },
  {
    name: "dns-group-options-serve-stale",
    path: "/dns",
    waitFor: "h1, h2",
    steps: [...dnsGroupTab("Options"), { scroll: { role: "heading", name: "Rate limiting (RRL)" } }],
    crop: { role: "heading", name: "Rate limiting (RRL)", up: 2 },
  },
  {
    name: "dns-view-forwarders",
    path: "/dns",
    waitFor: "h1, h2",
    steps: [
      ...dnsGroupTab("Views"),
      { click: { role: "button", name: "Edit view" } },
      { click: { text: "Forwarders (BIND9 only)" } },
      { waitFor: { label: "Forwarders" }, optional: true },
    ],
    crop: DIALOG,
  },

  // IPAM.
  {
    name: "ipam-block-holds",
    path: "/ipam",
    waitFor: "h1, h2",
    steps: OPEN_HQ_BLOCK,
    crop: "[data-testid=holds-panel]",
  },
  {
    name: "ipam-populate-from-dns",
    path: "/ipam",
    waitFor: "h1, h2",
    steps: [...OPEN_SERVERS_SUBNET, { click: { role: "button", name: "Populate from DNS" } }, { waitFor: DIALOG }],
    crop: DIALOG,
  },
  {
    name: "ipam-address-icons",
    path: "/ipam",
    waitFor: "h1, h2",
    steps: OPEN_SERVERS_SUBNET,
    highlight: { css: "table tbody tr:nth-child(3) td:nth-child(2)" },
    cropTo: { css: "table" },
  },
  {
    name: "ipam-pool-expansion",
    path: "/ipam",
    waitFor: "h1, h2",
    steps: [
      ...OPEN_SERVERS_SUBNET,
      { click: { role: "tab", name: "DHCP Pools" } },
      { click: { role: "button", name: "Suggest a range", nth: 1 } },
      { waitFor: DIALOG },
    ],
    crop: DIALOG,
  },
  {
    name: "ipam-capacity-forecast",
    path: "/ipam",
    waitFor: "h1, h2",
    steps: [...OPEN_HQ_BLOCK, { waitFor: { text: "full in" } }],
    highlight: { text: "full in", nth: 0 },
    cropTo: { css: "table", nth: 1 },
  },

  // DHCP.
  {
    name: "dhcp-vendor-presets",
    path: "/dhcp",
    waitFor: "h1, h2",
    steps: [
      ...dhcpGroupTab("Phone Profiles"),
      { click: { role: "button", name: "Edit profile" } },
      { click: { role: "button", name: "Add vendor preset" } },
      { select: { css: "select", nth: 1, within: DIALOG }, value: "cisco-wlc" },
      { fill: { label: "WLC management IPv4 address 1" }, value: "192.0.2.20" },
      { waitFor: { css: "[data-testid=preset-hex]" } },
      { waitFor: DIALOG },
    ],
    crop: DIALOG,
  },

  {
    name: "dns-zone-secondary-primaries",
    path: "/dns",
    waitFor: "h1, h2",
    steps: [
      ...dnsGroupTab("Zones"),
      { click: { role: "button", name: "Add Zone", exact: true } },
      { select: { css: "select", nth: 0, within: DIALOG }, value: "secondary" },
      { fill: { placeholder: "192.0.2.10, 192.0.2.11@5353" }, value: "192.0.2.10" },
      { waitFor: { text: "TSIG" } },
    ],
    crop: DIALOG,
  },

  // Pages reached by URL, shown as the part that is new.
  {
    name: "e911",
    path: "/network/e911",
    waitFor: "h1, h2",
    modules: ["network.e911"],
    steps: [{ click: { role: "tab", name: "Trail" } }, { waitFor: { css: "table tbody tr" } }],
    crop: { text: "Every location lookup", up: 1 },
  },
  {
    name: "ct-watch",
    path: "/network/ct-watch",
    waitFor: "h1, h2",
    modules: ["security.ct_watch"],
  },
  {
    name: "tenants",
    path: "/admin/tenants",
    waitFor: "h1, h2",
    modules: ["ipam.tenants"],
    crop: { role: "table" },
  },
  {
    name: "vsphere",
    path: "/vsphere",
    waitFor: "h1, h2",
    modules: ["integrations.vsphere"],
    steps: [{ click: { role: "button", name: "Add vCenter", nth: 0 } }, { waitFor: DIALOG }],
    crop: DIALOG,
  },
  {
    name: "ddi-mirror",
    path: "/admin/ddi-mirror",
    waitFor: "h1, h2",
    modules: ["migration.ddi_mirror"],
    steps: [{ click: { role: "button", name: "Add source" } }, { waitFor: DIALOG }],
    crop: DIALOG,
  },
  {
    name: "alerts",
    path: "/admin/alerts",
    waitFor: "h1, h2",
    steps: [{ scroll: { css: "tr:has-text('dhcp_discover_flood')" } }],
    highlight: { css: "tr:has-text('dhcp_discover_flood')" },
    cropTo: { css: "tr:has-text('dhcp_discover_flood')" },
    cropPad: 150,
  },
  {
    name: "backup",
    path: "/admin/backup",
    waitFor: "h1, h2",
    steps: [
      { click: { role: "tab", name: "Destinations" } },
      { click: { css: "button[title='Edit'], button[aria-label='Edit']" } },
      { waitFor: DIALOG },
    ],
    crop: DIALOG,
  },
  {
    // The DNS Queries filter bar: the View and Answered-by filters and the
    // exports. The query rows themselves come from a live agent, so the demo
    // has none; the bar is the new part either way.
    name: "logs-dns-query-filters",
    path: "/logs",
    waitFor: "h1, h2",
    highlight: { text: "Answered by", up: 1 },
    cropTo: { text: "Answered by", up: 2 },
    cropPad: 6,
  },
  {
    // Copilot Watch (#4405): status, Run now / Pause and the findings tab. The
    // demo has no findings (they need an AI provider).
    name: "ai-watch",
    path: "/admin/ai/watch",
    waitFor: "h1, h2",
    modules: ["ai.watch"],
  },
  {
    // The report over the demo seed: corp.example.com's A records, against IPAM.
    name: "dns-dangling-records",
    path: "/dns/dangling",
    waitFor: "h1, h2",
    steps: [{ waitFor: { css: "table tbody tr" } }],
  },
  {
    // Query-log sampling (#4730). The field shows only with query logging on,
    // so the step ticks Enable (nothing is saved) and crops the card.
    name: "dns-group-options-query-sampling",
    path: "/dns",
    waitFor: "h1, h2",
    steps: [
      ...dnsGroupTab("Options"),
      { scroll: { role: "heading", name: "Query Logging" } },
      {
        click: {
          css: "div:has(> div > h4:has-text('Query Logging')) > div:first-child input[type=checkbox]",
        },
      },
      { waitFor: { label: "Query log sample rate" } },
    ],
    crop: { role: "heading", name: "Query Logging", up: 2 },
  },
];
