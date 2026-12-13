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

export const routes = [
  // ── README hero screenshots ────────────────────────────────────────
  { name: "dashboard", path: "/", waitFor: "h1, h2" },
  { name: "ipam", path: "/ipam", waitFor: "h1, h2" },
  { name: "dns", path: "/dns", waitFor: "h1, h2" },
  { name: "dhcp", path: "/dhcp", waitFor: "h1, h2" },
  { name: "vlans", path: "/vlans", waitFor: "h1, h2" },

  // ── Operator surfaces (post-2026.04.26) ────────────────────────────
  { name: "logs", path: "/logs", waitFor: "h1, h2" },
  { name: "trash", path: "/admin/trash", waitFor: "h1, h2" },
  { name: "platform-insights", path: "/admin/insights", waitFor: "h1, h2" },
  { name: "integrations", path: "/admin/integrations", waitFor: "h1, h2" },

  // ── Release-note screenshots (#5623) ───────────────────────────────
  // Pages whose features a release's notes show. Reached by URL only, so a
  // feature that lives in a tab, dialog or row action has no id here: its
  // bullet says ``Screenshot: none — <why>`` instead.
  { name: "e911", path: "/network/e911", waitFor: "h1, h2", modules: ["network.e911"] },
  { name: "tenants", path: "/admin/tenants", waitFor: "h1, h2", modules: ["ipam.tenants"] },
  { name: "vsphere", path: "/vsphere", waitFor: "h1, h2", modules: ["integrations.vsphere"] },
  {
    name: "ddi-mirror",
    path: "/admin/ddi-mirror",
    waitFor: "h1, h2",
    modules: ["migration.ddi_mirror"],
  },
  { name: "alerts", path: "/admin/alerts", waitFor: "h1, h2" },
  { name: "backup", path: "/admin/backup", waitFor: "h1, h2" },
  { name: "appliance-fleet", path: "/appliance", waitFor: "h1, h2" },
];
