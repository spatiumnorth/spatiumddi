// Headless screenshot driver for SpatiumDDI.
//
// Walks every route in ``routes.mjs``, waits for the page to settle,
// captures a fixed-viewport PNG, and drops it into
// ``docs/assets/screenshots/`` (overwrites in place — the README
// markdown doesn't change).
//
// Requires the dev stack to be running and reachable at the configured
// base URL (default ``http://localhost:8077``). Login uses admin / admin
// unless overridden — the seed data flow assumes the same defaults.
//
// Determinism levers:
//   * Fixed viewport (1520×900 default — matches the existing manual
//     screenshots' width).
//   * Fixed locale (``en-US``) + timezone (``UTC``) so date columns
//     don't drift between hosts.
//   * Animations disabled via injected CSS so React/Tailwind transitions
//     don't render half-applied.
//   * ``Date.now`` / ``new Date()`` frozen to the ``--freeze-clock``
//     timestamp (default 2026-04-26T12:00:00Z) so "5 minutes ago" labels
//     are byte-stable. Workaround for node-playwright 1.38 lacking
//     ``page.clock.install`` (added in upstream 1.45).
//
// Usage:
//   node scripts/screenshots/capture.mjs
//   node scripts/screenshots/capture.mjs --base-url http://localhost:8077
//   node scripts/screenshots/capture.mjs --user admin --password 'My$tr0ng!'
//   node scripts/screenshots/capture.mjs --only dashboard,ipam
//   node scripts/screenshots/capture.mjs --width 1920 --height 1080
//
// Run via ``make screenshots`` for the project-default invocation.

// Debian's ``node-playwright`` package installs into /usr/share/nodejs
// where Node's CommonJS resolver can find it but the native ESM
// resolver cannot. Use ``createRequire`` to load Playwright via the CJS
// path; this works whether playwright was apt-installed (Debian) or
// npm-installed (a node_modules tree adjacent to the script).
import { createRequire } from "node:module";
import { mkdir } from "node:fs/promises";
import { existsSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

import { routes } from "./routes.mjs";

const require = createRequire(import.meta.url);
const { chromium } = require("playwright");

const __filename = fileURLToPath(import.meta.url);
const __dirname = dirname(__filename);
const REPO_ROOT = resolve(__dirname, "..", "..");

// ── CLI parsing ────────────────────────────────────────────────────────
function parseArgs(argv) {
  const args = {
    baseUrl: "http://localhost:8077",
    user: "admin",
    password: "admin",
    outDir: resolve(REPO_ROOT, "docs/assets/screenshots"),
    width: 1520,
    height: 900,
    only: null, // comma-separated list of route names
    freezeClock: "2026-04-26T12:00:00Z",
    headless: true,
    chromiumPath: process.env.PLAYWRIGHT_CHROMIUM_PATH || "/usr/bin/chromium",
  };
  for (let i = 2; i < argv.length; i++) {
    const a = argv[i];
    const next = () => argv[++i];
    if (a === "--base-url") args.baseUrl = next();
    else if (a === "--user") args.user = next();
    else if (a === "--password") args.password = next();
    else if (a === "--out-dir") args.outDir = resolve(next());
    else if (a === "--width") args.width = parseInt(next(), 10);
    else if (a === "--height") args.height = parseInt(next(), 10);
    else if (a === "--only") args.only = next().split(",").map(s => s.trim());
    else if (a === "--freeze-clock") args.freezeClock = next();
    else if (a === "--no-freeze-clock") args.freezeClock = null;
    else if (a === "--headed") args.headless = false;
    else if (a === "--help" || a === "-h") {
      console.log(
        "Usage: node scripts/screenshots/capture.mjs [options]\n" +
        "  --base-url URL          API + UI base (default http://localhost:8077)\n" +
        "  --user NAME             login username (default admin)\n" +
        "  --password VALUE        login password (default admin)\n" +
        "  --out-dir PATH          where PNGs land (default docs/assets/screenshots)\n" +
        "  --width N               viewport width  (default 1520)\n" +
        "  --height N              viewport height (default 900)\n" +
        "  --only A,B              capture only the named routes\n" +
        "  --freeze-clock ISO      freeze Date.now to this timestamp\n" +
        "  --no-freeze-clock       use real wall clock\n" +
        "  --headed                show the browser window (debugging)\n"
      );
      process.exit(0);
    } else {
      console.error(`unknown arg: ${a}`);
      process.exit(2);
    }
  }
  return args;
}

// ── Determinism: frozen-clock init script ──────────────────────────────
// Replaces global Date so any UI code that calls ``new Date()`` /
// ``Date.now()`` sees a fixed instant. Locale + timezone come from the
// browser context options below; this only handles the wall-clock value.
function freezeClockScript(iso) {
  const fixedMs = Date.parse(iso);
  return `(() => {
    const FIXED = ${fixedMs};
    const RealDate = Date;
    const Frozen = function Date(...args) {
      if (!new.target) return new RealDate(FIXED).toString();
      if (args.length === 0) return new RealDate(FIXED);
      return new RealDate(...args);
    };
    Frozen.now = () => FIXED;
    Frozen.parse = RealDate.parse;
    Frozen.UTC = RealDate.UTC;
    Frozen.prototype = RealDate.prototype;
    globalThis.Date = Frozen;
  })();`;
}

// CSS injected into every page that disables animations + transitions
// so screenshots aren't captured mid-fade. ``caret-color: transparent``
// keeps the focus caret out of input snapshots.
const NO_ANIM_CSS = `
  *, *::before, *::after {
    animation-duration: 0s !important;
    animation-delay: 0s !important;
    transition-duration: 0s !important;
    transition-delay: 0s !important;
    caret-color: transparent !important;
    scroll-behavior: auto !important;
  }
  /* The React Query devtools button a vite dev server renders (a prod build has none). */
  .tsqd-parent-container, [class*="tsqd-open-btn"] { display: none !important; }
`;

// ── Login flow ─────────────────────────────────────────────────────────
// The UI's login route renders at ``/login`` with two inputs and a
// submit button. We rely on field name="username" / name="password"
// (which is what the React component uses for ARIA naming + autofill).
// On force-password-change-on-first-login the API returns a 200 with
// ``force_password_change=true`` — the UI redirects to a change-pwd
// modal. This script doesn't auto-resolve that case; rotate the admin
// password (or seed a non-default password) before running.
async function login(page, baseUrl, user, password) {
  await page.goto(`${baseUrl}/login`, { waitUntil: "networkidle" });
  // SPA — inputs only exist after React renders. Wait explicitly.
  const usernameInput = page
    .locator("input[name='username'], input[type='text']")
    .first();
  const passwordInput = page
    .locator("input[name='password'], input[type='password']")
    .first();
  await usernameInput.waitFor({ timeout: 10_000 });
  await usernameInput.fill(user);
  await passwordInput.fill(password);
  try {
    await Promise.all([
      page.waitForURL((url) => !url.pathname.startsWith("/login"), {
        timeout: 15_000,
      }),
      page.locator("button[type='submit']").first().click(),
    ]);
  } catch (e) {
    // Most common cause: bad password (we're still on /login showing an
    // error toast) or force_password_change=true (we land on a change
    // password modal). Surface a hint instead of the raw timeout.
    const stillOnLogin = page.url().includes("/login");
    if (stillOnLogin) {
      throw new Error(
        `login as '${user}' failed — still on /login after submit. ` +
        "Wrong password, or force_password_change=true on the user " +
        "(see scripts/screenshots/README.md → Login flow)."
      );
    }
    throw e;
  }
}

// ── Route steps (#5623) ────────────────────────────────────────────────
// A route may carry ``steps: [...]`` that run after the page loads and before
// the screenshot, so a feature that lives in a tab, a menu, a dialog or a row
// action (no URL of its own) can still be shown. Each step is an object with
// one action key:
//   { click: <target> }          click it (first match)
//   { hover: <target> }
//   { fill: <target>, value }    type into an input
//   { select: <target>, value }  choose an option of a <select> (value: "x" or { label })
//   { waitFor: <target> }        wait until it is visible
//   { scroll: <target> }         scroll it into view (a panel below the fold)
//   { settle: ms }               fixed pause (use sparingly)
//   { press: "Escape" }          a key
// Any step takes ``optional: true`` (skip quietly when it cannot be done).
// ``<target>`` is a CSS string, or an object: { role, name, exact? } (ARIA
// role + accessible name, the stable choice), { text, exact? }, { label },
// { placeholder }, { css } — each optionally with { within: "<css>" } to scope
// it, { nth: N } to pick the Nth match and { up: N } to take its Nth ancestor. Unlike ``waitFor`` on the route, a
// step that cannot be done FAILS the route: a screenshot of the wrong state
// must not land in the release notes.
function locate(page, t) {
  if (typeof t === "string") return page.locator(t).first();
  const scope = t.within ? page.locator(t.within).first() : page;
  let loc;
  if (t.role) loc = scope.getByRole(t.role, { name: t.name, exact: t.exact ?? false });
  else if (t.text) loc = scope.getByText(t.text, { exact: t.exact ?? false });
  else if (t.label) loc = scope.getByLabel(t.label, { exact: t.exact ?? false });
  else if (t.placeholder) loc = scope.getByPlaceholder(t.placeholder);
  else if (t.css) loc = scope.locator(t.css);
  else throw new Error(`bad step target ${JSON.stringify(t)}`);
  loc = loc.nth(t.nth ?? 0);
  // ``up: N`` — the Nth ancestor of the match: how a crop reaches the card or
  // panel that a heading sits in, when the card has no label of its own.
  return t.up ? loc.locator(`xpath=ancestor::*[${t.up}]`) : loc;
}

async function runStep(page, step) {
  // ``optional: true`` — a state the page may or may not already be in (a tree
  // node already expanded): try briefly, carry on if it is not there.
  if (step.optional) {
    try {
      await runStep(page, { ...step, optional: false, timeoutMs: 2_000 });
    } catch {
      // Not there: nothing to do.
    }
    return;
  }
  const T = step.timeoutMs ?? 10_000;
  if (step.click !== undefined) await locate(page, step.click).click({ timeout: T });
  else if (step.hover !== undefined) await locate(page, step.hover).hover({ timeout: T });
  else if (step.fill !== undefined) await locate(page, step.fill).fill(step.value, { timeout: T });
  else if (step.select !== undefined) await locate(page, step.select).selectOption(step.value, { timeout: T });
  else if (step.waitFor !== undefined) await locate(page, step.waitFor).waitFor({ state: "visible", timeout: T });
  else if (step.scroll !== undefined) await locate(page, step.scroll).scrollIntoViewIfNeeded({ timeout: T });
  else if (step.settle !== undefined) await page.waitForTimeout(step.settle);
  else if (step.press !== undefined) await page.keyboard.press(step.press);
  else throw new Error(`unknown step ${JSON.stringify(step)}`);
  // Let the query a click kicked off finish before the next step looks.
  await page.waitForLoadState("networkidle", { timeout: 5_000 }).catch(() => {});
}

// ── Per-route capture ──────────────────────────────────────────────────
async function captureRoute(page, baseUrl, route, outDir) {
  // ``viewportHeight``: a taller window for one route whose card does not fit
  // in the default 900 px; restored afterwards.
  const normal = page.viewportSize();
  if (route.viewportHeight) await page.setViewportSize({ width: normal.width, height: route.viewportHeight });
  try {
    return await captureRouteIn(page, baseUrl, route, outDir);
  } finally {
    await page.setViewportSize(normal);
  }
}

async function captureRouteIn(page, baseUrl, route, outDir) {
  const target = `${baseUrl}${route.path}`;
  await page.goto(target, { waitUntil: "domcontentloaded" });
  if (route.waitFor) {
    try {
      await page.locator(route.waitFor).first().waitFor({ timeout: 10_000 });
    } catch {
      // Fall through — the screenshot will show whatever rendered.
      // Better than failing the whole run on one finicky page.
    }
  }
  // Let React Query settle + any post-mount refetches finish.
  await page.waitForLoadState("networkidle", { timeout: 15_000 }).catch(() => {});
  for (const [i, step] of (route.steps || []).entries()) {
    try {
      await runStep(page, step);
    } catch (e) {
      // Keep what the page looked like, outside the output dir, for debugging.
      const dbg = resolve(tmpdir(), `release-shot-${route.name}-failed.png`);
      await page.screenshot({ path: dbg }).catch(() => {});
      throw new Error(`(page saved to ${dbg}) step ${i + 1} ${JSON.stringify(step)} failed: ${String(e.message).split("\n")[0]}`);
    }
  }
  // Belt + braces: a small final settle for chart libs that animate
  // even with our CSS override (Recharts uses inline transforms).
  await page.waitForTimeout(500);
  const out = resolve(outDir, `${route.name}.png`);
  await shoot(page, route, out);
  return out;
}

// ── What goes in the picture (#5623) ───────────────────────────────────
// A release-note screenshot shows the NEW feature, not the whole GUI. A route
// picks ONE mode:
//   crop: <target>        only that element's box (+ padding): a dialog, a
//                         drawer, a card, a panel — anything self-contained.
//   highlight: <target>   keep the page's context and draw a red box round
//                         the element (a new column, button, chip, tab).
//                         Optional cropTo: <target> trims the picture to the
//                         region around it so the shot stays small.
//   (neither)             the whole viewport — only when the page IS the feature.
// ``<target>`` is the same grammar as a step target. The red box is an overlay
// removed straight after the shot; it never stays in the app.
const PAD = 12; // px of context round a crop; a route's ``cropPad`` overrides it

async function boxOf(page, target) {
  const loc = locate(page, target);
  await loc.waitFor({ state: "visible", timeout: 10_000 });
  const b = await loc.boundingBox();
  if (!b) throw new Error(`no box for ${JSON.stringify(target)}`);
  return b;
}

// A clip rectangle in page (document) coordinates, padded and kept inside the page.
async function clipFor(page, target, pad = PAD) {
  const b = await boxOf(page, target);
  const doc = await page.evaluate(() => ({
    w: document.documentElement.scrollWidth,
    h: document.documentElement.scrollHeight,
    x: window.scrollX,
    y: window.scrollY,
  }));
  const x = Math.max(0, b.x + doc.x - pad);
  const y = Math.max(0, b.y + doc.y - pad);
  return {
    x,
    y,
    width: Math.min(doc.w - x, b.width + 2 * pad),
    height: Math.min(doc.h - y, b.height + 2 * pad),
  };
}

// Screenshot options for a clip. ``fullPage`` re-lays the app out at the page's
// full height (its panels scroll inside ``h-full`` containers), which moves
// what the clip was measured against, so it is used only when the clip
// really reaches below the viewport.
async function clipOpts(page, target, pad) {
  const clip = await clipFor(page, target, pad);
  if (process.env.SHOT_DEBUG) console.log("    clip", JSON.stringify(clip), JSON.stringify(target));
  const vh = page.viewportSize().height;
  return { clip, fullPage: clip.y + clip.height > vh };
}

async function shoot(page, route, out) {
  if (route.crop && route.highlight) {
    throw new Error(`route '${route.name}' sets both crop and highlight; pick one`);
  }
  if (route.crop) {
    await page.screenshot({ path: out, ...(await clipOpts(page, route.crop, route.cropPad)) });
    return;
  }
  if (route.highlight) {
    const b = await boxOf(page, route.highlight);
    await page.evaluate((r) => {
      const d = document.createElement("div");
      d.id = "__release-shot-highlight";
      d.style.cssText =
        `position:absolute;left:${r.x + window.scrollX - 5}px;top:${r.y + window.scrollY - 5}px;` +
        `width:${r.width + 10}px;height:${r.height + 10}px;border:3px solid #e11d48;` +
        "border-radius:8px;pointer-events:none;z-index:2147483647;box-sizing:border-box;";
      document.body.appendChild(d);
    }, b);
    try {
      const opts = { path: out };
      if (route.cropTo) {
        Object.assign(opts, await clipOpts(page, route.cropTo, route.cropPad));
      }
      await page.screenshot(opts);
    } finally {
      await page.evaluate(() => document.getElementById("__release-shot-highlight")?.remove());
    }
    return;
  }
  await page.screenshot({ path: out, fullPage: false });
}

// ── Stack reachability probe ───────────────────────────────────────────
// /health/live is mounted at the root (not under /api/v1) and returns
// {"status":"ok"} when the API process is alive.
async function probe(baseUrl) {
  const r = await fetch(`${baseUrl}/health/live`).catch(() => null);
  if (!r || !r.ok) {
    throw new Error(
      `dev stack not reachable at ${baseUrl}/health/live — ` +
      "start it with `make dev` (or `make up`) first."
    );
  }
}

// ── Feature modules a route needs (#5623) ──────────────────────────────
// A route may declare ``modules: ["network.e911", …]``: the default-off
// feature modules whose pages it shows. Switch them on through the admin
// API before capturing, as the demo admin. This CHANGES the instance, which
// is why the README says to point the script at a throwaway demo stack only.
async function enableModules(baseUrl, user, password, modules) {
  const api = `${baseUrl}/api/v1`;
  const login = await fetch(`${api}/auth/login`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify({ username: user, password }),
  });
  const token = login.ok ? (await login.json()).access_token : null;
  if (!token) {
    throw new Error(`cannot log in as '${user}' to enable feature modules (HTTP ${login.status})`);
  }
  for (const id of modules) {
    const r = await fetch(`${api}/admin/feature-modules/${encodeURIComponent(id)}`, {
      method: "PATCH",
      headers: { "content-type": "application/json", authorization: `Bearer ${token}` },
      body: JSON.stringify({ enabled: true }),
    });
    // Fail loud: a page captured with its module off is a screenshot of
    // the sidebar's 404, committed to the release notes.
    if (!r.ok) throw new Error(`enabling module '${id}' failed: HTTP ${r.status} ${await r.text()}`);
    console.log(`🧩  module ${id} on`);
  }
}

// ── Main ───────────────────────────────────────────────────────────────
async function main() {
  const args = parseArgs(process.argv);

  if (!existsSync(args.chromiumPath)) {
    console.error(
      `chromium not found at ${args.chromiumPath} — install with: ` +
      `sudo apt-get install -y chromium`
    );
    process.exit(1);
  }

  await probe(args.baseUrl);
  await mkdir(args.outDir, { recursive: true });

  const targets = args.only
    ? routes.filter(r => args.only.includes(r.name))
    : routes.filter(r => !r.skip);

  if (targets.length === 0) {
    console.error("no routes selected (check --only filter)");
    process.exit(2);
  }

  const missing = (args.only || []).filter((n) => !routes.some((r) => r.name === n));
  if (missing.length > 0) {
    console.error(`unknown route(s) in --only: ${missing.join(", ")} (see routes.mjs)`);
    process.exit(2);
  }
  const modules = [...new Set(targets.flatMap((r) => r.modules || []))];
  if (modules.length > 0) {
    await enableModules(args.baseUrl, args.user, args.password, modules);
  }

  console.log(`📷  ${targets.length} route(s) → ${args.outDir}`);
  console.log(`    base ${args.baseUrl}  ·  viewport ${args.width}×${args.height}`);

  const browser = await chromium.launch({
    executablePath: args.chromiumPath,
    headless: args.headless,
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
  });
  try {
    const context = await browser.newContext({
      viewport: { width: args.width, height: args.height },
      locale: "en-US",
      timezoneId: "UTC",
      deviceScaleFactor: 1,
    });
    // The app remembers the last URL of the DNS / DHCP / IPAM pages and re-opens
    // it on a bare visit; a route's steps assume a fresh page, so forget it.
    await context.addInitScript(() => {
      for (const store of [localStorage, sessionStorage]) {
        for (const k of Object.keys(store)) if (k.startsWith("spatium.lastUrl")) store.removeItem(k);
      }
    });
    if (args.freezeClock) {
      await context.addInitScript(freezeClockScript(args.freezeClock));
    }

    const page = await context.newPage();
    // Reinject the no-animation CSS after every navigation. Playwright
    // 1.38 doesn't expose ``addStyleTag`` at the context level, and a
    // single page-level call doesn't survive ``page.goto``.
    page.on("load", () => {
      page.addStyleTag({ content: NO_ANIM_CSS }).catch(() => {});
    });

    console.log("🔐  login");
    await login(page, args.baseUrl, args.user, args.password);

    let ok = 0;
    let failed = 0;
    for (const route of targets) {
      try {
        const out = await captureRoute(page, args.baseUrl, route, args.outDir);
        console.log(`✓   ${route.name.padEnd(22)} ${out}`);
        ok++;
      } catch (e) {
        console.log(`✗   ${route.name.padEnd(22)} ${e.message}`);
        failed++;
      }
    }

    console.log(`\nfinished: ${ok} ok, ${failed} failed`);
    if (failed > 0) process.exit(1);
  } finally {
    await browser.close();
  }
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});
