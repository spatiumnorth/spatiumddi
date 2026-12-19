// Guard for #3821: a dialog draws a refusal through <FormError> (role="alert"),
// never as a plain red <p>/<div>, which a screen reader does not announce.
// A source scan, a heuristic: an element with a destructive/red text class,
// opened right after an error-ish `cond &&`, in a file that holds a dialog.
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";

const SRC = join(__dirname, "..");

// Conditions that are not a refusal of a save (stored last-run state, field
// hints, page-level notices).
const NOT_A_REFUSAL =
  /last_|fingerbank|error_message|valueError|hostnameErr|(?<![\w.])errors\.|validationError|pageError|reauthFailed|latest\.|optionsError|syncError|logoError|cr\.error|status === "error"|run\.error/;

const PLAIN_BOX =
  /\{(?<cond>[^{}\n]*?(?:[eE]rr|[fF]ail|[rR]efus|[bB]locked)[^{}\n]*?)\s*&&\s*\(?\s*<(?<tag>[a-z][a-z0-9]*)\s+className="(?<cls>[^"]*)"\s*>(?:(?!<\/?(?:p|div|ul|li|button)\b)[\s\S])*?<\/\k<tag>>/g;

// A ternary form, `m.isError ? (<div key=".." className="..">..</div>) : null`,
// with attributes (key) ahead of className (#4404).
const PLAIN_TERNARY =
  /(?<cond>[\w.]*(?:[eE]rr|[fF]ail|[rR]efus)[\w.]*)\s*\?\s*\(?\s*<(?<tag>[a-z][a-z0-9]*)\s+(?:[a-zA-Z-]+=(?:\{[^}]*\}|"[^"]*")\s+)*?className="(?<cls>[^"]*)"\s*>(?:(?!<\/?(?:p|div|ul|li|button)\b)[\s\S])*?<\/\k<tag>>/g;

function files(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory()
      ? files(join(dir, e.name))
      : e.name.endsWith(".tsx") && !e.name.includes(".test.")
        ? [join(dir, e.name)]
        : [],
  );
}

export function plainRefusalBoxes(source: string, ternary = false): string[] {
  const out: string[] = [];
  for (const m of [
    ...source.matchAll(PLAIN_BOX),
    ...(ternary ? source.matchAll(PLAIN_TERNARY) : []),
  ]) {
    const { cond, cls } = m.groups as { cond: string; cls: string };
    if (NOT_A_REFUSAL.test(cond)) continue;
    if (!/text-(destructive|red-|rose-)/.test(cls)) continue;
    if (/\bbg-destructive(?!\/)/.test(cls) || /hover:/.test(cls)) continue;
    if (m[0].includes("role=")) continue;
    out.push(cond.trim());
  }
  return out;
}

// An error component (`function ApplyErrorBanner`) whose box carries no role
// is the same defect one call site removed: `<ApplyErrorBanner error={e} />`
// has no className for the scans above to read (#4745).
const ERROR_COMPONENT =
  /\nfunction\s+(?<name>[A-Z]\w*(?:Error|Banner|Refusal)\w*|(?:[A-Z]\w*)?Conflict\w*)\s*\([\s\S]*?\n\}\n/g;

export function plainErrorComponents(source: string): string[] {
  const out: string[] = [];
  for (const m of source.matchAll(ERROR_COMPONENT)) {
    const body = m[0];
    if (!/className="[^"]*text-(destructive|red-|rose-)/.test(body)) continue;
    if (body.includes("role=")) continue;
    out.push((m.groups as { name: string }).name);
  }
  return out;
}

// A tinted refusal box whose red is on the box (`border-destructive/30
// bg-destructive/10`) and on a heading inside it, so no text class sits on the
// box for the scans above to read: Sync with server's push errors (#4942).
const BOX_OPENING =
  /<(?<tag>div|p|section|aside)\b(?<attrs>[^<>]*?\bclassName="(?<cls>[^"]*)"[^<>]*)>/g;

export function plainTintedBoxes(source: string, rel = ""): string[] {
  if (!source.includes("Modal") && !source.includes("fixed inset")) return [];
  const out: string[] = [];
  for (const m of source.matchAll(BOX_OPENING)) {
    const { attrs, cls } = m.groups as { attrs: string; cls: string };
    if (!/\bborder-destructive\/\d+/.test(cls)) continue;
    if (!/\bbg-destructive\/\d+/.test(cls)) continue;
    if (/role=/.test(attrs)) continue;
    // A static warning that names a failure mode, not a result.
    if (rel === "components/ui/delete-choice-modal.tsx") continue;
    // Only a box that talks about an error: a static warning ("irreversible")
    // is advice, not a result the operator is waiting on.
    const inner = source.slice(m.index, m.index + 400);
    if (!/errors?\b|refus|fail/i.test(inner.slice(m[0].length))) continue;
    const line = source.slice(0, m.index).split("\n").length;
    out.push(`line ${line}`);
  }
  return out;
}

// An amber warning box that blocks the commit is a refusal too (#4986): Bulk
// allocate's conflicts box stops "Abort if any conflict", yet is amber, so no
// scan above reads it. A box is blocking when its body is conditional on a
// `blockedBy*` flag; an amber note without one is informational and exempt.
const AMBER_OPENING =
  /<(?<tag>div|p|section|aside)\b(?<attrs>[^<>]*?\bclassName="(?<cls>[^"]*)"[^<>]*)>/g;

export function plainAmberBlockingBoxes(source: string): string[] {
  if (!source.includes("Modal") && !source.includes("fixed inset")) return [];
  const out: string[] = [];
  for (const m of source.matchAll(AMBER_OPENING)) {
    const { attrs, cls } = m.groups as { attrs: string; cls: string };
    if (!/\bborder-amber-\d+/.test(cls) || !/\bbg-amber-\d+/.test(cls))
      continue;
    if (/role=/.test(attrs)) continue;
    const rest = source.slice(m.index + m[0].length);
    // Up to the box's own end: the next amber box or the function's close.
    const end = rest.search(/\n\}\n|border-amber-\d+/);
    const inner = end < 0 ? rest : rest.slice(0, end);
    // A box drawn under a `{...Conflict && (` condition, or the root of a
    // `...Warning|Conflict...` component, answers a press and changes
    // what the next press does (#5646): "Adopt existing & save", "Allocate
    // anyway", "Reload".
    const before = source.slice(0, m.index);
    const fn = before.slice(before.lastIndexOf("\nfunction"));
    const armsNextPress =
      /\{\s*\w*[cC]onflict\s*&&\s*\(?\s*$/.test(before) ||
      /^\nfunction\s+\w*(?:Warning|Conflict)\w*\s*\([^]*?\{\s*return\s*\(\s*$/.test(
        fn,
      );
    if (!armsNextPress && !/\bblockedBy\w*\s*&&/.test(inner)) continue;
    out.push(`line ${source.slice(0, m.index).split("\n").length}`);
  }
  return out;
}

// A red chip (`bg-red-500/15 text-red-600`) drawn with a `.msg`: a Test result
// beside a row's status. Its class used to be built by string concatenation
// under a condition that named no error, so none of the scans above could
// read it (#4966); it is now a literal per state, and a literal red chip
// needs a role too.
const CHIP_OPENING =
  /<(?<tag>span|div|p)\b(?<attrs>[^<>]*?\bclassName="(?<cls>[^"]*)"[^<>]*)>/g;

export function plainRedChips(source: string): string[] {
  if (!source.includes("Modal") && !source.includes("fixed inset")) return [];
  const out: string[] = [];
  for (const m of source.matchAll(CHIP_OPENING)) {
    const { attrs, cls } = m.groups as { attrs: string; cls: string };
    if (!/\bbg-red-\d+\/\d+/.test(cls)) continue;
    if (!/\btext-red-\d+/.test(cls)) continue;
    if (/role=/.test(attrs)) continue;
    // Only a chip that draws a result's message (`{ts.msg}`); a static status
    // label ("armed", "push failing") is standing state, not an answer.
    const inner = source.slice(m.index + m[0].length, m.index + 600);
    const end = inner.indexOf(`</${m.groups!.tag}>`);
    if (!/\{[\w.]*\.msg\}/.test(end < 0 ? inner : inner.slice(0, end)))
      continue;
    const line = source.slice(0, m.index).split("\n").length;
    out.push(`line ${line}`);
  }
  return out;
}

// A Test result line whose red is built in an expression, under a condition
// that holds a result rather than an error: `className={`text-xs ${r.ok ?
// "text-emerald-600" : "text-destructive"}`}`. No scan above reads a class
// that is not a literal, so every Test Connection dialog drew its failure
// unannounced (#5123). Such a line needs a role (status when ok, alert not).
// Any `className={...}` expression counts, not just a template or cn(): the IP
// detail Wake line built its class as `{"a " + (msg.ok ? "x" : "y")}` and a
// scan keyed on `{\`` / `{cn(` walked past it (#5213).
const RESULT_OPENING =
  /<(?<tag>span|p|div)\b(?<attrs>[^<>]*?\bclassName=\{[^<>]*?)>/g;

export function plainResultLines(source: string): string[] {
  const out: string[] = [];
  for (const m of source.matchAll(RESULT_OPENING)) {
    const attrs = (m.groups as { attrs: string }).attrs;
    if (!/\.(?:ok|success)\s*\?|status\s*===\s*"ok"\s*\?/.test(attrs)) continue;
    if (!/(?:text|border)-(destructive|red-|rose-)/.test(attrs)) continue;
    if (/role=/.test(attrs)) continue;
    out.push(`line ${source.slice(0, m.index).split("\n").length}`);
  }
  return out;
}

// A passing Test chip keyed on its status in the condition, outside the tag:
// `{ts && ts.status === "ok" && (<span className="...">{ts.msg}</span>)}`. The
// scans above read only a class that carries the colour, so a green or muted
// chip passed them and a screen reader never heard the pass, nor the UDP
// "delivery cannot be confirmed" (#5358). It is a polite role="status".
const PASS_CHIP_OPENING =
  /\{\s*[\w.]+\s*&&\s*[\w.]+\.status\s*===\s*"(?:ok|sent)"\s*&&\s*\(?\s*<(?<tag>span|p|div)\b(?<attrs>[^<>]*)>/g;

// The same pass drawn as a box keyed on `.ok`, its tint chosen by `.warning ?`
// (the backup destination Test, #5358).
const PASS_BOX_OPENING =
  /\{\s*[\w.?]+\.ok\s*&&\s*\(?\s*<(?:div|p|span)\b(?<attrs>[^<>]*?\.warning\s*\?[^<>]*)>/g;

export function plainPassingChips(source: string): string[] {
  const out: string[] = [];
  for (const m of source.matchAll(PASS_BOX_OPENING)) {
    if (/role=/.test((m.groups as { attrs: string }).attrs)) continue;
    out.push(`line ${source.slice(0, m.index).split("\n").length}`);
  }
  for (const m of source.matchAll(PASS_CHIP_OPENING)) {
    if (/role=/.test((m.groups as { attrs: string }).attrs)) continue;
    const inner = source.slice(m.index + m[0].length, m.index + 600);
    const end = inner.indexOf(`</${m.groups!.tag}>`);
    if (!/\{[\w.]*\.msg\}/.test(end < 0 ? inner : inner.slice(0, end)))
      continue;
    out.push(`line ${source.slice(0, m.index).split("\n").length}`);
  }
  return out;
}

// A red box that holds a button or a nested block, on a page with no dialog:
// the sign-in refusal, the import tabs' errors, Features' toggle refusal. The
// scans above skip a box with a nested element (PLAIN_BOX) or a file without a
// dialog (plainTintedBoxes), so each drew unannounced (#5212). Any element
// tinted red (`border-X/n bg-X/n`) opened right after an error-ish `cond &&`
// needs a role, in any file; so does a red `<ul>` list of refusals.
const RED_BOX_OPENING =
  /\{(?<cond>[^{}\n]*?(?:[eE]rr|[fF]ail|[rR]efus|!\w[\w.]*\.ok\b)[^{}\n]*?)\s*(?:&&|\?)\s*\(?\s*<(?<tag>div|p|section|aside)\b(?<attrs>[^<>]*?\bclassName="(?<cls>[^"]*)"[^<>]*)>/g;
const RED_LIST_OPENING =
  /\{(?<cond>[^{}\n]*?(?:[eE]rr|[fF]ail|[rR]efus)[^{}\n]*?)\s*&&\s*\(?\s*<ul\b(?<attrs>[^<>]*?\bclassName="(?<cls>[^"]*)"[^<>]*)>/g;

export function plainRedTintedBoxes(source: string): string[] {
  const out: string[] = [];
  for (const m of source.matchAll(RED_BOX_OPENING)) {
    const { cond, attrs, cls } = m.groups as {
      cond: string;
      attrs: string;
      cls: string;
    };
    if (NOT_A_REFUSAL.test(cond)) continue;
    if (!/\bborder-(destructive|red-\d+|rose-\d+)\/\d+/.test(cls)) continue;
    if (!/\bbg-(destructive|red-\d+|rose-\d+)\/\d+/.test(cls)) continue;
    if (/role=/.test(attrs)) continue;
    out.push(cond.trim());
  }
  for (const m of source.matchAll(RED_LIST_OPENING)) {
    const { cond, attrs, cls } = m.groups as {
      cond: string;
      attrs: string;
      cls: string;
    };
    if (NOT_A_REFUSAL.test(cond)) continue;
    if (!/\btext-(destructive|red-\d+|rose-\d+)/.test(cls)) continue;
    if (/role=/.test(attrs)) continue;
    out.push(`${cond.trim()} (list)`);
  }
  return out;
}

// Boxes that are stored or passive state, shown on page load rather than in
// response to something the operator just did. A role="alert" there would be
// announced on every load (FleetTab and ClusterUpgradeTab render many rows), so
// they are exempt by name, with the reason. Everything else the scan finds must
// carry a role (#4765).
const STANDING_STATE: Record<string, { names: string[]; why: string }> = {
  "components/ServicesPanel.tsx": {
    names: ["query.data?.error"],
    why: "the inventory fetch's own failure, drawn on load rather than after an action",
  },
  "pages/admin/ChangeRequestsPage.tsx": {
    names: ["isPending && otherRefusal && !scopeChanged"],
    why: "a pending row's own re-read finding its change can no longer run (#5657), one per table row, read on load; the Approve dialog announces it with role=alert",
  },
  "pages/RequestsPage.tsx": {
    names: ["r.error"],
    why: "a failed request's stored reason, one per table row",
  },
  "pages/appliance/ClusterOverview.tsx": {
    names: ["probeFailed"],
    why: "the stored CoreDNS probe result, standing cluster health",
  },
  "pages/appliance/EtcdSnapshotsCard.tsx": {
    names: ["failed && !inFlight"],
    why: "the stored outcome of the last restore",
  },
  "pages/appliance/ClusterUpgradeTab.tsx": {
    names: [
      "progress.error",
      "progress.release_failed",
      "runError",
      ".error",
      "bump.error",
      "FailureBanner",
    ],
    why: "stored upgrade-run progress, per node and per run",
  },
  "pages/appliance/FleetTab.tsx": {
    names: ["PortConflictBanner", "RoleSwitchStateBanner"],
    why: "a node's standing port-conflict and role-switch state, per row",
  },
};

const found = new Map<string, string[]>();
const exempted = new Map<string, string[]>();
for (const f of files(SRC)) {
  const rel = relative(SRC, f);
  const text = readFileSync(f, "utf8");
  const all = [
    ...plainRefusalBoxes(text, true),
    ...plainErrorComponents(text),
    ...plainTintedBoxes(text, rel),
    ...plainAmberBlockingBoxes(text),
    ...plainRedChips(text),
    ...plainResultLines(text),
    ...plainPassingChips(text),
  ];
  // The #5212 scan overlaps the ones above for a box they already read.
  for (const h of plainRedTintedBoxes(text)) if (!all.includes(h)) all.push(h);
  const skip = [...(STANDING_STATE[rel]?.names ?? [])];
  const hits = all.filter((h) => !skip.includes(h));
  if (hits.length) found.set(rel, hits);
  const ex = all.filter((h) => skip.includes(h));
  if (ex.length) exempted.set(rel, ex);
}

describe("dialog refusals are announced (#3821)", () => {
  it("detects a plain red refusal box", () => {
    const src = `function XModal(){ return <Modal>{error && <p className="text-xs text-destructive">{error}</p>}</Modal>; }`;
    expect(plainRefusalBoxes(src)).toEqual(["error"]);
    expect(plainRefusalBoxes(src.replace("<p ", '<p role="alert" '))).toEqual(
      [],
    );
  });

  it("detects a plain red span (#4354)", () => {
    const src = `function XModal(){ return <Modal>{err && <span className="mt-2 block text-destructive">{err}</span>}</Modal>; }`;
    expect(plainRefusalBoxes(src)).toEqual(["err"]);
  });

  it("detects a plain red ternary box with key before className (#4404)", () => {
    const src = `function XModal(){ return <Modal>{rows.map((m) => m.isError ? (<div key="a" className="px-3 text-xs text-destructive">{m.error}</div>) : null)}</Modal>; }`;
    expect(plainRefusalBoxes(src, true)).toEqual(["m.isError"]);
    expect(
      plainRefusalBoxes(src.replace("<div ", '<div role="alert" '), true),
    ).toEqual([]);
  });

  it("detects a red rose box and an error component without a role (#4745)", () => {
    const rose = `function XModal(){ return <Modal>{error && <div className="text-sm text-rose-600">{error}</div>}</Modal>; }`;
    expect(plainRefusalBoxes(rose)).toEqual(["error"]);
    const comp = `\nfunction ApplyErrorBanner({ e }) {\n  return <div className="text-destructive">{e}</div>;\n}\n`;
    expect(plainErrorComponents(comp)).toEqual(["ApplyErrorBanner"]);
    expect(
      plainErrorComponents(comp.replace("<div ", '<div role="alert" ')),
    ).toEqual([]);
  });

  it("detects a response's error list and a conflict list without a role (#4832)", () => {
    const list = `function XModal(){ return <Modal>{result.errors.length > 0 && (<div className="mt-1 text-destructive">{result.errors.join("; ")}</div>)}</Modal>; }`;
    expect(plainRefusalBoxes(list)).toEqual(["result.errors.length > 0"]);
    expect(
      plainRefusalBoxes(list.replace("<div ", '<div role="alert" ')),
    ).toEqual([]);
    const hint = `function XModal(){ return <Modal>{errors.name && <p className="text-destructive">{errors.name}</p>}</Modal>; }`;
    expect(plainRefusalBoxes(hint)).toEqual([]);
    const comp = `\nfunction ConflictList({ c }) {\n  return <div className="text-red-900">{c}</div>;\n}\n`;
    expect(plainErrorComponents(comp)).toEqual(["ConflictList"]);
  });

  it("detects a tinted refusal box without a role (#4942)", () => {
    const box = `function XModal(){ return <Modal><div className="mt-2 rounded-md border border-destructive/30 bg-destructive/10 p-3"><div className="text-destructive">Push errors</div></div></Modal>; }`;
    expect(plainTintedBoxes(box)).toEqual(["line 1"]);
    expect(
      plainTintedBoxes(box.replace("<div ", '<div role="alert" ')),
    ).toEqual([]);
  });

  it("detects an amber box that blocks the commit, not an amber note (#4986)", () => {
    const box = `function XModal(){ return <Modal>{n > 0 && (<div className="rounded border border-amber-300 bg-amber-50 p-3"><ul/>{blockedByAbort && <p>Mode is abort</p>}</div>)}</Modal>; }`;
    expect(plainAmberBlockingBoxes(box)).toEqual(["line 1"]);
    expect(
      plainAmberBlockingBoxes(
        box.replace(
          "<div ",
          '<div role={blockedByAbort ? "alert" : undefined} ',
        ),
      ),
    ).toEqual([]);
    const note = `function XModal(){ return <Modal><div className="rounded border border-amber-300 bg-amber-50 p-3">{w}</div></Modal>; }`;
    expect(plainAmberBlockingBoxes(note)).toEqual([]);
  });

  it("detects an amber box that arms the next press, and a rose box under an `.ok` check (#5646)", () => {
    const conflict = `function XModal(){ return <Modal>{conflict && (<div className="rounded border border-amber-300 bg-amber-50 p-3">Reload</div>)}</Modal>; }`;
    expect(plainAmberBlockingBoxes(conflict)).toEqual(["line 1"]);
    expect(
      plainAmberBlockingBoxes(conflict.replace("<div ", '<div role="alert" ')),
    ).toEqual([]);
    const banner = `\nfunction CollisionWarningBanner({ w }) {\n  return (\n    <div className="rounded-md border border-amber-500/60 bg-amber-500/10 p-2">{w}</div>\n  );\n}\n`;
    expect(plainAmberBlockingBoxes(banner + "Modal")).toEqual(["line 4"]);
    expect(
      plainAmberBlockingBoxes(banner.replace("<div ", '<div role="alert" ')),
    ).toEqual([]);
    const rose = `function XModal(){ return <Modal>{answered && !answered.ok ? (<p className="rounded border border-rose-500/30 bg-rose-500/10 text-rose-600">x</p>) : null}</Modal>; }`;
    expect(plainRedTintedBoxes(rose)).toEqual(["answered && !answered.ok"]);
    expect(
      plainRedTintedBoxes(rose.replace("<p ", '<p role="alert" ')),
    ).toEqual([]);
  });

  it("detects a red chip without a role (#4966)", () => {
    const chip = `function XModal(){ return <Modal><span className="ml-2 rounded bg-red-500/15 px-1 text-red-600">{ts.msg}</span></Modal>; }`;
    expect(plainRedChips(chip)).toEqual(["line 1"]);
    expect(
      plainRedChips(chip.replace("<span ", '<span role="alert" ')),
    ).toEqual([]);
  });

  it("detects a Test result line whose red class is built in an expression (#5123)", () => {
    const line = `function XModal(){ return <Modal>{testResult && (<span className={\`text-xs \${testResult.ok ? "text-emerald-600" : "text-destructive"}\`}>{testResult.message}</span>)}</Modal>; }`;
    expect(plainResultLines(line)).toEqual(["line 1"]);
    expect(
      plainResultLines(
        line.replace(
          "<span ",
          '<span role={testResult.ok ? "status" : "alert"} ',
        ),
      ),
    ).toEqual([]);
    const run = `function X(){ return <div className={\`text-xs \${d.success ? "text-emerald-700" : "text-destructive"}\`}>{d.error}</div>; }`;
    expect(plainResultLines(run)).toEqual(["line 1"]);
    const cnBox = `function X(){ return <div className={cn("p-2", r.ok ? "bg-emerald-50" : "bg-rose-50 text-rose-800")}>x</div>; }`;
    expect(plainResultLines(cnBox)).toEqual(["line 1"]);
    const concat = `<div className={"a " + (m.ok ? "text-emerald-700" : "text-destructive")}>x</div>`;
    expect(plainResultLines(concat)).toEqual(["line 1"]);
    expect(
      plainResultLines(concat.replace("<div ", '<div role="alert" ')),
    ).toEqual([]);
  });

  it("detects a passing Test chip without a role (#5358)", () => {
    const chip = `{ts && ts.status === "ok" && (<span className="ml-2 text-emerald-600">{ts.msg}</span>)}`;
    expect(plainPassingChips(chip)).toEqual(["line 1"]);
    expect(
      plainPassingChips(chip.replace("<span ", '<span role="status" ')),
    ).toEqual([]);
    expect(plainPassingChips(chip.replace('"ok"', '"sent"'))).toEqual([
      "line 1",
    ]);
  });

  it("detects a passing box tinted by its warning, without a role (#5358)", () => {
    const box = `{t.data?.ok && (<div className={\`px-3 \${t.data.warning ? "a" : "b"}\`}>x</div>)}`;
    expect(plainPassingChips(box)).toEqual(["line 1"]);
    expect(
      plainPassingChips(box.replace("<div ", '<div role="status" ')),
    ).toEqual([]);
  });

  it("detects a red box with a button or nested block, and a red list (#5212)", () => {
    const box = `function Page(){ return <div>{error && (<div className="flex rounded-md border border-destructive/30 bg-destructive/10 text-destructive"><span>{error}</span><button type="button">x</button></div>)}</div>; }`;
    expect(plainRedTintedBoxes(box)).toEqual(["error"]);
    expect(
      plainRedTintedBoxes(
        box.replace("<div className", '<div role="alert" className'),
      ),
    ).toEqual([]);
    const red = `function P(){ return <div>{toggleError && (<div className="border border-red-500/40 bg-red-500/10 text-red-700">{toggleError}</div>)}</div>; }`;
    expect(plainRedTintedBoxes(red)).toEqual(["toggleError"]);
    const list = `function P(){ return <div>{policyErrors.length > 0 && (<ul className="list-disc text-sm text-destructive"><li>x</li></ul>)}</div>; }`;
    expect(plainRedTintedBoxes(list)).toEqual([
      "policyErrors.length > 0 (list)",
    ]);
  });

  it("no error or refusal box is drawn without a role", () => {
    expect(
      Object.fromEntries(found),
      "use <FormError> from components/ui/form-error (or role=alert) for a refusal; a stored state needs an entry in STANDING_STATE with a reason",
    ).toEqual({});
  });

  it("every standing-state exemption still matches a box", () => {
    for (const [file, { names }] of Object.entries(STANDING_STATE)) {
      const mine = exempted.get(file) ?? [];
      expect(mine.filter((n) => names.includes(n)).sort(), file).toEqual(
        names.slice().sort(),
      );
    }
  });

  it("reads a file that holds no dialog (#4965)", () => {
    const src = `function Card(){ return <div>{reveal.isError && (<div className="flex rounded-md border text-destructive"><span>{e}</span></div>)}{selectiveBlockedByPlainFormat && (<div className="text-xs text-destructive">no</div>)}</div>; }`;
    expect(plainRefusalBoxes(src)).toEqual([
      "reveal.isError",
      "selectiveBlockedByPlainFormat",
    ]);
  });
});
