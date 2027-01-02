// Guard for #5122: a delete that was asked about must still hand focus on once
// its row goes. Since #7225 the console asks in its own dialog, so this source
// scan (a heuristic) checks the three ways that can be lost:
//   1. a browser confirm() comes back and starts the mutation unarmed;
//   2. a dialog's run() is given a `.mutate(`, which returns at once: the
//      dialog closes before the answer, losing a refusal and, on a slow
//      delete, the focus (#5208);
//   3. in a drawer with its own hand-off (rescueFocusRef), a run() does not
//      arm it, and the dialog's fallback lands outside the drawer.
import { readdirSync, readFileSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";

const SRC = join(__dirname, "..");

// A confirm() whose block starts a mutation within this many characters.
const CONFIRM_THEN_MUTATE =
  /(?<![\w.])(?:(?:window|globalThis)\.)?confirm\((?<body>(?:(?!(?<![\w.])(?:(?:window|globalThis)\.)?confirm\()[\s\S]){0,400}?)\.mutate\(/g;

// A useConfirmAction `run(...)` call, up to the dialog's next prop.
const DIALOG_RUN = /\b(?:confirm\w*|rename)\.run\((?<body>[\s\S]*?)onClose=/g;

const ARMED =
  /armRemovalFocus\(\)|rescueFocusRef\.current\s*=\s*true|returnFocus\(/;

function files(dir: string): string[] {
  return readdirSync(dir, { withFileTypes: true }).flatMap((e) =>
    e.isDirectory()
      ? files(join(dir, e.name))
      : e.name.endsWith(".tsx") && !e.name.includes(".test.")
        ? [join(dir, e.name)]
        : [],
  );
}

export function unarmedConfirmDeletes(source: string): string[] {
  const out: string[] = [];
  for (const m of source.matchAll(CONFIRM_THEN_MUTATE)) {
    const body = (m.groups as { body: string }).body;
    if (ARMED.test(body)) continue;
    out.push(body.trim().split("\n")[0]);
  }
  return out;
}

export function unsafeDialogRuns(source: string): string[] {
  const drawer = source.includes("rescueFocusRef");
  const out: string[] = [];
  for (const m of source.matchAll(DIALOG_RUN)) {
    const body = (m.groups as { body: string }).body;
    // The drawer's rename removes no row, so there is no focus to rescue.
    const removes = /delete|remove|\bdel\b/i.test(body);
    const unarmed = drawer && removes && !ARMED.test(body);
    if (/\.mutate\(/.test(body) || unarmed) out.push(body.trim());
  }
  return out;
}

const sources = () =>
  files(SRC).map((f) => [relative(SRC, f), readFileSync(f, "utf8")] as const);

describe("asked-about deletes hand focus on (#5122)", () => {
  it("flags a confirm() that starts a mutation without arming focus", () => {
    const bad = `onClick={() => {
      if (confirm(\`Delete rule "\${r.name}"?\`)) {
        del.mutate(r.id);
      }
    }}`;
    const good = `onClick={() => {
      if (confirm(\`Delete rule "\${r.name}"?\`)) {
        armRemovalFocus();
        del.mutate(r.id);
      }
    }}`;
    expect(unarmedConfirmDeletes(bad)).toHaveLength(1);
    expect(
      unarmedConfirmDeletes(bad.replace("confirm(", "globalThis.confirm(")),
    ).toHaveLength(1);
    expect(unarmedConfirmDeletes(good)).toEqual([]);
  });

  it("flags a dialog that does not wait, or leaves the drawer unarmed", () => {
    const early = `onConfirm={() => confirmDelete.run(async (r) => del.mutate(r.id))}
      onClose={confirmDelete.close}`;
    const unarmed = `rescueFocusRef
      onConfirm={() => confirmDelete.run((s) => deleteMut.mutateAsync(s.id))}
      onClose={confirmDelete.close}`;
    expect(unsafeDialogRuns(early)).toHaveLength(1);
    expect(unsafeDialogRuns(unarmed)).toHaveLength(1);
    expect(
      unsafeDialogRuns(
        unarmed.replace(
          "(s) => ",
          "(s) => (rescueFocusRef.current = true) && ",
        ),
      ),
    ).toEqual([]);
  });

  it("no site in src has either shape", () => {
    const offenders = sources().flatMap(([file, source]) =>
      [...unarmedConfirmDeletes(source), ...unsafeDialogRuns(source)].map(
        (s) => `${file}: ${s.split("\n")[0]}`,
      ),
    );
    expect(offenders).toEqual([]);
  });

  it("still finds the dialogs it is meant to check", () => {
    const runs = sources().flatMap(([, s]) => [...s.matchAll(DIALOG_RUN)]);
    expect(runs.length).toBeGreaterThanOrEqual(14);
  });
});
