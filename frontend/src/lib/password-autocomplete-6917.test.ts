/**
 * A browser fills the console's saved sign-in into a password box, and into
 * the text box before it, unless the box says `new-password`; `off` is not
 * heeded (#6917). So every password box says which of the two it is:
 * `new-password` for a credential of another system or a new password,
 * `current-password` only where the signed-in user's own one is asked for.
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join, relative } from "node:path";
import { describe, expect, it } from "vitest";

const SRC = join(__dirname, "..");

/** The boxes that ask for the reader's own password. */
const OWN_PASSWORD: Record<string, number> = {
  "components/ReauthFields.tsx": 1,
  "components/SNMPSection.tsx": 1,
  "components/ui/confirm-modal.tsx": 1,
  "pages/AccountPage.tsx": 2,
  "pages/ChangePasswordPage.tsx": 1,
  "pages/LoginPage.tsx": 1,
  "pages/admin/BreakGlassModal.tsx": 1,
  "pages/admin/FactoryResetSection.tsx": 1,
  "pages/firewall_feeds/FirewallFeedsPage.tsx": 1,
  "pages/security/BlockSyncPage.tsx": 1,
};

/** Passes its caller's props, `autoComplete` with them, to the input. */
const WRAPPER = "components/ui/password-input.tsx";

function files(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return files(path);
    return /(?<!\.test)\.tsx$/.test(name) ? [path] : [];
  });
}

/** The opening tags of `<input>` and `<PasswordInput>` in `src`. */
function inputs(src: string): string[] {
  const out: string[] = [];
  for (const m of src.matchAll(/<(input|PasswordInput)(?=\s)/g)) {
    let depth = 0;
    let quote = "";
    let i = m.index + m[0].length;
    for (; i < src.length; i++) {
      const c = src[i];
      if (quote) quote = c === quote ? "" : quote;
      else if (c === '"' || c === "'" || c === "`") quote = c;
      else if (c === "{") depth++;
      else if (c === "}") depth--;
      else if (c === ">" && depth === 0) break;
    }
    out.push(src.slice(m.index, i + 1));
  }
  return out;
}

const boxes = files(SRC).flatMap((path) => {
  const file = relative(SRC, path);
  if (file === WRAPPER) return [];
  return inputs(readFileSync(path, "utf8"))
    .filter(
      (tag) =>
        tag.startsWith("<PasswordInput") ||
        /\stype=(\{[^{}]*"password"[^{}]*\}|"password")/.test(tag),
    )
    .map((tag) => ({ file, tag }));
});

describe("password boxes and the saved sign-in (#6917)", () => {
  it("finds the console's password boxes", () => {
    expect(boxes.length).toBeGreaterThanOrEqual(70);
  });

  it("say new-password or current-password", () => {
    const silent = boxes.filter(
      ({ tag }) => !/autoComplete="(new|current)-password"/.test(tag),
    );
    expect(silent.map(({ file, tag }) => `${file}: ${tag}`)).toEqual([]);
  });

  it("ask for the saved password only to confirm who is reading", () => {
    const own: Record<string, number> = {};
    for (const { file, tag } of boxes) {
      if (!tag.includes('autoComplete="current-password"')) continue;
      own[file] = (own[file] ?? 0) + 1;
    }
    expect(own).toEqual(OWN_PASSWORD);
  });
});
