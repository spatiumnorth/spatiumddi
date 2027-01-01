/**
 * The console's script is served before sign-in, so the build puts no release
 * number into it: the pages show what the version API answers (#6561).
 */
import { readdirSync, readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";

const ROOT = join(__dirname, "../..");

function sources(dir: string): string[] {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) return sources(path);
    return /(?<!\.test)\.tsx?$/.test(name) ? [path] : [];
  });
}

describe("the built script (#6561)", () => {
  it("is given no release stamp", () => {
    const stamped = [
      join(ROOT, "vite.config.ts"),
      ...sources(join(ROOT, "src")),
    ].filter((path) =>
      /__APP_VERSION__|VITE_APP_VERSION|pkg\.version/.test(
        readFileSync(path, "utf8"),
      ),
    );
    expect(stamped).toEqual([]);
  });
});
