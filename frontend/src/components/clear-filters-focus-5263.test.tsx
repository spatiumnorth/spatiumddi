/**
 * @vitest-environment jsdom
 *
 * Every self-removing "Clear filters" button, on every page, hands keyboard
 * focus on before it goes (#5263, a gap in #5121's fix). The pages are too
 * large to render for this, so the guard is a source scan; the empty-state
 * case, which draws no table to fall back on, is also checked in a render.
 */
import { readFileSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useRef, useState } from "react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { handOffFocusOnRemove } from "@/components/ui/focus-return";
import { TagFilterChips } from "@/components/TagFilterChips";

afterEach(cleanup);

// vitest runs from frontend/; jsdom gives import.meta.url no file scheme.
const SRC = join(process.cwd(), "src");

function sources(): string[] {
  return readdirSync(SRC, { recursive: true, encoding: "utf8" })
    .filter((f) => f.endsWith(".tsx") && !/\.test\.tsx$/.test(f))
    .sort();
}

/** Each `<button …>…</button>` whose label is "Clear filters" or
 *  "Clear all filters", as its text or its title. */
function clearFilterButtons(src: string): { line: number; body: string }[] {
  const out: { line: number; body: string }[] = [];
  let at = src.indexOf("<button");
  while (at >= 0) {
    const end = src.indexOf("</button>", at);
    if (end < 0) break;
    const body = src.slice(at, end);
    if (
      /title="Clear (all )?filters"/.test(body) ||
      /^\s*Clear filters\s*$/m.test(body)
    ) {
      out.push({ line: src.slice(0, at).split("\n").length, body });
    }
    at = src.indexOf("<button", at + 1);
  }
  return out;
}

describe("Clear filters buttons keep focus in the page (#5263)", () => {
  it("every Clear filters button hands focus on in its click handler", () => {
    const missing: string[] = [];
    let seen = 0;
    for (const f of sources()) {
      for (const b of clearFilterButtons(readFileSync(join(SRC, f), "utf8"))) {
        seen++;
        if (!/handOffFocusOnRemove\(\s*e\.currentTarget/.test(b.body))
          missing.push(`${f}:${b.line}`);
      }
    }
    // The two #5263 sites, the five column-header clears and ListEmpty's.
    expect(seen).toBeGreaterThanOrEqual(9);
    expect(missing).toEqual([]);
  });

  it("the Zones tab's tag empty state hands focus to the tag filter", () => {
    const src = readFileSync(join(SRC, "pages/dns/DNSPage.tsx"), "utf8");
    const b = clearFilterButtons(src).find((x) =>
      x.body.includes("setTagFilters([])"),
    );
    expect(b?.body).toMatch(
      /handOffFocusOnRemove\(\s*e\.currentTarget,[\s\S]*tagFilterRef/,
    );
  });
});

// The Zones tab's shape: the empty state replaces the table, so there is no
// table to hand focus to while it is drawn.
function renderZones(preferTagFilter: boolean) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(
    <QueryClientProvider client={qc}>
      <Zones preferTagFilter={preferTagFilter} />
    </QueryClientProvider>,
  );
}

function Zones({ preferTagFilter }: { preferTagFilter: boolean }) {
  const [tags, setTags] = useState<string[]>(["nope"]);
  const tagFilterRef = useRef<HTMLDivElement | null>(null);
  return (
    <main>
      <div>
        <div className="mb-3" ref={tagFilterRef}>
          <TagFilterChips value={tags} onChange={setTags} />
        </div>
        {tags.length > 0 ? (
          <p>
            No zones match the selected tags.{" "}
            <button
              type="button"
              onClick={(e) => {
                handOffFocusOnRemove(
                  e.currentTarget,
                  preferTagFilter
                    ? () => tagFilterRef.current?.querySelector("input") ?? null
                    : undefined,
                );
                setTags([]);
              }}
            >
              Clear filters
            </button>
          </p>
        ) : (
          <table aria-label="zones">
            <tbody>
              <tr>
                <td>example.com</td>
              </tr>
            </tbody>
          </table>
        )}
      </div>
    </main>
  );
}

describe("tag empty state's Clear filters (#5263)", () => {
  it("lands on the tag filter's textbox, not the body", async () => {
    const user = userEvent.setup();
    renderZones(true);
    screen.getByRole("button", { name: "Clear filters" }).focus();
    await user.keyboard("{Enter}");
    expect(screen.getByRole("table", { name: "zones" })).toBeTruthy();
    expect(document.activeElement).toBe(screen.getByRole("textbox"));
  });

  it("without the textbox named, focus falls to a bare wrapper", async () => {
    const user = userEvent.setup();
    renderZones(false);
    screen.getByRole("button", { name: "Clear filters" }).focus();
    await user.keyboard("{Enter}");
    expect(document.activeElement).not.toBe(document.body);
    expect(document.activeElement).not.toBe(screen.getByRole("textbox"));
  });
});
