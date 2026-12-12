/**
 * @vitest-environment jsdom
 *
 * A bulk delete's bar goes only when its request answers. The hand-off it
 * arms on the press must still move focus on when that answer takes longer
 * than the watcher's few seconds (#5208).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { handOffFocusOnRemove } from "./focus-return";

afterEach(() => {
  vi.useRealTimers();
  document.body.innerHTML = "";
});

function page() {
  document.body.innerHTML = `
    <main>
      <div id="bar"><button id="del">Bulk delete</button></div>
      <table><thead><tr><th>
        <input type="checkbox" id="all" aria-label="Select all" />
      </th></tr></thead></table>
    </main>`;
  const btn = document.getElementById("del") as HTMLButtonElement;
  btn.focus();
  return btn;
}

// MutationObserver callbacks run as microtasks.
const flush = () => new Promise((r) => queueMicrotask(() => r(undefined)));

describe("hand-off waits for the request to settle (#5208)", () => {
  it("moves focus on when the bar goes after a slow answer", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const btn = page();
    let answer: () => void = () => {};
    const settled = new Promise<void>((r) => {
      answer = r;
    });
    handOffFocusOnRemove(btn, undefined, settled);
    expect(document.activeElement).toBe(btn);

    vi.advanceTimersByTime(6500);
    answer();
    await settled;
    await flush();
    document.getElementById("bar")!.remove();
    await flush();

    expect(document.activeElement).toBe(document.getElementById("all"));
  });

  it("stops watching a few seconds after the answer", async () => {
    vi.useFakeTimers({ toFake: ["setTimeout", "clearTimeout"] });
    const btn = page();
    const settled = Promise.resolve();
    handOffFocusOnRemove(btn, undefined, settled);
    await settled;
    await flush();

    vi.advanceTimersByTime(6000);
    document.getElementById("bar")!.remove();
    await flush();

    expect(document.activeElement).toBe(document.body);
  });
});
