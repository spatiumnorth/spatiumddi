/**
 * @vitest-environment jsdom
 *
 * Turning the wheel over a number box must not step its value (#6915). jsdom
 * has no stepping of its own, so the tests read what the browser would: the
 * box is read-only while the wheel event is handled.
 */
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { afterEach, describe, expect, it, vi } from "vitest";
import { keepNumbersOnWheel } from "./numberWheel";

function box(type: string): HTMLInputElement {
  const el = document.createElement("input");
  el.type = type;
  document.body.append(el);
  return el;
}

/** `readOnly` as a default action running after the listeners sees it. */
function wheel(el: HTMLElement): { readOnly: boolean; prevented: boolean } {
  let readOnly = false;
  el.addEventListener(
    "wheel",
    () => {
      readOnly = (el as HTMLInputElement).readOnly;
    },
    { once: true },
  );
  const event = new WheelEvent("wheel", { bubbles: true, cancelable: true });
  el.dispatchEvent(event);
  return { readOnly, prevented: event.defaultPrevented };
}

let remove: () => void = () => {};

afterEach(() => {
  remove();
  vi.useRealTimers();
  document.body.innerHTML = "";
});

describe("number boxes and the wheel (#6915)", () => {
  it("holds a focused number box while the wheel turns", () => {
    vi.useFakeTimers();
    remove = keepNumbersOnWheel();
    const el = box("number");
    el.focus();
    // The event is not cancelled, so the page or dialog still scrolls.
    expect(wheel(el)).toEqual({ readOnly: true, prevented: false });
    expect(document.activeElement).toBe(el);
    vi.runAllTimers();
    expect(el.readOnly).toBe(false);
  });

  it("leaves other boxes, and a read-only one, as they are", () => {
    vi.useFakeTimers();
    remove = keepNumbersOnWheel();
    const text = box("text");
    text.focus();
    expect(wheel(text).readOnly).toBe(false);
    const fixed = box("number");
    fixed.readOnly = true;
    fixed.focus();
    wheel(fixed);
    vi.runAllTimers();
    expect(fixed.readOnly).toBe(true);
  });

  it("is installed by the console's entry point", () => {
    // jsdom replaces URL, so the path is built from the package root.
    const main = readFileSync(join(process.cwd(), "src/main.tsx"), "utf8");
    expect(main).toMatch(/^keepNumbersOnWheel\(\);$/m);
  });
});
