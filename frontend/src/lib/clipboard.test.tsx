/**
 * @vitest-environment jsdom
 */
// #5471: on a non-secure page the execCommand fallback must work while a
// focus-trapping modal menu is open, and must report failure honestly.
import { afterEach, describe, expect, it, vi } from "vitest";
import { copyToClipboard } from "./clipboard";

afterEach(() => {
  document.body.innerHTML = "";
  vi.restoreAllMocks();
});

describe("copyToClipboard fallback inside a focus trap", () => {
  it("mounts the textarea inside the open menu and copies from it", async () => {
    Object.defineProperty(window, "isSecureContext", {
      value: false,
      configurable: true,
    });
    const menu = document.createElement("div");
    menu.setAttribute("role", "menu");
    const item = document.createElement("div");
    item.setAttribute("role", "menuitem");
    item.tabIndex = 0;
    menu.appendChild(item);
    document.body.appendChild(menu);
    item.focus();
    // Emulate Radix's trap: focus outside the menu is pulled back.
    document.addEventListener("focusin", (e) => {
      if (!menu.contains(e.target as Node)) item.focus();
    });
    let copiedFrom: Element | null = null;
    (document as unknown as { execCommand: unknown }).execCommand = vi.fn(
      () => {
        copiedFrom = document.activeElement;
        return true;
      },
    );
    expect(await copyToClipboard("10.0.10.10")).toBe(true);
    expect((copiedFrom as unknown as HTMLElement).tagName).toBe("TEXTAREA");
    expect(document.activeElement).toBe(item);
  });
});
