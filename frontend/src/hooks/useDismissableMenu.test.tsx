/**
 * @vitest-environment jsdom
 *
 * Esc closes a header menu also where Safari leaves the focus on an element
 * around the menu: a button click focuses the nearest focusable ancestor
 * (#7175).
 */
import { useCallback, useRef, useState } from "react";
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { captureSuccessors } from "@/components/ui/focus-return";
import { useDismissableMenu } from "./useDismissableMenu";

afterEach(() => {
  cleanup();
  document.documentElement.removeAttribute("tabindex");
});

function Menu() {
  const [open, setOpen] = useState(true);
  const containerRef = useRef<HTMLDivElement>(null);
  const onClose = useCallback(() => setOpen(false), []);
  const { onBlur } = useDismissableMenu({ open, onClose, containerRef });
  return (
    <main tabIndex={-1}>
      <div ref={containerRef} onBlur={onBlur}>
        {open && <div role="menu">items</div>}
      </div>
      <input aria-label="elsewhere" />
    </main>
  );
}

const pressEsc = () =>
  fireEvent.keyDown(document.activeElement ?? document.body, {
    key: "Escape",
  });

describe("useDismissableMenu Esc (#7175)", () => {
  it.each(["main", "html"])("closes with the focus on <%s>", (tag) => {
    render(<Menu />);
    const el = document.querySelector<HTMLElement>(tag)!;
    el.tabIndex = -1;
    el.focus();
    expect(document.activeElement).toBe(el);
    pressEsc();
    expect(screen.queryByRole("menu")).toBeNull();
  });

  it("leaves the Esc to whatever else holds the focus", () => {
    render(
      <>
        <Menu />
        <input aria-label="in another layer" />
      </>,
    );
    // focus() without a relatedTarget: the blur handler does not fire, the
    // case the focus check is the backstop for.
    const input = screen.getByLabelText("in another layer");
    input.focus();
    fireEvent.keyDown(input, { key: "Escape" });
    expect(screen.queryByRole("menu")).not.toBeNull();
  });

  it("never hands a closed dialog's focus to <html>", () => {
    // Safari: the click that opened the dialog left the focus on <body>.
    const targets = captureSuccessors(document.body).map((s) => s());
    expect(targets).not.toContain(document.documentElement);
  });
});
