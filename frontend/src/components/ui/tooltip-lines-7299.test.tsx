/**
 * @vitest-environment jsdom
 *
 * A title with one reason per line stays one per line in the tooltip (#7299).
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { TooltipLayer } from "./tooltip";

afterEach(() => {
  cleanup();
  vi.useRealTimers();
});

describe("TooltipLayer lines (#7299)", () => {
  it("keeps the line breaks of the title", () => {
    vi.useFakeTimers();
    const reasons = "Requires superadmin\nRequires delete permission";
    render(
      <>
        <TooltipLayer />
        <button title={reasons}>Menu</button>
      </>,
    );
    fireEvent.pointerOver(screen.getByText("Menu"), { pointerType: "mouse" });
    act(() => void vi.advanceTimersByTime(300));
    const tip = screen.getByRole("tooltip");
    expect(tip.textContent).toBe(reasons);
    expect(tip.classList.contains("whitespace-pre-line")).toBe(true);
  });
});
