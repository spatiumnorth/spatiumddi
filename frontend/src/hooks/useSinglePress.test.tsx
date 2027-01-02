/**
 * @vitest-environment jsdom
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { renderHook } from "@testing-library/react";

import { SINGLE_PRESS_MS, useSinglePress } from "./useSinglePress";

afterEach(() => vi.useRealTimers());

describe("useSinglePress (#6912)", () => {
  it("drops the second press of a double click and of a double Enter", () => {
    vi.useFakeTimers();
    const run = vi.fn();
    const press = renderHook(() => useSinglePress()).result.current;
    press({ detail: 1 }, run);
    vi.advanceTimersByTime(150);
    press({ detail: 2 }, run); // a double click
    press({ detail: 0 }, run); // Enter again
    expect(run).toHaveBeenCalledTimes(1);
    vi.advanceTimersByTime(SINGLE_PRESS_MS);
    press({ detail: 1 }, run);
    expect(run).toHaveBeenCalledTimes(2);
    press({ detail: 1 }, run, true); // a retry after a refusal
    expect(run).toHaveBeenCalledTimes(3);
  });
});
