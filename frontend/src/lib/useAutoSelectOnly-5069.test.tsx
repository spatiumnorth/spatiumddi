/**
 * @vitest-environment jsdom
 *
 * The lone-entry auto-select latch (#5069): one call under StrictMode's
 * double effects, none on a refetch, and none when the list first arrives
 * empty and later gains its first entry.
 */

import { StrictMode } from "react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, render } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";

import { useAutoSelectOnly } from "./useAutoSelectOnly";

function Harness({
  ready,
  entries,
  onSelect,
}: {
  ready: boolean;
  entries: string[];
  onSelect: (e: string) => void;
}) {
  useAutoSelectOnly({
    ready,
    entries,
    hasSelection: false,
    urlParams: ["group"],
    stickyKey: "spatium.lastUrl.test",
    onSelect,
  });
  return null;
}

function mount(
  onSelect: (e: string) => void,
  ready: boolean,
  entries: string[],
) {
  const ui = (r: boolean, e: string[]) => (
    <StrictMode>
      <MemoryRouter>
        <Harness ready={r} entries={e} onSelect={onSelect} />
      </MemoryRouter>
    </StrictMode>
  );
  const view = render(ui(ready, entries));
  return (r: boolean, e: string[]) => view.rerender(ui(r, e));
}

afterEach(() => {
  cleanup();
  sessionStorage.clear();
});

describe("useAutoSelectOnly latch (#5069)", () => {
  it("selects once under StrictMode and not again on a refetch", () => {
    const onSelect = vi.fn();
    const update = mount(onSelect, false, []);
    expect(onSelect).not.toHaveBeenCalled();
    update(true, ["only"]);
    expect(onSelect).toHaveBeenCalledTimes(1);
    expect(onSelect).toHaveBeenCalledWith("only");
    // A refetch hands a new array with the same single entry.
    update(true, ["only"]);
    expect(onSelect).toHaveBeenCalledTimes(1);
  });

  it("an empty first answer closes the latch", () => {
    const onSelect = vi.fn();
    const update = mount(onSelect, true, []);
    update(true, ["first-created"]);
    expect(onSelect).not.toHaveBeenCalled();
  });
});
