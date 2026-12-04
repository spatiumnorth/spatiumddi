/**
 * @vitest-environment jsdom
 *
 * A list's own "Clear filters" removes itself and hands focus on, never to
 * the body, even when the table's select-all box is disabled (a read-only
 * reader, or no selectable row), and from the shared empty state's
 * "Clear filters" (#5121).
 */
import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render, screen } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { useState } from "react";
import { handOffFocusOnRemove } from "@/components/ui/focus-return";
import { ListEmpty } from "@/components/ui/list-read-error";

afterEach(cleanup);

function Records() {
  const [filter, setFilter] = useState("a");
  return (
    <main>
      <table aria-label="records">
        <thead>
          <tr>
            <th>
              <input type="checkbox" aria-label="all" disabled />
            </th>
            <th>
              {filter && (
                <button
                  onClick={(e) => {
                    handOffFocusOnRemove(e.currentTarget);
                    setFilter("");
                  }}
                >
                  Clear filters
                </button>
              )}
            </th>
          </tr>
        </thead>
      </table>
    </main>
  );
}

function Empty() {
  const [filtered, setFiltered] = useState(true);
  return (
    <main>
      <table aria-label="domains">
        <tbody>
          {filtered ? (
            <tr>
              <td>
                <ListEmpty
                  error={null}
                  what="domains"
                  filtered
                  onClearFilters={() => setFiltered(false)}
                >
                  No domains yet.
                </ListEmpty>
              </td>
            </tr>
          ) : (
            <tr>
              <td>example.com</td>
            </tr>
          )}
        </tbody>
      </table>
    </main>
  );
}

describe("self-removing Clear filters keep focus in the page (#5121)", () => {
  it("skips a disabled select-all box for its table", async () => {
    render(<Records />);
    const user = userEvent.setup();
    screen.getByText("Clear filters").focus();
    await user.keyboard("{Enter}");
    expect(screen.queryByText("Clear filters")).toBeNull();
    expect(document.activeElement).toBe(screen.getByLabelText("records"));
  });

  it("the empty state's Clear filters hands focus on", async () => {
    render(<Empty />);
    const user = userEvent.setup();
    screen.getByText("Clear filters").focus();
    await user.keyboard("{Enter}");
    expect(screen.getByText("example.com")).toBeTruthy();
    expect(document.activeElement).not.toBe(document.body);
    expect(document.activeElement?.closest("main")).not.toBeNull();
  });
});
