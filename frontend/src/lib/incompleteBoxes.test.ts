/**
 * @vitest-environment jsdom
 */
import { afterEach, describe, expect, it } from "vitest";
import { assertBoxesComplete, incompleteBoxMessage } from "./incompleteBoxes";

afterEach(() => {
  document.body.innerHTML = "";
});

// jsdom never sets badInput, so it is given here as a browser would.
function halfTyped(selector: string) {
  Object.defineProperty(document.querySelector(selector)!, "validity", {
    value: { badInput: true },
  });
}

describe("unfinished date and number boxes (#6918)", () => {
  it("says which box of the dialog is unfinished", () => {
    document.body.innerHTML = `<div role="dialog">
      <label for="u">Reserved until</label><input id="u" type="datetime-local">
    </div>`;
    expect(incompleteBoxMessage()).toBeNull();
    halfTyped("#u");
    expect(() => assertBoxesComplete()).toThrow(
      "“Reserved until” is not a complete date and time.",
    );
  });

  it("keeps a row that was filled and not added (#6919)", () => {
    document.body.innerHTML = `<div role="dialog">
      <input data-unadded="The alias is not added yet.">
    </div>`;
    expect(() => assertBoxesComplete()).toThrow("not added yet");
  });

  it("leaves a filter outside a dialog alone", () => {
    document.body.innerHTML = `<input id="f" type="date">`;
    halfTyped("#f");
    expect(incompleteBoxMessage()).toBeNull();
  });
});
