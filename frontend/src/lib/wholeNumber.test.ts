import { describe, expect, it } from "vitest";

import { readWholeNumber } from "./wholeNumber";

describe("#6434 readWholeNumber", () => {
  it("is null for an empty box only, and the number for digits", () => {
    expect(readWholeNumber("MTU", "  ", 576, 9216)).toBeNull();
    expect(readWholeNumber("MTU", " 9000 ", 576, 9216)).toBe(9000);
    expect(readWholeNumber("Seq", "0", 0)).toBe(0);
  });

  it.each(["9k", "1e3", "0x50", "53x", "-1", "1.5", "96 L24/48000"])(
    "refuses %s",
    (text) => {
      expect(() => readWholeNumber("MTU", text, 0, 9216)).toThrow(
        "MTU must be a whole number from 0 to 9216.",
      );
    },
  );

  it("refuses a number outside the bounds, however long", () => {
    expect(() => readWholeNumber("MTU", "100", 576, 9216)).toThrow();
    expect(() => readWholeNumber("Seq", "9".repeat(400), 0)).toThrow(
      "Seq must be a whole number, 0 or higher.",
    );
  });
});
