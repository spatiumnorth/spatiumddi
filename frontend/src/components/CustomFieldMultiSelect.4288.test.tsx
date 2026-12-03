/**
 * @vitest-environment jsdom
 */
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { CustomFieldMultiSelect } from "./CustomFieldMultiSelect";

afterEach(() => cleanup());

describe("CustomFieldMultiSelect (#4288)", () => {
  it("ticks what is stored and sends the list on change", () => {
    const onChange = vi.fn();
    render(
      <CustomFieldMultiSelect
        label="Sites"
        options={["a", "b", "c"]}
        value={["a"]}
        onChange={onChange}
      />,
    );
    expect((screen.getByLabelText("a") as HTMLInputElement).checked).toBe(true);
    expect((screen.getByLabelText("b") as HTMLInputElement).checked).toBe(
      false,
    );
    fireEvent.click(screen.getByLabelText("b"));
    expect(onChange).toHaveBeenLastCalledWith(["a", "b"]);
    fireEvent.click(screen.getByLabelText("a"));
    expect(onChange).toHaveBeenLastCalledWith([]);
  });

  it("offers a stored item that is no longer an option, ticked and removable (#5083)", () => {
    const onChange = vi.fn();
    render(
      <CustomFieldMultiSelect
        label="Tier"
        options={["gold", "silver"]}
        value={["gold", "copper"]}
        onChange={onChange}
      />,
    );
    const copper = screen.getByLabelText(/copper/) as HTMLInputElement;
    expect(copper.checked).toBe(true);
    fireEvent.click(screen.getByLabelText("silver"));
    expect(onChange).toHaveBeenLastCalledWith(["gold", "copper", "silver"]);
    fireEvent.click(copper);
    expect(onChange).toHaveBeenLastCalledWith(["gold"]);
  });
});
