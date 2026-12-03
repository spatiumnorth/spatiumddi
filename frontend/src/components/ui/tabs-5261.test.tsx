/** @vitest-environment jsdom */
import { useState } from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { ModalTabs } from "./modal";

function Harness() {
  const [tab, setTab] = useState("general");
  return (
    <ModalTabs
      label="Subnet sections"
      tabs={[
        { key: "general", label: "General" },
        { key: "dns", label: "DNS" },
        { key: "off", label: "Off", disabled: true },
        { key: "danger", label: "Danger zone" },
      ]}
      active={tab}
      onChange={setTab}
    />
  );
}

describe("ModalTabs semantics (#5261)", () => {
  it("is a labelled tablist of tabs with exactly one selected", () => {
    render(<Harness />);
    expect(
      screen.getByRole("tablist", { name: "Subnet sections" }),
    ).toBeTruthy();
    const tabs = screen.getAllByRole("tab");
    expect(tabs).toHaveLength(4);
    expect(tabs.map((t) => t.getAttribute("aria-selected"))).toEqual([
      "true",
      "false",
      "false",
      "false",
    ]);
    expect(tabs.map((t) => t.tabIndex)).toEqual([0, -1, -1, -1]);
  });

  it("moves selection on click", () => {
    render(<Harness />);
    fireEvent.click(screen.getByRole("tab", { name: "DNS" }));
    expect(
      screen.getByRole("tab", { name: "DNS" }).getAttribute("aria-selected"),
    ).toBe("true");
    expect(
      screen
        .getByRole("tab", { name: "General" })
        .getAttribute("aria-selected"),
    ).toBe("false");
  });

  it("Arrow / Home / End move focus and selection, skipping disabled", () => {
    render(<Harness />);
    const sel = () =>
      screen
        .getAllByRole("tab")
        .find((t) => t.getAttribute("aria-selected") === "true")!.textContent;
    const general = screen.getByRole("tab", { name: "General" });
    general.focus();
    fireEvent.keyDown(general, { key: "ArrowRight" });
    expect(sel()).toBe("DNS");
    fireEvent.keyDown(document.activeElement!, { key: "ArrowRight" });
    expect(sel()).toBe("Danger zone");
    fireEvent.keyDown(document.activeElement!, { key: "ArrowRight" });
    expect(sel()).toBe("General");
    fireEvent.keyDown(document.activeElement!, { key: "ArrowLeft" });
    expect(sel()).toBe("Danger zone");
    fireEvent.keyDown(document.activeElement!, { key: "Home" });
    expect(sel()).toBe("General");
    fireEvent.keyDown(document.activeElement!, { key: "End" });
    expect(sel()).toBe("Danger zone");
    expect(document.activeElement?.textContent).toBe("Danger zone");
  });
});
