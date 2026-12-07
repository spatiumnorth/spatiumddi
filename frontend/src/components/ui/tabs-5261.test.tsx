/** @vitest-environment jsdom */
import { useState } from "react";
import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it } from "vitest";
import { Modal, ModalTabs } from "./modal";
import { tabListProps, tabPanelProps, tabProps } from "./tabs";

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

  it("is named by the enclosing Modal's title when no label is passed", () => {
    render(
      <Modal title="Edit Subnet" onClose={() => {}}>
        <ModalTabs
          tabs={[
            { key: "general", label: "General" },
            { key: "dns", label: "DNS" },
          ]}
          active="general"
          onChange={() => {}}
        />
      </Modal>,
    );
    expect(screen.getByRole("tablist", { name: "Edit Subnet" })).toBeTruthy();
  });
});

function PageStrip({ onOpen }: { onOpen: (k: string) => void }) {
  const [tab, setTab] = useState("records");
  const open = (k: string) => {
    onOpen(k);
    setTab(k);
  };
  return (
    <>
      <div {...tabListProps("Zone sections", { manual: true })}>
        {["records", "pools", "drift"].map((k) => (
          <button
            key={k}
            type="button"
            {...tabProps("z", k, tab === k, { panel: true })}
            onClick={() => open(k)}
          >
            {k}
          </button>
        ))}
      </div>
      <div {...tabPanelProps("z", tab)}>{tab} panel</div>
    </>
  );
}

describe("page tab strips (#5261)", () => {
  it("manual strips move focus on arrows without opening the tab", () => {
    const opened: string[] = [];
    render(<PageStrip onOpen={(k) => opened.push(k)} />);
    const records = screen.getByRole("tab", { name: "records" });
    records.focus();
    // Left wraps to Drift, whose panel AXFRs every server: must not open.
    fireEvent.keyDown(records, { key: "ArrowLeft" });
    expect(document.activeElement?.textContent).toBe("drift");
    fireEvent.keyDown(document.activeElement!, { key: "Home" });
    expect(document.activeElement?.textContent).toBe("records");
    expect(opened).toEqual([]);
    expect(
      screen
        .getByRole("tab", { name: "records" })
        .getAttribute("aria-selected"),
    ).toBe("true");
  });

  it("aria-controls names only the rendered panel", () => {
    render(<PageStrip onOpen={() => {}} />);
    for (const t of screen.getAllByRole("tab")) {
      const ctl = t.getAttribute("aria-controls");
      if (t.getAttribute("aria-selected") === "true") {
        expect(ctl).toBeTruthy();
        const panel = document.getElementById(ctl!);
        expect(panel?.getAttribute("role")).toBe("tabpanel");
        expect(panel?.getAttribute("aria-labelledby")).toBe(t.id);
      } else {
        expect(ctl).toBeNull();
      }
    }
  });
});
