/**
 * @vitest-environment jsdom
 *
 * HeaderMenu (#996) — the dropdown two detail headers now depend on.
 *
 * The DNS zone detail had eleven peer buttons in a non-wrapping row and
 * clipped its own primary action; folding the once-per-zone ones into
 * menus is the fix. That makes this primitive load-bearing for actions
 * an operator can no longer reach any other way, so the failure modes
 * worth pinning are the ones review and `tsc` both pass over: an arrow
 * key that does not wrap, a disabled item that still takes focus (or
 * still fires), a trigger rendered for a menu with nothing in it.
 *
 * It also carries IPAM's `SyncMenu`, which was a local copy of the same
 * open-state dance — so a regression here is two surfaces, not one.
 */

import { describe, expect, it, vi, afterEach } from "vitest";
import {
  act,
  cleanup,
  fireEvent,
  render,
  screen,
} from "@testing-library/react";
import { useState } from "react";
import { Modal } from "./modal";
import { HeaderMenu, type HeaderMenuItem } from "./header-menu";

afterEach(cleanup);

const item = (over: Partial<HeaderMenuItem> = {}): HeaderMenuItem => ({
  key: "a",
  label: "Alpha",
  onSelect: vi.fn(),
  ...over,
});

function openMenu(label = "Zone") {
  fireEvent.click(screen.getByRole("button", { name: new RegExp(label) }));
}

describe("open / close", () => {
  it("renders no panel until the trigger is clicked", () => {
    render(<HeaderMenu label="Zone" items={[item()]} />);
    expect(screen.queryByRole("menu")).toBeNull();
    openMenu();
    expect(screen.getByRole("menu")).toBeTruthy();
  });

  it("closes on Escape and returns focus to the trigger", () => {
    render(<HeaderMenu label="Zone" items={[item()]} />);
    const trigger = screen.getByRole("button", { name: /Zone/ });
    openMenu();
    fireEvent.keyDown(screen.getByRole("menu"), { key: "Escape" });
    expect(screen.queryByRole("menu")).toBeNull();
    // Returning focus is what makes the menu usable without a mouse —
    // without it, Escape drops focus to <body> and the next Tab
    // restarts from the top of the page.
    expect(document.activeElement).toBe(trigger);
  });

  it("closes on Escape after a mouse open, focus still on the trigger (#2047)", () => {
    render(<HeaderMenu label="Zone" items={[item()]} />);
    const trigger = screen.getByRole("button", { name: /Zone/ });
    trigger.focus();
    openMenu();
    // Mouse open: focus never moved into the panel.
    expect(document.activeElement).toBe(trigger);
    fireEvent.keyDown(trigger, { key: "Escape" });
    expect(screen.queryByRole("menu")).toBeNull();
    expect(document.activeElement).toBe(trigger);
  });

  it("closes on Escape pressed on <body> and does not reach a window handler", () => {
    const onWindow = vi.fn();
    window.addEventListener("keydown", onWindow);
    render(<HeaderMenu label="Zone" items={[item()]} />);
    openMenu();
    fireEvent.keyDown(document.body, { key: "Escape" });
    window.removeEventListener("keydown", onWindow);
    expect(screen.queryByRole("menu")).toBeNull();
    expect(onWindow).not.toHaveBeenCalled();
  });

  it("does not swallow Escape while the menu is closed", () => {
    const onWindow = vi.fn();
    window.addEventListener("keydown", onWindow);
    render(<HeaderMenu label="Zone" items={[item()]} />);
    const trigger = screen.getByRole("button", { name: /Zone/ });
    trigger.focus();
    fireEvent.keyDown(trigger, { key: "Escape" });
    window.removeEventListener("keydown", onWindow);
    expect(onWindow).toHaveBeenCalledOnce();
  });

  it("leaves an Escape that ends an IME composition alone", () => {
    const onWindow = vi.fn();
    window.addEventListener("keydown", onWindow);
    render(<HeaderMenu label="Zone" items={[item()]} />);
    openMenu();
    fireEvent.keyDown(document.body, { key: "Escape", isComposing: true });
    window.removeEventListener("keydown", onWindow);
    expect(screen.getByRole("menu")).toBeTruthy();
    expect(onWindow).toHaveBeenCalledOnce();
  });

  it("does not take an Escape from a layer that has focus outside the menu", () => {
    // A palette or overlay opened by a shortcut while the menu was open:
    // its Esc is its own, and focus must not jump back behind it.
    const onWindow = vi.fn();
    window.addEventListener("keydown", onWindow);
    render(
      <>
        <HeaderMenu label="Zone" items={[item()]} />
        <input aria-label="palette" />
      </>,
    );
    openMenu();
    const input = screen.getByLabelText("palette");
    // The click left focus on <body> (jsdom, like Safari, does not focus
    // a clicked button), so no focusout reaches the menu and it stays
    // open: this is the backstop guard on its own.
    act(() => input.focus());
    expect(screen.getByRole("menu")).toBeTruthy();
    fireEvent.keyDown(input, { key: "Escape" });
    window.removeEventListener("keydown", onWindow);
    expect(onWindow).toHaveBeenCalledOnce();
    expect(document.activeElement).toBe(input);
  });

  it("closes when focus leaves for another control", () => {
    render(
      <>
        <HeaderMenu label="Zone" items={[item()]} />
        <HeaderMenu label="Data" items={[item({ key: "b", label: "Beta" })]} />
      </>,
    );
    const zone = screen.getByRole("button", { name: /Zone/ });
    const data = screen.getByRole("button", { name: /Data/ });
    zone.focus();
    openMenu("Zone");
    // Tab to the next menu's trigger, open it from the keyboard: only one
    // menu is ever open, so one Esc can never close two.
    act(() => data.focus());
    expect(screen.queryByRole("menu")).toBeNull();
    fireEvent.keyDown(data, { key: "Enter" });
    expect(screen.getAllByRole("menu")).toHaveLength(1);
    fireEvent.keyDown(data, { key: "Escape" });
    expect(screen.queryByRole("menu")).toBeNull();
    expect(document.activeElement).toBe(data);
  });

  it("removes its Escape listener when unmounted while open", () => {
    const onWindow = vi.fn();
    window.addEventListener("keydown", onWindow);
    const { unmount } = render(<HeaderMenu label="Zone" items={[item()]} />);
    openMenu();
    unmount();
    fireEvent.keyDown(document.body, { key: "Escape" });
    window.removeEventListener("keydown", onWindow);
    expect(onWindow).toHaveBeenCalledOnce();
  });

  it("closes on an outside mousedown", () => {
    render(<HeaderMenu label="Zone" items={[item()]} />);
    openMenu();
    fireEvent.mouseDown(document.body);
    expect(screen.queryByRole("menu")).toBeNull();
  });

  it("closes when an item is chosen, and runs it", () => {
    const onSelect = vi.fn();
    render(<HeaderMenu label="Zone" items={[item({ onSelect })]} />);
    openMenu();
    fireEvent.click(screen.getByRole("menuitem", { name: "Alpha" }));
    expect(onSelect).toHaveBeenCalledOnce();
    expect(screen.queryByRole("menu")).toBeNull();
  });
});

describe("empty and fully-disabled menus", () => {
  it("renders nothing at all for an empty item list", () => {
    // A forward DNS zone stores no records, so its Data menu collapses
    // to nothing. A trigger that opens an empty panel is worse than the
    // row it replaced.
    const { container } = render(<HeaderMenu label="Data" items={[]} />);
    expect(container.innerHTML).toBe("");
  });

  it("disables the trigger when every item is disabled", () => {
    render(<HeaderMenu label="Zone" items={[item({ disabled: true })]} />);
    expect(
      screen.getByRole("button", { name: /Zone/ }).hasAttribute("disabled"),
    ).toBe(true);
  });
});

describe("a menu with everything in it off (#6806)", () => {
  it("says on the trigger why, each reason once", () => {
    render(
      <HeaderMenu
        label="Zone"
        title="Edit or delete this zone"
        items={[
          item({
            disabled: true,
            title: "Requires write permission on DNS zones",
          }),
          item({ key: "b", disabled: true, title: "Requires superadmin" }),
          item({ key: "c", disabled: true, title: "Requires superadmin" }),
        ]}
      />,
    );
    expect(
      screen.getByRole("button", { name: /Zone/ }).getAttribute("title"),
    ).toBe("Requires write permission on DNS zones\nRequires superadmin");
  });

  it("keeps its own title while something in it can be used", () => {
    render(
      <HeaderMenu
        label="Zone"
        title="Edit or delete this zone"
        items={[
          item({ disabled: true, title: "Requires superadmin" }),
          item({ key: "b", label: "Beta" }),
        ]}
      />,
    );
    expect(
      screen.getByRole("button", { name: /Zone/ }).getAttribute("title"),
    ).toBe("Edit or delete this zone");
  });
});

describe("per-item state carries over from the row", () => {
  it("keeps the disabled reason as a tooltip and refuses the click", () => {
    // The Tailscale-owned-zone lock and the forward-zone gating are
    // both "disabled WITH a reason". Losing the reason on the way into
    // a menu would leave an operator with a dead item and no
    // explanation.
    const onSelect = vi.fn();
    render(
      <HeaderMenu
        label="Zone"
        items={[
          item({
            disabled: true,
            title: "Records are managed by the Tailscale reconciler.",
            onSelect,
          }),
          item({ key: "b", label: "Beta" }),
        ]}
      />,
    );
    openMenu();
    const alpha = screen.getByRole("menuitem", { name: "Alpha" });
    expect(alpha.getAttribute("title")).toMatch(/Tailscale/);
    fireEvent.click(alpha);
    expect(onSelect).not.toHaveBeenCalled();
  });

  it("styles a destructive item apart and can put a separator above it", () => {
    render(
      <HeaderMenu
        label="Zone"
        items={[
          item(),
          item({
            key: "del",
            label: "Delete Zone",
            destructive: true,
            separatorBefore: true,
          }),
        ]}
      />,
    );
    openMenu();
    expect(
      screen
        .getByRole("menuitem", { name: "Delete Zone" })
        .className.includes("text-destructive"),
    ).toBe(true);
    expect(screen.getByRole("menu").querySelectorAll(".border-t").length).toBe(
      1,
    );
  });

  it("preserves the declared item order", () => {
    render(
      <HeaderMenu
        label="Zone"
        items={[
          item({ key: "1", label: "First" }),
          item({ key: "2", label: "Second" }),
          item({ key: "3", label: "Third" }),
        ]}
      />,
    );
    openMenu();
    expect(screen.getAllByRole("menuitem").map((n) => n.textContent)).toEqual([
      "First",
      "Second",
      "Third",
    ]);
  });
});

describe("keyboard navigation", () => {
  const three = [
    item({ key: "1", label: "First" }),
    item({ key: "2", label: "Second" }),
    item({ key: "3", label: "Third" }),
  ];

  it("opens on ArrowDown and focuses the first item", async () => {
    render(<HeaderMenu label="Zone" items={three} />);
    fireEvent.keyDown(screen.getByRole("button", { name: /Zone/ }), {
      key: "ArrowDown",
    });
    // Focus is scheduled after the panel mounts.
    await vi.waitFor(() =>
      expect(document.activeElement?.textContent).toBe("First"),
    );
  });

  it("wraps at both ends", async () => {
    render(<HeaderMenu label="Zone" items={three} />);
    fireEvent.keyDown(screen.getByRole("button", { name: /Zone/ }), {
      key: "Enter",
    });
    await vi.waitFor(() =>
      expect(document.activeElement?.textContent).toBe("First"),
    );
    const menu = screen.getByRole("menu");
    // Up from the first lands on the last — the arithmetic that a
    // hand-rolled copy gets wrong, and that reads as "the key does
    // nothing" rather than as an error.
    fireEvent.keyDown(menu, { key: "ArrowUp" });
    expect(document.activeElement?.textContent).toBe("Third");
    fireEvent.keyDown(menu, { key: "ArrowDown" });
    expect(document.activeElement?.textContent).toBe("First");
  });

  it("Home and End jump to the ends", async () => {
    render(<HeaderMenu label="Zone" items={three} />);
    fireEvent.keyDown(screen.getByRole("button", { name: /Zone/ }), {
      key: "ArrowDown",
    });
    await vi.waitFor(() =>
      expect(document.activeElement?.textContent).toBe("First"),
    );
    const menu = screen.getByRole("menu");
    fireEvent.keyDown(menu, { key: "End" });
    expect(document.activeElement?.textContent).toBe("Third");
    fireEvent.keyDown(menu, { key: "Home" });
    expect(document.activeElement?.textContent).toBe("First");
  });

  it("skips disabled items rather than focusing them", async () => {
    render(
      <HeaderMenu
        label="Zone"
        items={[
          item({ key: "1", label: "First" }),
          item({ key: "2", label: "Second", disabled: true }),
          item({ key: "3", label: "Third" }),
        ]}
      />,
    );
    fireEvent.keyDown(screen.getByRole("button", { name: /Zone/ }), {
      key: "ArrowDown",
    });
    await vi.waitFor(() =>
      expect(document.activeElement?.textContent).toBe("First"),
    );
    fireEvent.keyDown(screen.getByRole("menu"), { key: "ArrowDown" });
    expect(document.activeElement?.textContent).toBe("Third");
  });
});

describe("badge", () => {
  it("surfaces an advisory that would otherwise be lost inside the menu", () => {
    // Delegate is a nudge: the parent zone is missing NS / glue. Hiding
    // it in a menu without a marker on the trigger loses the nudge,
    // which is the one real cost of folding a row into menus.
    render(
      <HeaderMenu
        label="Zone"
        items={[item()]}
        badge
        badgeTitle="The parent zone is missing NS / glue records."
      />,
    );
    expect(screen.getByLabelText(/missing NS \/ glue/)).toBeTruthy();
  });

  it("shows no badge by default", () => {
    render(<HeaderMenu label="Zone" items={[item()]} />);
    expect(screen.queryByLabelText(/missing/)).toBeNull();
  });
});

describe("focus return for a dialog opened from an item (#3485)", () => {
  // A dialog that opens only after an async read mounts once the menu item
  // is gone; the trigger must already hold focus or the dialog records
  // <body> as its opener and closing it strands the keyboard.
  // jsdom keeps a detached element as activeElement; a browser drops focus
  // on <body> the moment the focused node leaves the document.
  const dropDetachedFocus = () => {
    const a = document.activeElement as HTMLElement | null;
    if (a && a !== document.body && !a.isConnected) a.blur();
  };

  function AsyncHarness({ sync }: { sync?: boolean }) {
    const [open, setOpen] = useState(false);
    return (
      <>
        <HeaderMenu
          label="Zone"
          items={[
            item({
              onSelect: () =>
                sync
                  ? setOpen(true)
                  : void new Promise((r) => setTimeout(r, 2)).then(() => {
                      dropDetachedFocus();
                      setOpen(true);
                    }),
            }),
          ]}
        />
        {open && (
          <Modal title="Dlg" onClose={() => setOpen(false)}>
            <button type="button">Cancel</button>
          </Modal>
        )}
      </>
    );
  }

  for (const sync of [false, true]) {
    it(`returns focus to the trigger (${sync ? "sync" : "after an async read"})`, async () => {
      render(<AsyncHarness sync={sync} />);
      const trigger = screen.getByRole("button", { name: /Zone/ });
      fireEvent.keyDown(trigger, { key: "Enter" });
      await act(async () => {
        await new Promise((r) => setTimeout(r, 5));
      });
      const menuItem = screen.getByRole("menuitem", { name: /Alpha/ });
      menuItem.focus();
      fireEvent.click(menuItem);
      await act(async () => {
        await new Promise((r) => setTimeout(r, 5));
      });
      expect(screen.getByRole("dialog")).toBeTruthy();
      fireEvent.keyDown(screen.getByRole("dialog"), { key: "Escape" });
      await act(async () => {
        await new Promise((r) => setTimeout(r, 5));
      });
      expect(screen.queryByRole("dialog")).toBeNull();
      expect(document.activeElement).toBe(trigger);
    });
  }

  it("lets an item that moves focus itself keep it", () => {
    function Harness() {
      return (
        <>
          <HeaderMenu
            label="Zone"
            items={[
              item({
                onSelect: () => document.getElementById("target")?.focus(),
              }),
            ]}
          />
          <input id="target" aria-label="Target" />
        </>
      );
    }
    render(<Harness />);
    openMenu();
    const menuItem = screen.getByRole("menuitem", { name: /Alpha/ });
    menuItem.focus();
    fireEvent.click(menuItem);
    expect(document.activeElement).toBe(screen.getByLabelText("Target"));
  });

  it("leaves focus on a checkbox item, which keeps the menu open", () => {
    const onSelect = vi.fn();
    render(
      <HeaderMenu
        label="Zone"
        items={[item({ key: "c", label: "Include", checked: false, onSelect })]}
      />,
    );
    openMenu();
    const box = screen.getByRole("menuitemcheckbox", { name: /Include/ });
    box.focus();
    fireEvent.click(box);
    expect(onSelect).toHaveBeenCalledTimes(1);
    expect(screen.getByRole("menu")).toBeTruthy();
    expect(document.activeElement).toBe(box);
  });

  it("returns to a trigger inside a dialog, which stays open (#3483)", async () => {
    function Nested() {
      const [inner, setInner] = useState(false);
      return (
        <Modal title="Outer" onClose={() => {}}>
          <HeaderMenu
            label="Zone"
            items={[
              item({
                onSelect: () =>
                  void new Promise((r) => setTimeout(r, 2)).then(() => {
                    dropDetachedFocus();
                    setInner(true);
                  }),
              }),
            ]}
          />
          {inner && (
            <Modal title="Inner" onClose={() => setInner(false)}>
              <button type="button">Cancel</button>
            </Modal>
          )}
        </Modal>
      );
    }
    render(<Nested />);
    const trigger = screen.getByRole("button", { name: /Zone/ });
    fireEvent.click(trigger);
    const menuItem = screen.getByRole("menuitem", { name: /Alpha/ });
    menuItem.focus();
    fireEvent.click(menuItem);
    await act(async () => {
      await new Promise((r) => setTimeout(r, 5));
    });
    expect(screen.getAllByRole("dialog")).toHaveLength(2);
    const dialogs = screen.getAllByRole("dialog");
    fireEvent.keyDown(dialogs[dialogs.length - 1], { key: "Escape" });
    await act(async () => {
      await new Promise((r) => setTimeout(r, 5));
    });
    expect(screen.getAllByRole("dialog")).toHaveLength(1);
    expect(document.activeElement).toBe(trigger);
  });
});
