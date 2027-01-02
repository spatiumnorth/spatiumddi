import { type KeyboardEvent } from "react";

/** WAI-ARIA tabs pattern helpers (#5261).
 *
 * Every tab strip in the app is a row of plain buttons styled by the
 * caller; these helpers give them the semantics without touching the
 * look: ``role="tablist"`` on the strip (``tabListProps``), ``role="tab"``
 * + ``aria-selected`` + roving ``tabIndex`` on each button (``tabProps``),
 * Left / Right / Home / End moving between enabled tabs, and
 * ``role="tabpanel"`` + ``aria-labelledby`` on the content
 * (``tabPanelProps``). By default a tab activates when the arrow keys
 * focus it (automatic activation); a strip whose panels fetch on open
 * passes ``{ manual: true }`` so the arrows only move focus and Enter /
 * Space (the button's own click) opens the tab, which keeps arrowing
 * past e.g. the DNS zone's Drift tab from firing its AXFR fan-out.
 *
 * Only the shown panel is rendered, so ``aria-controls`` is set on the
 * selected tab alone: on the others it would name an id not in the DOM.
 */

/** DOM id of a tab button. */
export function tabId(prefix: string, key: string): string {
  return `${prefix}-tab-${key}`;
}

/** DOM id of a tab's panel. */
export function tabPanelId(prefix: string, key: string): string {
  return `${prefix}-panel-${key}`;
}

function onTabListKeyDown(e: KeyboardEvent<HTMLElement>, manual: boolean) {
  const keys = ["ArrowLeft", "ArrowRight", "Home", "End"];
  if (!keys.includes(e.key)) return;
  const tabs = Array.from(
    e.currentTarget.querySelectorAll<HTMLElement>('[role="tab"]'),
  ).filter((t) => !t.hasAttribute("disabled"));
  if (tabs.length === 0) return;
  const cur = tabs.indexOf(document.activeElement as HTMLElement);
  if (cur === -1) return;
  let next = cur;
  if (e.key === "ArrowRight") next = (cur + 1) % tabs.length;
  else if (e.key === "ArrowLeft") next = (cur - 1 + tabs.length) % tabs.length;
  else if (e.key === "Home") next = 0;
  else next = tabs.length - 1;
  e.preventDefault();
  tabs[next].focus();
  if (!manual) tabs[next].click();
}

/** Spread on the element wrapping the tab buttons. */
export function tabListProps(label: string, opts: { manual?: boolean } = {}) {
  const manual = !!opts.manual;
  return {
    role: "tablist" as const,
    "aria-label": label,
    onKeyDown: (e: KeyboardEvent<HTMLElement>) => onTabListKeyDown(e, manual),
  };
}

/** Spread on each tab button. ``prefix`` must be unique per strip. */
export function tabProps(
  prefix: string,
  key: string,
  selected: boolean,
  opts: { panel?: boolean } = {},
) {
  return {
    role: "tab" as const,
    id: tabId(prefix, key),
    "aria-selected": selected,
    "aria-controls":
      opts.panel && selected ? tabPanelId(prefix, key) : undefined,
    tabIndex: selected ? 0 : -1,
  };
}

/** Spread on the shown tab's content container. */
export function tabPanelProps(prefix: string, key: string) {
  return {
    role: "tabpanel" as const,
    id: tabPanelId(prefix, key),
    "aria-labelledby": tabId(prefix, key),
  };
}

/** Spread on a tab button that has no stable key / panel wiring of its own
 * (a local ``TabButton``): the tab role, the selected state and the roving
 * tab stop. Pair it with ``tabListProps`` on the strip (#5409). */
export function tabButtonProps(selected: boolean) {
  return {
    role: "tab" as const,
    "aria-selected": selected,
    tabIndex: selected ? 0 : -1,
  };
}
