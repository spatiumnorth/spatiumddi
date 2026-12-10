import type { PlanNode } from "@/lib/api";

/**
 * What the Subnet Planner editor's hydration effect does with a freshly read
 * plan tree (#5139): nothing when it is the tree the page last copied,
 * replace the page's tree when nothing is unsaved, and otherwise keep the
 * unsaved edits and hold the stored tree aside ("defer").
 *
 * Its own module so the editor file exports only components
 * (react-refresh/only-export-components, which `npm run lint` fails on).
 */
export function hydrationAction(
  dirty: boolean,
  lastSynced: string,
  incoming: PlanNode,
): "none" | "replace" | "defer" {
  if (lastSynced === JSON.stringify(incoming)) return "none";
  return dirty ? "defer" : "replace";
}
