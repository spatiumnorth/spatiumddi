import { macBlockNotEnforcedText } from "@/lib/macBlockSupport";

/**
 * #7468 — says which servers are never told of a MAC block. Shown on the MAC
 * Blocks tab and in the New Devices block dialog.
 */
export function MacBlockNotEnforced({ names }: { names: string[] }) {
  if (names.length === 0) return null;
  return (
    <div
      role="note"
      className="rounded-md border border-amber-500/40 bg-amber-500/5 px-3 py-2 text-xs text-amber-800 dark:text-amber-300"
    >
      {macBlockNotEnforcedText(names)}
    </div>
  );
}
