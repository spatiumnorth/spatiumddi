import { isNameTargetType, resolveTarget } from "@/lib/dns-target";

/**
 * Under a field whose text becomes a name target (#5021): where the name will
 * point, and a warning with a one-click fix for a dotted name that lacks its
 * final dot. The record dialog, the request form and the two template dialogs
 * (#6425).
 */
export function NameTargetHint({
  recordType,
  value,
  zoneName,
  onChange,
}: {
  /** Omitted where the field is always a name target (the templates). */
  recordType?: string;
  value: string;
  /** Empty while the zone is not named yet (From Template). */
  zoneName: string | undefined;
  /** Writes the value back, for "Add the dot". */
  onChange: (value: string) => void;
}) {
  const target =
    recordType === undefined || isNameTargetType(recordType)
      ? resolveTarget(value, zoneName)
      : null;
  if (!target) return null;
  return (
    <div role="status" className="mt-1 space-y-1">
      <p className="text-[11px] text-muted-foreground">
        Points to{" "}
        <code className="break-all font-mono">
          {target.fqdn ?? value.trim()}
        </code>
      </p>
      {target.looksLikeOutsideName && (
        <p className="flex flex-wrap items-center gap-2 text-xs text-amber-600 dark:text-amber-400">
          <span>
            No trailing dot, so this is relative to the zone. Add a dot for an
            outside name.
          </span>
          <button
            type="button"
            onClick={() => onChange(`${value.trim()}.`)}
            aria-label="Add the trailing dot to the value"
            className="rounded border px-1.5 py-0.5 text-[11px] hover:bg-accent"
          >
            Add the dot
          </button>
        </p>
      )}
    </div>
  );
}
