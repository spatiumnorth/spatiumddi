import { isNameTargetType, resolveTarget } from "@/lib/dns-target";

/** Under a record's value box: what a name target (CNAME / MX / ...) will
 * point at in this zone (#5021). The record dialog and the request form. */
export function NameTargetHint({
  recordType,
  value,
  zoneName,
  onChange,
}: {
  recordType: string;
  value: string;
  zoneName: string | undefined;
  /** Writes the value back, for "Add the dot". */
  onChange: (value: string) => void;
}) {
  const target = isNameTargetType(recordType)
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
