import type { BackupManifestPreviewResponse } from "@/lib/api";

/**
 * The archive's Web UI / SSH source restrictions that do not include the
 * operator's address, said before the restore (#7376). The text is the
 * server's, which knows that address.
 */
export function AccessRestrictionNotice({
  preview,
}: {
  preview: BackupManifestPreviewResponse | null | undefined;
}) {
  const warnings = preview?.access_warnings ?? [];
  if (warnings.length === 0) return null;
  return (
    <div
      role="alert"
      className="rounded-md border border-amber-500/40 bg-amber-500/5 px-3 py-2 text-xs text-amber-800 dark:text-amber-300"
    >
      {warnings.map((w) => (
        <p key={w}>{w}</p>
      ))}
    </div>
  );
}
