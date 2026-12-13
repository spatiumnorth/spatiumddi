import type { BackupManifestPreviewResponse } from "@/lib/api";

/** True when the previewed archive is an Exclude-secrets one (#5433). Reads
 *  the response field, falling back to the manifest's own flag for a server
 *  that does not send it yet. */
export function isSecretsExcluded(
  preview: BackupManifestPreviewResponse | null | undefined,
): boolean {
  if (!preview) return false;
  return !!(preview.secrets_excluded ?? preview.manifest?.secrets_excluded);
}
