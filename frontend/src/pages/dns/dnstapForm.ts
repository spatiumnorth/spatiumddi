import type { DnstapSettings } from "@/lib/api";

/** The form state behind the dnstap card on the Options tab (#5974). */

export interface DnstapForm {
  enabled: boolean;
  types: string[];
  target: DnstapSettings["target"];
  host: string;
  port: string;
  format: DnstapSettings["format"];
  sample: string;
  zones: string;
  maxMb: string;
  keep: string;
}

export function dnstapForm(
  stored: DnstapSettings | null | undefined,
): DnstapForm {
  return {
    enabled: stored?.enabled ?? false,
    types: stored?.message_types ?? ["auth", "client"],
    target: stored?.target ?? "file",
    host: stored?.host ?? "",
    port: stored?.port?.toString() ?? "",
    format: stored?.format ?? "json",
    sample: String(stored?.sample_rate ?? 1),
    zones: (stored?.zones ?? []).join(", "),
    maxMb: String(stored?.file_max_mb ?? 10),
    keep: String(stored?.file_keep ?? 5),
  };
}

/** The request value: null while dnstap was never set and is still off. */
export function dnstapBody(
  form: DnstapForm,
  stored: DnstapSettings | null | undefined,
): DnstapSettings | null {
  if (!form.enabled && !stored) return null;
  const num = (value: string, fallback: number) =>
    Number.isInteger(Number(value)) && Number(value) > 0
      ? Number(value)
      : fallback;
  return {
    enabled: form.enabled,
    message_types: [...form.types].sort(),
    target: form.target,
    host: form.host.trim(),
    port: form.port.trim()
      ? num(form.port, 0) || null
      : form.target === "syslog"
        ? 514
        : null,
    format: form.target === "file" ? form.format : "json",
    sample_rate: num(form.sample, 1),
    zones: [
      ...new Set(
        form.zones
          .split(/[\s,]+/)
          .map((z) => z.replace(/\.$/, "").toLowerCase())
          .filter(Boolean),
      ),
    ].sort(),
    file_max_mb: num(form.maxMb, 10),
    file_keep: num(form.keep, 5),
  };
}
