import type { ZoneServerStateEntry } from "@/lib/api";

/** The server's `zone_warning` (#6242), in its own words. */
export function ZoneWarning({ text }: { text: string }) {
  return (
    <div
      role="alert"
      data-testid="zone-warning"
      className="rounded border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 break-words dark:text-amber-400"
    >
      {text}
    </div>
  );
}

/** A save the group's DNS provider did not take (#1538, #6491): what was
 * saved, then the server's `provider_warning`. */
export function ProviderWarning({
  saved,
  text,
}: {
  saved: string;
  text: string;
}) {
  return (
    <div
      role="status"
      data-testid="provider-warning"
      className="rounded border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 break-words dark:text-amber-400"
    >
      {saved} {text}
    </div>
  );
}

/** Record changes a server answered with an error and has not taken (#6242),
 * shown while they are retried and not only once the alert fires. */
export function RefusedChanges({
  servers,
}: {
  servers: ZoneServerStateEntry[] | undefined;
}) {
  const rows = (servers ?? []).flatMap((s) =>
    (s.refused_changes ?? []).map((c) => ({ server: s.server_name, ...c })),
  );
  if (rows.length === 0) return null;
  return (
    <div
      role="alert"
      data-testid="refused-changes"
      className="mx-5 my-2 rounded border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 break-words dark:text-amber-400"
    >
      {rows.map((r, i) => (
        <p key={i}>
          {r.server} has not taken the {r.op} of {r.name} {r.record_type}:{" "}
          {r.error}.{" "}
          {r.state === "failed"
            ? "It is not retried any more."
            : "It is retried."}
        </p>
      ))}
    </div>
  );
}
