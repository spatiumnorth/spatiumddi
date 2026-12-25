import { cn } from "@/lib/utils";

/** Amber box for what a request could not do on a server, one line each. */
export function WarningNotes({
  notes,
  className,
}: {
  notes?: string[] | null;
  className?: string;
}) {
  if (!notes?.length) return null;
  return (
    <div
      role="alert"
      className={cn(
        "space-y-1 break-words rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-xs text-amber-700 dark:text-amber-400",
        className,
      )}
    >
      {notes.map((note) => (
        <p key={note}>{note}</p>
      ))}
    </div>
  );
}
