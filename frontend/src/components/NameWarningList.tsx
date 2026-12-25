// DNS names that more than one address would answer for (#6229): a warning,
// never a refusal, since two addresses can share a name on purpose.
export function NameWarningList({ lines }: { lines: string[] }) {
  return (
    <div
      role="alert"
      className="rounded-md border border-amber-500/60 bg-amber-500/10 p-2 text-xs"
    >
      <p className="mb-1 font-medium text-amber-700 dark:text-amber-400">
        These names are shared, so DNS will answer with several addresses:
      </p>
      <ul className="ml-4 max-h-40 list-disc space-y-0.5 overflow-y-auto">
        {lines.map((line) => (
          <li key={line}>{line}</li>
        ))}
      </ul>
    </div>
  );
}
