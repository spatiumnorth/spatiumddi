// The "save anyway" 409 of a DHCP reservation on the gateway or on an address
// IPAM holds for another host (#6488, #6489). The server words each line.

// eslint-disable-next-line react-refresh/only-export-components
export function takeoverWarnings(err: unknown): string[] | null {
  const e = err as {
    response?: { status?: number; data?: { detail?: unknown } };
  };
  if (e?.response?.status !== 409) return null;
  const detail = e.response.data?.detail as
    | { warnings?: { message?: unknown }[] }
    | undefined;
  if (!Array.isArray(detail?.warnings)) return null;
  const lines = detail.warnings
    .map((w) => w.message)
    .filter((m): m is string => typeof m === "string");
  return lines.length > 0 ? lines : null;
}

export function TakeoverWarningBanner({ messages }: { messages: string[] }) {
  return (
    <div
      role="alert"
      className="rounded-md border border-amber-500/60 bg-amber-500/10 p-2 text-xs"
    >
      <ul className="space-y-0.5">
        {messages.map((m) => (
          <li key={m}>{m}</li>
        ))}
      </ul>
      <p className="mt-1 text-muted-foreground">
        Click Save anyway to go on, or cancel to adjust.
      </p>
    </div>
  );
}
