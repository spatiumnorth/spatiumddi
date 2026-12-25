import { cn } from "@/lib/utils";

export function VersionDiffersToggle({
  checked,
  onChange,
}: {
  checked: boolean;
  onChange: (on: boolean) => void;
}) {
  return (
    <button
      type="button"
      aria-pressed={checked}
      onClick={() => onChange(!checked)}
      className={cn(
        "rounded-md border px-2 py-1 text-xs hover:bg-muted",
        checked && "border-primary bg-primary/10 text-primary",
      )}
    >
      Version differs
    </button>
  );
}
