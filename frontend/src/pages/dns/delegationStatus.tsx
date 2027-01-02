import {
  AlertTriangle,
  CheckCircle2,
  CircleHelp,
  MinusCircle,
} from "lucide-react";
import type { DelegationStatus } from "@/lib/api";

// One chip vocabulary for the zone tab and the list (#4736). "skipped" and
// "never_checked" are neutral on purpose: nothing was compared, which is not
// the same as healthy.
const DELEGATION_CHIP: Record<
  DelegationStatus,
  { label: string; cls: string; icon: typeof CheckCircle2 }
> = {
  healthy: {
    label: "Healthy",
    cls: "bg-emerald-500/15 text-emerald-600 dark:text-emerald-400",
    icon: CheckCircle2,
  },
  warning: {
    label: "Warning",
    cls: "bg-amber-500/15 text-amber-600 dark:text-amber-400",
    icon: AlertTriangle,
  },
  unhealthy: {
    label: "Unhealthy",
    cls: "bg-rose-500/15 text-rose-600 dark:text-rose-400",
    icon: AlertTriangle,
  },
  error: {
    label: "Check failed",
    cls: "bg-rose-500/15 text-rose-600 dark:text-rose-400",
    icon: CircleHelp,
  },
  skipped: {
    label: "Not applicable",
    cls: "bg-muted text-muted-foreground",
    icon: MinusCircle,
  },
  never_checked: {
    label: "Not checked",
    cls: "bg-muted text-muted-foreground",
    icon: CircleHelp,
  },
};

export function DelegationChip({ status }: { status: DelegationStatus }) {
  const c = DELEGATION_CHIP[status] ?? DELEGATION_CHIP.never_checked;
  const Icon = c.icon;
  return (
    <span
      className={`inline-flex items-center gap-1 rounded-full px-2 py-0.5 text-xs font-medium ${c.cls}`}
    >
      <Icon className="h-3 w-3" />
      {c.label}
    </span>
  );
}
