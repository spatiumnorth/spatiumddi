import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { RefreshCw } from "lucide-react";
import {
  dnsApi,
  formatApiError,
  type DelegationFinding,
  type DNSServerGroup,
  type DNSZone,
} from "@/lib/api";
import { cn } from "@/lib/utils";
import { usePermissions } from "@/hooks/usePermissions";
import { FormError } from "@/components/ui/form-error";
import { DelegationChip } from "./delegationStatus";

/**
 * Delegation health of one zone (#4736): what the parent publishes (NS set,
 * glue, DS) against what the zone serves, from the last stored check. "Check
 * now" runs it again; a public zone's parent is only looked up in the public
 * DNS when that switch is on (Settings, DNS, Delegation health).
 */
const SEVERITY_CLS: Record<DelegationFinding["severity"], string> = {
  error: "text-rose-600 dark:text-rose-400",
  warning: "text-amber-600 dark:text-amber-400",
  info: "text-muted-foreground",
};

export function DelegationView({
  group,
  zone,
}: {
  group: DNSServerGroup;
  zone: DNSZone;
}) {
  const qc = useQueryClient();
  const canCheck = usePermissions().can("write", "dns_zone");
  const key = ["dns-zone-delegation", group.id, zone.id];
  const { data, isLoading, error } = useQuery({
    queryKey: key,
    queryFn: () => dnsApi.getZoneDelegationHealth(group.id, zone.id),
  });
  const check = useMutation({
    mutationFn: () => dnsApi.checkZoneDelegationHealth(group.id, zone.id),
    onSuccess: (res) => {
      qc.setQueryData(key, res);
      qc.invalidateQueries({ queryKey: ["dns-delegation-health"] });
    },
  });

  return (
    <div className="flex-1 overflow-auto p-5">
      <div className="mb-4 flex flex-wrap items-start justify-between gap-2">
        <div className="min-w-0">
          <p className="text-sm">
            Compares what the parent zone publishes (NS records, glue, DS) with
            what this zone serves, and asks each parent nameserver whether it
            answers for the zone.
          </p>
          <p className="mt-0.5 text-xs text-muted-foreground">
            Read-only — nothing is changed.
          </p>
        </div>
        <button
          type="button"
          onClick={() => check.mutate()}
          disabled={!canCheck || check.isPending}
          title={canCheck ? undefined : "Needs write access to DNS zones"}
          className="inline-flex shrink-0 items-center gap-1.5 rounded-md border px-3 py-1.5 text-sm hover:bg-muted disabled:opacity-50"
        >
          <RefreshCw
            className={cn("h-3.5 w-3.5", check.isPending && "animate-spin")}
          />
          Check now
        </button>
      </div>

      {check.isError && (
        <FormError className="mb-3">
          {formatApiError(check.error, "The check failed.")}
        </FormError>
      )}
      {error && (
        <FormError>
          {formatApiError(error, "Could not load the delegation health.")}
        </FormError>
      )}
      {isLoading && <p className="text-sm text-muted-foreground">Loading…</p>}

      {data && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-3">
            <DelegationChip status={data.status} />
            <span className="text-sm">{data.summary}</span>
            {data.checked_at && (
              <span className="text-xs text-muted-foreground">
                Checked {new Date(data.checked_at).toLocaleString()}
                {data.source === "public"
                  ? " against the public DNS"
                  : data.source === "group"
                    ? " against this group"
                    : ""}
              </span>
            )}
          </div>

          {data.findings.length > 0 && (
            <ul className="divide-y rounded-md border">
              {data.findings.map((f, i) => (
                <li key={i} className="flex gap-3 px-3 py-2 text-sm">
                  <span
                    className={cn(
                      "w-16 shrink-0 text-xs font-medium uppercase",
                      SEVERITY_CLS[f.severity],
                    )}
                  >
                    {f.severity}
                  </span>
                  <div className="min-w-0">
                    <div className="font-mono text-xs text-muted-foreground">
                      {f.code} · {f.subject}
                    </div>
                    <div>{f.message}</div>
                  </div>
                </li>
              ))}
            </ul>
          )}

          {(data.parent_ns || data.child_ns) && (
            <div className="grid gap-4 sm:grid-cols-2">
              <NsList
                title={`Published by ${data.parent_name ?? "the parent"}`}
                hosts={data.parent_ns}
              />
              <NsList title="Served by this zone" hosts={data.child_ns} />
            </div>
          )}
        </div>
      )}
    </div>
  );
}

function NsList({ title, hosts }: { title: string; hosts: string[] | null }) {
  return (
    <div>
      <h4 className="mb-1 text-xs font-medium text-muted-foreground">
        {title}
      </h4>
      {hosts && hosts.length > 0 ? (
        <ul className="font-mono text-xs">
          {hosts.map((h) => (
            <li key={h}>{h}</li>
          ))}
        </ul>
      ) : (
        <p className="text-xs text-muted-foreground">None</p>
      )}
    </div>
  );
}
