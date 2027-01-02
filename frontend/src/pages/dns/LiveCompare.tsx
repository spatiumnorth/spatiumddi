import { useState } from "react";
import { useMutation, useQuery } from "@tanstack/react-query";
import { Loader2 } from "lucide-react";
import { FormError } from "@/components/ui/form-error";
import { useFeatureModules } from "@/hooks/useFeatureModules";
import { usePermissions } from "@/hooks/usePermissions";
import {
  dnsApi,
  formatApiError,
  networkToolsApi,
  type DNSSimulation,
} from "@/lib/api";
import { compareLive, parseDig } from "./liveCompare";

/**
 * Send the simulated question to one of the group's servers, on request only,
 * through the Network Tools `dig` (its module, permission and rate limit).
 */
export function LiveCompare({ sim }: { sim: DNSSimulation }) {
  const { enabled, ready } = useFeatureModules();
  const perms = usePermissions();
  const toolsOn = ready && enabled("tools.network");
  const allowed = perms.can("read", "use_network_tools");

  const servers = useQuery({
    queryKey: ["dns-servers", sim.group_id],
    queryFn: () => dnsApi.listServers(sim.group_id),
    enabled: toolsOn && allowed,
  });
  // dig has no port option here, so only servers on 53 can be asked.
  const usable = (servers.data ?? []).filter(
    (s) => s.is_enabled && s.port === 53 && s.host,
  );
  const [picked, setPicked] = useState("");
  const server = usable.find((s) => s.id === picked) ?? usable[0];

  const run = useMutation({
    mutationFn: () =>
      networkToolsApi.dig({
        name: sim.qname,
        record_type: sim.qtype,
        server: server!.host,
      }),
  });

  if (!ready || perms.isLoading) return null;
  if (!toolsOn || !allowed)
    return (
      <p className="text-xs text-muted-foreground">
        A live comparison needs the Network Tools feature and permission to use
        it.
      </p>
    );

  const result = run.data;
  const failure =
    result && (result.error || (!result.available && "dig is not available"));
  const live = result && !failure ? parseDig(result.stdout) : null;
  const cmp = live ? compareLive(sim, live) : null;

  return (
    <div className="space-y-2 border-t pt-3 text-xs">
      <div className="flex flex-wrap items-center gap-2">
        <select
          aria-label="Server to query"
          className="rounded border bg-background px-2 py-1"
          value={server?.id ?? ""}
          onChange={(e) => {
            setPicked(e.target.value);
            run.reset();
          }}
        >
          {usable.map((s) => (
            <option key={s.id} value={s.id}>
              {s.name}
            </option>
          ))}
        </select>
        <button
          type="button"
          onClick={() => run.mutate()}
          disabled={!server || run.isPending}
          className="inline-flex items-center gap-1 rounded border px-3 py-1 hover:bg-muted/50 disabled:opacity-50"
        >
          {run.isPending && <Loader2 className="h-3 w-3 animate-spin" />}
          Verify live
        </button>
      </div>
      <p className="text-muted-foreground">
        Sends one query from the SpatiumDDI server&apos;s own address, not from{" "}
        {sim.client_ip}, and without a TSIG key. Where views, access lists or
        policies treat the two differently, the answers differ for that reason.
        {servers.data && usable.length === 0
          ? " No enabled server of this group listens on port 53."
          : ""}
      </p>
      <FormError>
        {run.isError
          ? formatApiError(run.error)
          : servers.isError
            ? formatApiError(servers.error)
            : failure || null}
      </FormError>
      {cmp && live && result && (
        <div data-testid="live-comparison" role="status" className="space-y-1">
          <p className="font-medium">
            {cmp.verdict === "match"
              ? "Matches"
              : cmp.verdict === "differs"
                ? "Differs"
                : "Not compared"}
            {": "}
            <span className="font-normal">{cmp.reason}</span>
          </p>
          <pre className="max-h-48 overflow-auto rounded bg-muted p-2">
            {result.stdout.trim() || result.stderr.trim()}
          </pre>
        </div>
      )}
    </div>
  );
}
