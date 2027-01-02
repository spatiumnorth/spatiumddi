import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { Radar } from "lucide-react";
import { FormError } from "@/components/ui/form-error";
import { dnsApi, formatApiError } from "@/lib/api";
import { SimulateForm } from "@/pages/dns/SimulateModal";

/** Tools entry for the DNS resolution simulator (#4726). */
export function DnsSimulatorPage() {
  const groups = useQuery({
    queryKey: ["dns-groups"],
    queryFn: dnsApi.listGroups,
  });
  const [picked, setPicked] = useState("");
  const group = groups.data?.find((g) => g.id === picked) ?? groups.data?.[0];

  return (
    <div className="flex h-full flex-col overflow-hidden">
      <div className="border-b bg-card px-6 py-4">
        <div className="flex items-center gap-2">
          <Radar className="h-5 w-5 text-muted-foreground" />
          <h1 className="text-lg font-semibold">What does this client see?</h1>
        </div>
        <p className="mt-1 max-w-3xl text-xs text-muted-foreground">
          Works out from the stored configuration which view a client matches,
          which blocking rule acts first and what the server group would answer.
          No DNS query is sent unless you ask for a live comparison.
        </p>
      </div>

      <div className="flex-1 overflow-auto p-6">
        <div className="max-w-3xl space-y-3 rounded-lg border bg-card p-4">
          <FormError>
            {groups.isError ? formatApiError(groups.error) : null}
          </FormError>
          {groups.data && groups.data.length === 0 && (
            <p className="text-sm text-muted-foreground">
              There is no DNS server group yet.
            </p>
          )}
          {group && (
            <>
              <label className="block space-y-1 text-xs">
                <span className="text-muted-foreground">Server group</span>
                <select
                  aria-label="Server group"
                  className="w-full rounded border bg-background px-2 py-1"
                  value={group.id}
                  onChange={(e) => setPicked(e.target.value)}
                >
                  {groups.data!.map((g) => (
                    <option key={g.id} value={g.id}>
                      {g.name}
                    </option>
                  ))}
                </select>
              </label>
              <SimulateForm key={group.id} group={group} />
            </>
          )}
        </div>
      </div>
    </div>
  );
}
