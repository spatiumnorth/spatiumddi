import { useState } from "react";
import { useMutation } from "@tanstack/react-query";
import { Loader2, Radar } from "lucide-react";
import { Modal } from "@/components/ui/modal";
import { FormError } from "@/components/ui/form-error";
import {
  dnsApi,
  formatApiError,
  type DNSServerGroup,
  type DNSSimulation,
} from "@/lib/api";
import { LiveCompare } from "./LiveCompare";

const TYPES = ["A", "AAAA", "CNAME", "MX", "TXT", "NS", "SRV", "PTR", "SOA"];

export function SimulateModal({
  group,
  onClose,
}: {
  group: DNSServerGroup;
  onClose: () => void;
}) {
  return (
    <Modal
      title={`What does this client see? — ${group.name}`}
      onClose={onClose}
    >
      <SimulateForm group={group} />
    </Modal>
  );
}

/**
 * "What does this client see?" (#4726). Computed from the control plane's
 * configuration — the view the client matches, the blocking rule that acts
 * first, the answer — and sends no query unless the operator asks for the
 * live comparison. Used by the group page's modal and the Tools page.
 */
export function SimulateForm({ group }: { group: DNSServerGroup }) {
  const [clientIp, setClientIp] = useState("");
  const [name, setName] = useState("");
  const [rtype, setRtype] = useState("A");
  const [key, setKey] = useState("");
  const [dest, setDest] = useState("");

  const run = useMutation({
    mutationFn: () =>
      dnsApi.simulate({
        group_id: group.id,
        client_ip: clientIp.trim(),
        name: name.trim(),
        record_type: rtype,
        ...(key.trim() ? { tsig_key: key.trim() } : {}),
        ...(dest.trim() ? { destination_ip: dest.trim() } : {}),
      }),
  });

  const ready = clientIp.trim() !== "" && name.trim() !== "";

  return (
    <div className="space-y-3 text-sm">
      <p className="text-xs text-muted-foreground">
        The simulation cannot know DNSSEC validation, what the server has in its
        cache (negative answers included), which networks <code>localnets</code>{" "}
        stands for, or what another server answers for a name not held here.
      </p>
      <form
        className="space-y-3"
        onSubmit={(e) => {
          e.preventDefault();
          if (ready) run.mutate();
        }}
      >
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
          <label className="space-y-1 text-xs">
            <span className="text-muted-foreground">Client IP</span>
            <input
              aria-label="Client IP"
              className="w-full rounded border bg-background px-2 py-1"
              value={clientIp}
              onChange={(e) => setClientIp(e.target.value)}
              placeholder="10.1.2.3"
            />
          </label>
          <label className="space-y-1 text-xs">
            <span className="text-muted-foreground">Query name</span>
            <input
              aria-label="Query name"
              className="w-full rounded border bg-background px-2 py-1"
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="www.example.com"
            />
          </label>
          <label className="space-y-1 text-xs">
            <span className="text-muted-foreground">Type</span>
            <select
              aria-label="Record type"
              className="w-full rounded border bg-background px-2 py-1"
              value={rtype}
              onChange={(e) => setRtype(e.target.value)}
            >
              {TYPES.map((t) => (
                <option key={t}>{t}</option>
              ))}
            </select>
          </label>
          <label className="space-y-1 text-xs">
            <span className="text-muted-foreground">TSIG key (optional)</span>
            <input
              aria-label="TSIG key"
              className="w-full rounded border bg-background px-2 py-1"
              value={key}
              onChange={(e) => setKey(e.target.value)}
            />
          </label>
          <label className="space-y-1 text-xs sm:col-span-2">
            <span className="text-muted-foreground">
              Server address queried (optional, for views with
              match-destinations)
            </span>
            <input
              aria-label="Destination IP"
              className="w-full rounded border bg-background px-2 py-1"
              value={dest}
              onChange={(e) => setDest(e.target.value)}
            />
          </label>
        </div>
        <button
          type="submit"
          disabled={!ready || run.isPending}
          className="inline-flex items-center gap-1 rounded border px-3 py-1 text-xs hover:bg-muted/50 disabled:opacity-50"
        >
          {run.isPending ? (
            <Loader2 className="h-3 w-3 animate-spin" />
          ) : (
            <Radar className="h-3 w-3" />
          )}
          Simulate
        </button>
        <FormError>{run.isError ? formatApiError(run.error) : null}</FormError>
      </form>
      {run.data && <SimulationResult sim={run.data} />}
      {run.data && <LiveCompare key={run.submittedAt} sim={run.data} />}
    </div>
  );
}

function SimulationResult({ sim }: { sim: DNSSimulation }) {
  return (
    <div className="space-y-3 border-t pt-3" data-testid="simulation-result">
      <p>
        <span className="font-medium">{sim.rcode}</span>
        {" via "}
        <span className="font-medium">{sim.disposition}</span>
        {sim.view ? ` in view ${sim.view}` : ""}
        {sim.zone ? `, zone ${sim.zone}` : ""}
      </p>
      {sim.answers.length > 0 && (
        <pre className="overflow-x-auto rounded bg-muted p-2 text-xs">
          {sim.answers.join("\n")}
        </pre>
      )}
      <ol className="space-y-1 text-xs">
        {sim.steps.map((s, i) => (
          <li key={i}>
            <span className="font-medium">{s.stage}</span>
            {` — ${s.outcome}: ${s.reason}`}
          </li>
        ))}
      </ol>
      {sim.view_trace.length > 0 && (
        <ul className="space-y-0.5 text-xs text-muted-foreground">
          {sim.view_trace.map((v) => (
            <li key={v.view}>
              {v.matched ? "✓" : "·"} {v.view}: {v.reason}
            </li>
          ))}
        </ul>
      )}
      {sim.notes.length > 0 && (
        <ul className="list-disc space-y-0.5 pl-4 text-xs text-muted-foreground">
          {sim.notes.map((n) => (
            <li key={n}>{n}</li>
          ))}
        </ul>
      )}
    </div>
  );
}
