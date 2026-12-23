import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Loader2, Network, ShieldCheck } from "lucide-react";

import { applianceApi, formatApiError, type TrustedProxy } from "@/lib/api";
import { Modal } from "@/components/ui/modal";
import { FormError } from "@/components/ui/form-error";

const QUERY_KEY = ["appliance", "trusted-proxy"];

/**
 * The reverse proxy the appliance's frontend trusts (#6129). Behind a proxy
 * that is not listed, every audit row carries the proxy's address.
 */
export function TrustedProxyCard() {
  const qc = useQueryClient();
  const {
    data: t,
    error,
    isError,
  } = useQuery({
    queryKey: QUERY_KEY,
    queryFn: applianceApi.getTrustedProxy,
  });
  const [editing, setEditing] = useState(false);
  if (isError) return <FormError>{formatApiError(error)}</FormError>;
  if (!t) return null;
  if (!t.supported) {
    return (
      <p className="text-sm text-muted-foreground">{t.unsupported_reason}</p>
    );
  }
  const set = t.cidrs.length > 0;
  return (
    <div className="space-y-3">
      <div className="rounded-md border p-3">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="flex min-w-0 grow basis-56 items-start gap-2">
            {set ? (
              <ShieldCheck className="mt-0.5 h-5 w-5 shrink-0 text-sky-600 dark:text-sky-400" />
            ) : (
              <Network className="mt-0.5 h-5 w-5 shrink-0 text-muted-foreground" />
            )}
            <div className="min-w-0">
              <div className="text-sm font-medium">
                {set ? "Trusted reverse proxy" : "No reverse proxy is trusted"}
              </div>
              <div className="text-xs text-muted-foreground">
                {set
                  ? "The client address is taken from the X-Forwarded-For header these send."
                  : "Every request is recorded with the address that connects to the appliance. Behind a reverse proxy that is the proxy's."}
              </div>
              {set && (
                <ul className="mt-2 flex flex-wrap gap-1">
                  {t.cidrs.map((c) => (
                    <li
                      key={c}
                      className="break-all rounded bg-muted px-1.5 py-0.5 font-mono text-[11px]"
                    >
                      {c}
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
          <button
            type="button"
            onClick={() => setEditing(true)}
            className="shrink-0 rounded-md border px-3 py-1.5 text-sm hover:bg-accent"
          >
            Edit…
          </button>
        </div>
      </div>
      {t.broad_warnings.map((w) => (
        <Warning key={w}>{w}</Warning>
      ))}
      {t.blocked_by_web_ui.length > 0 && (
        <Warning>
          The Web UI source restriction (Appliance → Firewall) does not include{" "}
          <code className="break-all">{t.blocked_by_web_ui.join(", ")}</code>,
          so requests through it are refused before they reach the
          appliance&rsquo;s web server.
        </Warning>
      )}
      <p className="text-xs text-muted-foreground">
        This page&rsquo;s request is recorded as coming from{" "}
        <code className="break-all">{t.caller_ip ?? "unknown"}</code>. Opened
        through your reverse proxy, that is the proxy&rsquo;s address before it
        is trusted, and your own address once it is.
      </p>
      {editing && (
        <TrustedProxyModal
          current={t}
          onClose={() => setEditing(false)}
          onSaved={(saved) => {
            qc.setQueryData(QUERY_KEY, saved);
            setEditing(false);
          }}
        />
      )}
    </div>
  );
}

function Warning({ children }: { children: React.ReactNode }) {
  return (
    <p
      role="status"
      className="flex items-start gap-2 rounded-md border border-amber-500/40 bg-amber-500/5 p-2 text-xs"
    >
      <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-600 dark:text-amber-400" />
      <span className="min-w-0">{children}</span>
    </p>
  );
}

function parseLines(text: string): string[] {
  return text
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);
}

function TrustedProxyModal({
  current,
  onClose,
  onSaved,
}: {
  current: TrustedProxy;
  onClose: () => void;
  onSaved: (saved: TrustedProxy) => void;
}) {
  const [text, setText] = useState(current.cidrs.join("\n"));
  const [ackBroad, setAckBroad] = useState(false);
  const save = useMutation({
    mutationFn: () =>
      applianceApi.setTrustedProxy({
        cidrs: parseLines(text),
        acknowledge_broad: ackBroad,
      }),
    onSuccess: onSaved,
  });
  const errText = save.isError ? formatApiError(save.error) : "";
  // Routed on the field the refusal names, not on its wording.
  const broadError = errText.includes("acknowledge_broad");
  return (
    <Modal title="Trusted reverse proxy" onClose={onClose}>
      <div className="space-y-3 text-sm">
        <p className="text-xs text-muted-foreground">
          One address or CIDR range per line, IPv4 or IPv6, up to{" "}
          {current.max_entries}. List only the proxy itself (every proxy, if
          there is a chain): a listed host can write any client address it likes
          into the audit log, and with it get past the per-address sign-in limit
          and an ACME account&rsquo;s source restriction. Leave empty to trust
          none.
        </p>
        <label className="block">
          <span className="text-xs text-muted-foreground">Proxy addresses</span>
          <textarea
            value={text}
            onChange={(e) => {
              setText(e.target.value);
              // An acknowledgement belongs to the list that earned it.
              setAckBroad(false);
              save.reset();
            }}
            rows={5}
            placeholder={"192.0.2.5\n2001:db8::5"}
            className="mt-1 w-full rounded-md border bg-background px-2 py-1.5 font-mono text-xs"
          />
        </label>
        {current.node_subnets.length > 0 && (
          <p className="text-xs text-muted-foreground">
            Appliance networks:{" "}
            {[...new Set(current.node_subnets.map((s) => s.network))].join(
              ", ",
            )}
          </p>
        )}
        <p className="text-xs text-muted-foreground">
          Saving a change restarts the web UI one node at a time. On a single
          node it does not answer for a few seconds.
        </p>
        {broadError && (
          <label className="flex items-start gap-2 rounded-md border border-rose-500/50 bg-rose-500/10 p-2 text-xs">
            <input
              type="checkbox"
              checked={ackBroad}
              onChange={(e) => setAckBroad(e.target.checked)}
              className="mt-0.5"
            />
            <span>
              <span className="font-medium">Trust this anyway.</span> Whatever
              connects from there could then write any client address into the
              audit log.
            </span>
          </label>
        )}
        {save.isError && <FormError>{errText}</FormError>}
        <div className="flex justify-end gap-2 pt-1">
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-accent"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={save.isPending || (broadError && !ackBroad)}
            onClick={() => save.mutate()}
            className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground disabled:opacity-50"
          >
            {save.isPending && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            Save
          </button>
        </div>
      </div>
    </Modal>
  );
}
