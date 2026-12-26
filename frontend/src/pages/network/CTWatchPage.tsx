import { useState } from "react";
import {
  useMutation,
  useQueries,
  useQuery,
  useQueryClient,
} from "@tanstack/react-query";
import { Plus, RefreshCw, Trash2, Globe } from "lucide-react";
import {
  ctWatchApi,
  dnsApi,
  formatApiError,
  type CTWatchAllowedIssuer,
  type CTWatchDomain,
} from "@/lib/api";
import { cn, zebraBodyCls } from "@/lib/utils";
import { Modal } from "@/components/ui/modal";
import { ConfirmModal } from "@/components/ui/confirm-modal";
import { HeaderButton } from "@/components/ui/header-button";
import { ListEmpty } from "@/components/ui/list-read-error";
import { FormError } from "@/components/ui/form-error";
import { useFeatureModules } from "@/hooks/useFeatureModules";
import { permissionGate, usePermissions } from "@/hooks/usePermissions";

const inputCls =
  "w-full rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-ring";

type Tab = "domains" | "certificates" | "issuers";

function fmt(ts: string | null): string {
  return ts ? new Date(ts).toLocaleString() : "—";
}

function AddDomainModal({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const [domain, setDomain] = useState("");
  const [hours, setHours] = useState("24");
  const [error, setError] = useState<string | null>(null);
  const mut = useMutation({
    mutationFn: () => {
      if (!domain.trim()) throw new Error("Domain is required");
      return ctWatchApi.createDomain({
        domain: domain.trim(),
        interval_hours: Number(hours) || 24,
      });
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["ct-watch"] });
      onClose();
    },
    onError: (e: unknown) => setError(formatApiError(e, "Save failed")),
  });
  return (
    <Modal onClose={onClose} title="Watch a domain">
      <div className="space-y-3">
        <p className="text-xs text-muted-foreground">
          Once saved, SpatiumDDI sends this domain name to crt.sh, a third-party
          Certificate Transparency search service, on the schedule below.
        </p>
        <div className="space-y-1">
          <label
            htmlFor="ct-domain"
            className="text-xs font-medium text-muted-foreground"
          >
            Domain
          </label>
          <input
            id="ct-domain"
            className={inputCls}
            value={domain}
            autoFocus
            onChange={(e) => setDomain(e.target.value)}
            placeholder="example.com"
          />
        </div>
        <div className="space-y-1">
          <label
            htmlFor="ct-hours"
            className="text-xs font-medium text-muted-foreground"
          >
            Look up every (hours)
          </label>
          <input
            id="ct-hours"
            type="number"
            min={1}
            max={168}
            className={inputCls}
            value={hours}
            onChange={(e) => setHours(e.target.value)}
          />
        </div>
        {error && <FormError>{error}</FormError>}
        <div className="flex justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={mut.isPending}
            onClick={() => mut.mutate()}
            className="rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            {mut.isPending ? "Saving…" : "Watch"}
          </button>
        </div>
      </div>
    </Modal>
  );
}

function ZonePickerModal({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const groups = useQuery({
    queryKey: ["dns", "groups"],
    queryFn: () => dnsApi.listGroups(),
  });
  const zoneQueries = useQueries({
    queries: (groups.data ?? []).map((g) => ({
      queryKey: ["dns", "zones", g.id],
      queryFn: () => dnsApi.listZones(g.id),
    })),
  });
  const zones = zoneQueries
    .flatMap((q) => q.data ?? [])
    .filter((z) => !z.name.endsWith("arpa."))
    .sort((a, b) => a.name.localeCompare(b.name));
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const [error, setError] = useState<string | null>(null);
  const mut = useMutation({
    mutationFn: () =>
      ctWatchApi.createFromZones({ zone_ids: Array.from(picked) }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["ct-watch"] });
      onClose();
    },
    onError: (e: unknown) => setError(formatApiError(e, "Save failed")),
  });
  function toggle(id: string) {
    setPicked((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }
  return (
    <Modal onClose={onClose} title="Watch domains from zones" wide>
      <div className="space-y-3">
        <p className="text-xs text-muted-foreground">
          Only the zones you tick are watched. Each ticked zone name is sent to
          crt.sh, a third-party Certificate Transparency search service.
        </p>
        <div className="max-h-72 overflow-auto rounded-md border">
          {zones.length === 0 && (
            <p className="p-3 text-sm text-muted-foreground">
              No forward zones to pick from.
            </p>
          )}
          {zones.map((z) => (
            <label
              key={z.id}
              className="flex cursor-pointer items-center gap-2 border-b px-3 py-1.5 text-sm last:border-b-0 hover:bg-muted/40"
            >
              <input
                type="checkbox"
                checked={picked.has(z.id)}
                onChange={() => toggle(z.id)}
              />
              {z.name.replace(/\.$/, "")}
            </label>
          ))}
        </div>
        {error && <FormError>{error}</FormError>}
        <div className="flex justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={mut.isPending || picked.size === 0}
            onClick={() => mut.mutate()}
            className="rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            {mut.isPending ? "Saving…" : `Watch ${picked.size} selected`}
          </button>
        </div>
      </div>
    </Modal>
  );
}

function AddIssuerModal({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const [pattern, setPattern] = useState("");
  const [note, setNote] = useState("");
  const [error, setError] = useState<string | null>(null);
  const mut = useMutation({
    mutationFn: () =>
      ctWatchApi.createAllowedIssuer({
        pattern: pattern.trim(),
        note: note.trim() || null,
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["ct-watch"] });
      onClose();
    },
    onError: (e: unknown) => setError(formatApiError(e, "Save failed")),
  });
  return (
    <Modal onClose={onClose} title="Add expected issuer">
      <div className="space-y-3">
        <div className="space-y-1">
          <label
            htmlFor="ct-pattern"
            className="text-xs font-medium text-muted-foreground"
          >
            Issuer name contains
          </label>
          <input
            id="ct-pattern"
            className={inputCls}
            value={pattern}
            autoFocus
            onChange={(e) => setPattern(e.target.value)}
            placeholder="Let's Encrypt"
          />
          <button
            type="button"
            className="text-xs text-primary hover:underline"
            onClick={() => setPattern("Let's Encrypt")}
          >
            Use Let&apos;s Encrypt (the ACME client's CA)
          </button>
        </div>
        <div className="space-y-1">
          <label
            htmlFor="ct-note"
            className="text-xs font-medium text-muted-foreground"
          >
            Note
          </label>
          <input
            id="ct-note"
            className={inputCls}
            value={note}
            onChange={(e) => setNote(e.target.value)}
          />
        </div>
        {error && <FormError>{error}</FormError>}
        <div className="flex justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={mut.isPending || pattern.trim().length < 2}
            onClick={() => mut.mutate()}
            className="rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            {mut.isPending ? "Saving…" : "Add"}
          </button>
        </div>
      </div>
    </Modal>
  );
}

export function CTWatchPage() {
  const perms = usePermissions();
  const writeGate = permissionGate(
    perms.can("write", "tls_cert"),
    "Requires write permission on TLS certificate monitoring",
  );
  const deleteGate = permissionGate(
    perms.can("delete", "tls_cert"),
    "Requires delete permission on TLS certificate monitoring",
  );
  const qc = useQueryClient();
  const { enabled, ready } = useFeatureModules();
  const moduleOn = enabled("security.ct_watch");
  const [tab, setTab] = useState<Tab>("domains");
  const [dialog, setDialog] = useState<"domain" | "zones" | "issuer" | null>(
    null,
  );
  const [confirm, setConfirm] = useState<{
    title: string;
    message: string;
    onConfirm: () => void;
  } | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const on = ready && moduleOn;
  const summary = useQuery({
    queryKey: ["ct-watch", "summary"],
    queryFn: () => ctWatchApi.summary(),
    enabled: on,
  });
  const domains = useQuery({
    queryKey: ["ct-watch", "domains"],
    queryFn: () => ctWatchApi.listDomains({ limit: 500 }),
    enabled: on,
  });
  const certs = useQuery({
    queryKey: ["ct-watch", "certificates"],
    queryFn: () => ctWatchApi.listCertificates({ limit: 500 }),
    enabled: on && tab === "certificates",
  });
  const issuers = useQuery({
    queryKey: ["ct-watch", "issuers"],
    queryFn: () => ctWatchApi.listAllowedIssuers(),
    enabled: on,
  });

  const refresh = () => qc.invalidateQueries({ queryKey: ["ct-watch"] });
  const fail = (what: string) => (e: unknown) =>
    setActionError(formatApiError(e, what));
  const toggleDomain = useMutation({
    mutationFn: (d: CTWatchDomain) =>
      ctWatchApi.updateDomain(d.id, { enabled: !d.enabled }),
    onMutate: () => setActionError(null),
    onSuccess: refresh,
    onError: fail("Failed to update the domain"),
  });
  const checkNow = useMutation({
    mutationFn: (id: string) => ctWatchApi.checkNow(id),
    onMutate: () => setActionError(null),
    onSuccess: refresh,
    onError: fail("Failed to schedule the lookup"),
  });
  const removeDomain = useMutation({
    mutationFn: (id: string) => ctWatchApi.removeDomain(id),
    onMutate: () => setActionError(null),
    onSuccess: refresh,
    onError: fail("Failed to delete the domain"),
  });
  const removeIssuer = useMutation({
    mutationFn: (id: string) => ctWatchApi.removeAllowedIssuer(id),
    onMutate: () => setActionError(null),
    onSuccess: refresh,
    onError: fail("Failed to delete the issuer"),
  });

  if (ready && !moduleOn) {
    return (
      <div className="flex h-full items-center justify-center p-6 text-sm text-muted-foreground">
        The Certificate Transparency watch is disabled. An administrator can
        enable the "security.ct_watch" feature module on the Features &
        Integrations page.
      </div>
    );
  }

  const s = summary.data;
  const domainItems = domains.data?.items ?? [];
  const certItems = certs.data?.items ?? [];
  const issuerItems = issuers.data?.items ?? [];

  const tabBtn = (id: Tab, label: string) => (
    <button
      type="button"
      onClick={() => setTab(id)}
      className={cn(
        "border-b-2 px-3 py-1.5 text-sm",
        tab === id
          ? "border-primary font-medium"
          : "border-transparent text-muted-foreground hover:text-foreground",
      )}
    >
      {label}
    </button>
  );

  return (
    <div className="h-full overflow-auto p-6">
      <div className="space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 flex-1">
            <h1 className="text-xl font-semibold">
              Certificate Transparency watch
            </h1>
            <p className="text-sm text-muted-foreground">
              Looks up your chosen domains in public Certificate Transparency
              logs on a schedule and alerts on a newly logged certificate whose
              issuer is not on your expected list. The first lookup of a domain
              records what is already logged without alerting.
            </p>
          </div>
          <HeaderButton
            icon={RefreshCw}
            onClick={() => refresh()}
            iconClassName={domains.isFetching ? "animate-spin" : undefined}
          >
            Refresh
          </HeaderButton>
        </div>

        <p
          role="note"
          className="rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs"
        >
          Every lookup sends each watched domain name to crt.sh, a third-party
          search service. That tells it which domains you care about. Nothing is
          sent until you add a domain, and no zone is added automatically.
        </p>
        {s && s.alert_rule_enabled === false && (
          <p
            role="note"
            className="rounded-md border px-3 py-2 text-xs text-muted-foreground"
          >
            The alert rule "Unexpected certificate in Certificate Transparency
            logs" is disabled, so new certificates are recorded here but raise
            no alert. Enable it under Alerts.
          </p>
        )}
        {s && s.allowed_issuers === 0 && (
          <p
            role="note"
            className="rounded-md border px-3 py-2 text-xs text-muted-foreground"
          >
            No expected issuers are listed, so every newly logged certificate is
            treated as unexpected.
          </p>
        )}
        {actionError && (
          <p role="alert" className="text-sm text-destructive">
            {actionError}
          </p>
        )}

        <div className="flex border-b">
          {tabBtn("domains", `Domains${s ? ` (${s.domains})` : ""}`)}
          {tabBtn(
            "certificates",
            `Certificates${s ? ` (${s.certificates})` : ""}`,
          )}
          {tabBtn(
            "issuers",
            `Expected issuers${s ? ` (${s.allowed_issuers})` : ""}`,
          )}
        </div>

        {tab === "domains" && (
          <div className="space-y-3">
            <div className="flex gap-2">
              <HeaderButton
                variant="primary"
                icon={Plus}
                onClick={() => setDialog("domain")}
                {...writeGate}
              >
                Watch a domain
              </HeaderButton>
              <HeaderButton
                icon={Globe}
                onClick={() => setDialog("zones")}
                {...writeGate}
              >
                Pick from zones
              </HeaderButton>
            </div>
            <div className="overflow-x-auto rounded-lg border">
              <table className="w-full text-sm">
                <thead className="bg-muted/40 text-xs uppercase tracking-wider text-muted-foreground">
                  <tr>
                    <th className="px-3 py-2 text-left">Domain</th>
                    <th className="px-3 py-2 text-left">Every</th>
                    <th className="px-3 py-2 text-left">Last lookup</th>
                    <th className="px-3 py-2 text-left">Status</th>
                    <th className="px-3 py-2 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className={zebraBodyCls}>
                  {domainItems.length === 0 && (
                    <tr>
                      <td
                        colSpan={5}
                        className="px-3 py-6 text-center text-muted-foreground"
                      >
                        <ListEmpty
                          error={domains.error}
                          what="watched domains"
                          gate={writeGate}
                          hint={`Click "Watch a domain" to add one.`}
                        >
                          No domains are watched.
                        </ListEmpty>
                      </td>
                    </tr>
                  )}
                  {domainItems.map((d) => (
                    <tr key={d.id} className="border-t">
                      <td className="px-3 py-2 font-medium">{d.domain}</td>
                      <td className="px-3 py-2 text-muted-foreground">
                        {d.interval_hours} h
                      </td>
                      <td className="px-3 py-2 text-muted-foreground">
                        {fmt(d.last_checked_at)}
                      </td>
                      <td className="px-3 py-2">
                        {!d.enabled ? (
                          <span className="text-muted-foreground">Paused</span>
                        ) : d.last_error ? (
                          <span className="text-destructive">
                            {d.last_error}
                          </span>
                        ) : d.baselined_at ? (
                          <span>Watching</span>
                        ) : (
                          <span className="text-muted-foreground">
                            Waiting for first lookup
                          </span>
                        )}
                      </td>
                      <td className="px-3 py-2 text-right whitespace-nowrap">
                        <button
                          type="button"
                          className="rounded border px-2 py-0.5 text-xs hover:bg-muted disabled:opacity-50"
                          onClick={() => checkNow.mutate(d.id)}
                          {...writeGate}
                        >
                          Look up now
                        </button>
                        <button
                          type="button"
                          className="ml-1 rounded border px-2 py-0.5 text-xs hover:bg-muted disabled:opacity-50"
                          onClick={() => toggleDomain.mutate(d)}
                          {...writeGate}
                        >
                          {d.enabled ? "Pause" : "Resume"}
                        </button>
                        <button
                          type="button"
                          title="Delete"
                          aria-label={`Delete ${d.domain}`}
                          className="ml-1 rounded p-1 text-destructive hover:bg-destructive/10 disabled:opacity-50"
                          onClick={() =>
                            setConfirm({
                              title: "Stop watching domain",
                              message: `Stop watching ${d.domain}? Its recorded certificates are deleted.`,
                              onConfirm: () => removeDomain.mutate(d.id),
                            })
                          }
                          {...deleteGate}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {tab === "certificates" && (
          <div className="overflow-x-auto rounded-lg border">
            <table className="w-full text-sm">
              <thead className="bg-muted/40 text-xs uppercase tracking-wider text-muted-foreground">
                <tr>
                  <th className="px-3 py-2 text-left">Domain</th>
                  <th className="px-3 py-2 text-left">Names</th>
                  <th className="px-3 py-2 text-left">Issuer</th>
                  <th className="px-3 py-2 text-left">Valid until</th>
                  <th className="px-3 py-2 text-left">First seen</th>
                  <th className="px-3 py-2 text-left">Expected</th>
                </tr>
              </thead>
              <tbody className={zebraBodyCls}>
                {certItems.length === 0 && (
                  <tr>
                    <td
                      colSpan={6}
                      className="px-3 py-6 text-center text-muted-foreground"
                    >
                      <ListEmpty error={certs.error} what="certificates">
                        No certificates recorded yet.
                      </ListEmpty>
                    </td>
                  </tr>
                )}
                {certItems.map((c) => (
                  <tr key={c.id} className="border-t align-top">
                    <td className="px-3 py-2">{c.domain}</td>
                    <td className="break-all px-3 py-2 text-muted-foreground">
                      {c.sans.slice(0, 3).join(", ") || c.common_name || "—"}
                      {c.sans.length > 3 ? ` +${c.sans.length - 3}` : ""}
                    </td>
                    <td className="break-words px-3 py-2">{c.issuer_name}</td>
                    <td className="px-3 py-2 text-muted-foreground">
                      {fmt(c.not_after)}
                    </td>
                    <td className="px-3 py-2 text-muted-foreground">
                      {fmt(c.first_seen_at)}
                      {c.baseline ? " (baseline)" : ""}
                    </td>
                    <td className="px-3 py-2">
                      {c.issuer_allowed ? (
                        "Yes"
                      ) : (
                        <span className="font-medium text-destructive">
                          No{c.alerted_at ? " — alerted" : ""}
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}

        {tab === "issuers" && (
          <div className="space-y-3">
            <HeaderButton
              variant="primary"
              icon={Plus}
              onClick={() => setDialog("issuer")}
              {...writeGate}
            >
              Add expected issuer
            </HeaderButton>
            <div className="overflow-x-auto rounded-lg border">
              <table className="w-full text-sm">
                <thead className="bg-muted/40 text-xs uppercase tracking-wider text-muted-foreground">
                  <tr>
                    <th className="px-3 py-2 text-left">
                      Issuer name contains
                    </th>
                    <th className="px-3 py-2 text-left">Note</th>
                    <th className="w-16 px-3 py-2 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className={zebraBodyCls}>
                  {issuerItems.length === 0 && (
                    <tr>
                      <td
                        colSpan={3}
                        className="px-3 py-6 text-center text-muted-foreground"
                      >
                        <ListEmpty
                          error={issuers.error}
                          what="expected issuers"
                          gate={writeGate}
                        >
                          No expected issuers yet.
                        </ListEmpty>
                      </td>
                    </tr>
                  )}
                  {issuerItems.map((i: CTWatchAllowedIssuer) => (
                    <tr key={i.id} className="border-t">
                      <td className="px-3 py-2 font-medium">{i.pattern}</td>
                      <td className="px-3 py-2 text-muted-foreground">
                        {i.note ?? "—"}
                      </td>
                      <td className="px-3 py-2 text-right">
                        <button
                          type="button"
                          title="Delete"
                          aria-label={`Delete ${i.pattern}`}
                          className="rounded p-1 text-destructive hover:bg-destructive/10 disabled:opacity-50"
                          onClick={() =>
                            setConfirm({
                              title: "Remove expected issuer",
                              message: `Remove "${i.pattern}" from the expected issuers?`,
                              onConfirm: () => removeIssuer.mutate(i.id),
                            })
                          }
                          {...deleteGate}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {dialog === "domain" && (
          <AddDomainModal onClose={() => setDialog(null)} />
        )}
        {dialog === "zones" && (
          <ZonePickerModal onClose={() => setDialog(null)} />
        )}
        {dialog === "issuer" && (
          <AddIssuerModal onClose={() => setDialog(null)} />
        )}
        <ConfirmModal
          open={confirm !== null}
          title={confirm?.title ?? ""}
          message={confirm?.message ?? ""}
          confirmLabel="Delete"
          tone="destructive"
          error={actionError}
          onConfirm={() => {
            confirm?.onConfirm();
            setConfirm(null);
          }}
          onClose={() => setConfirm(null)}
        />
      </div>
    </div>
  );
}
