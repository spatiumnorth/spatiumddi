import { useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { KeyRound, Pencil, Plus, Trash2 } from "lucide-react";

import {
  dnsApi,
  formatApiError,
  type DNSSECPolicy,
  type DNSSECPolicyUpdate,
} from "@/lib/api";
import { HeaderButton } from "@/components/ui/header-button";
import { Modal } from "@/components/ui/modal";
import { FreshRowError } from "@/components/FreshRowError";
import { changedFields, useFreshRow } from "@/hooks/useFreshRow";
import { ConfirmModal } from "@/components/ui/confirm-modal";
import {
  NEEDS_SUPERADMIN,
  permissionGate,
  usePermissions,
} from "@/hooks/usePermissions";
import { cn } from "@/lib/utils";
import { FormError } from "@/components/ui/form-error";

const ALGORITHMS = [
  "ecdsap256sha256",
  "ecdsap384sha384",
  "ed25519",
  "ed448",
  "rsasha256",
  "rsasha512",
];

/** Optional timing knobs (#3573): empty = unset = BIND's own default. */
const TIMING_KNOBS = [
  ["signatures_validity_days", "Signature validity (days)", "14"],
  ["signatures_validity_dnskey_days", "DNSKEY signature validity (days)", "14"],
  ["signatures_refresh_days", "Signature refresh (days)", "5"],
  ["dnskey_ttl_seconds", "DNSKEY TTL (seconds)", "3600"],
  ["max_zone_ttl_seconds", "Max zone TTL (seconds)", "86400"],
  ["publish_safety_hours", "Publish safety (hours)", "1"],
  ["retire_safety_hours", "Retire safety (hours)", "1"],
  ["purge_keys_days", "Purge keys after (days)", "90"],
] as const;
type TimingKnob = (typeof TIMING_KNOBS)[number][0];
const CDS_DIGESTS = ["sha-1", "sha-256", "sha-384"];

function lifetimeLabel(days: number): string {
  return days === 0 ? "unlimited" : `${days}d`;
}

const inputCls =
  "w-full rounded-md border bg-background px-2 py-1.5 text-sm focus:outline-none focus:ring-1 focus:ring-ring";

/**
 * DNSSEC policy management (issue #49). A policy maps 1:1 to a BIND9
 * ``dnssec-policy`` block — algorithm, NSEC3 params, KSK/ZSK lifetimes —
 * and is attached to a zone from the zone's DNSSEC card. The built-in
 * "default" policy is read-only.
 */
export function DNSSECPoliciesPage() {
  const qc = useQueryClient();
  const [editing, setEditing] = useState<DNSSECPolicy | null>(null);
  const [creating, setCreating] = useState(false);
  const [toDelete, setToDelete] = useState<DNSSECPolicy | null>(null);

  const policies = useQuery({
    queryKey: ["dns-dnssec-policies"],
    queryFn: () => dnsApi.listDnssecPolicies(),
  });

  const del = useMutation({
    mutationFn: (id: string) => dnsApi.deleteDnssecPolicy(id),
    onSuccess: () => {
      setToDelete(null);
      qc.invalidateQueries({ queryKey: ["dns-dnssec-policies"] });
    },
  });
  // Closing the confirm also forgets a refusal, so the next one opens clean.
  const closeDelete = () => {
    setToDelete(null);
    del.reset();
  };

  const rows = policies.data ?? [];
  // The policy routes take a superadmin whatever the grants (#1879).
  const gate = permissionGate(usePermissions().isSuperadmin, NEEDS_SUPERADMIN);

  return (
    <div className="flex min-w-0 flex-1 flex-col gap-4 p-4">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h1 className="flex items-center gap-2 text-xl font-semibold">
            <KeyRound className="h-5 w-5 shrink-0" /> DNSSEC Policies
          </h1>
          <p className="mt-1 text-sm text-muted-foreground">
            Reusable BIND9 signing policies (algorithm, NSEC3, KSK/ZSK
            lifetimes).{" "}
            {gate.disabled ? (
              <>
                A zone on <code>default</code> uses BIND&rsquo;s built-in
                policy.
              </>
            ) : (
              <>
                Attach one to a zone from its DNSSEC card; leave a zone on{" "}
                <code>default</code> for BIND&rsquo;s built-in policy.
              </>
            )}
          </p>
        </div>
        <HeaderButton
          variant="primary"
          onClick={() => setCreating(true)}
          {...gate}
        >
          <Plus className="h-4 w-4" /> New policy
        </HeaderButton>
      </div>

      <div className="min-w-0 overflow-x-auto rounded-md border">
        <table className="w-full min-w-[720px] text-sm">
          <thead className="bg-muted/40 text-left text-xs uppercase text-muted-foreground">
            <tr>
              <th className="px-3 py-2">Name</th>
              <th className="px-3 py-2">Algorithm</th>
              <th className="px-3 py-2">NSEC3</th>
              <th className="px-3 py-2">KSK life</th>
              <th className="px-3 py-2">ZSK life</th>
              <th className="px-3 py-2" />
            </tr>
          </thead>
          <tbody>
            {rows.length === 0 ? (
              <tr>
                <td
                  colSpan={6}
                  className="px-3 py-8 text-center text-muted-foreground"
                >
                  {policies.isLoading ? "Loading…" : "No policies."}
                </td>
              </tr>
            ) : (
              rows.map((p) => (
                <tr key={p.id} className="border-t hover:bg-muted/20">
                  <td className="px-3 py-2 font-medium">
                    {p.name}
                    {p.is_builtin && (
                      <span className="ml-2 rounded-full bg-muted px-2 py-0.5 text-[10px] text-muted-foreground">
                        built-in
                      </span>
                    )}
                  </td>
                  <td className="px-3 py-2 font-mono text-xs">{p.algorithm}</td>
                  <td className="px-3 py-2">
                    {p.nsec3 ? `iter ${p.nsec3_iterations}` : "—"}
                  </td>
                  {p.is_builtin ? (
                    // BIND's own default policy signs with one combined key
                    // (CSK) that never rolls; the stored 0 / 90 are never sent
                    // to BIND (#5636).
                    <td
                      colSpan={2}
                      className="px-3 py-2 text-muted-foreground"
                      title="BIND's built-in default policy signs with a single combined signing key (CSK) with an unlimited lifetime: no separate KSK / ZSK, nothing rolls."
                    >
                      CSK, unlimited
                    </td>
                  ) : (
                    <>
                      <td className="px-3 py-2 tabular-nums">
                        {p.key_mode === "csk"
                          ? `CSK ${lifetimeLabel(p.csk_lifetime_days)}`
                          : lifetimeLabel(p.ksk_lifetime_days)}
                      </td>
                      <td className="px-3 py-2 tabular-nums">
                        {p.key_mode === "csk"
                          ? "—"
                          : lifetimeLabel(p.zsk_lifetime_days)}
                      </td>
                    </>
                  )}
                  <td className="px-3 py-2 text-right">
                    {!p.is_builtin && (
                      <span className="inline-flex gap-1">
                        <button
                          type="button"
                          onClick={() => setEditing(p)}
                          className="rounded border p-1 hover:bg-accent"
                          title="Edit"
                          aria-label="Edit"
                          {...gate}
                        >
                          <Pencil className="h-3.5 w-3.5" />
                        </button>
                        <button
                          type="button"
                          onClick={() => setToDelete(p)}
                          className="rounded border border-destructive/40 p-1 text-destructive hover:bg-destructive/10"
                          title="Delete"
                          aria-label="Delete"
                          {...gate}
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </span>
                    )}
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {(creating || editing) && (
        <PolicyModal
          existing={editing}
          onClose={() => {
            setCreating(false);
            setEditing(null);
          }}
        />
      )}

      <ConfirmModal
        open={toDelete !== null}
        tone="destructive"
        title="Delete DNSSEC policy?"
        confirmLabel="Delete"
        loading={del.isPending}
        error={del.error ? formatApiError(del.error, "Delete failed") : null}
        message={
          <>
            Delete <strong>{toDelete?.name}</strong>? Zones using it fall back
            to BIND&rsquo;s built-in <code>default</code> policy on the next
            config sync.
          </>
        }
        onConfirm={() => toDelete && del.mutate(toDelete.id)}
        onClose={closeDelete}
      />
    </div>
  );
}

type PolicyModalProps = {
  existing: DNSSECPolicy | null;
  onClose: () => void;
};

// Edit reads the policy fresh on open and Save sends only what changed (#3365).
export function PolicyModal(props: PolicyModalProps) {
  const fresh = useFreshRow(props.existing ?? undefined, () =>
    dnsApi
      .listDnssecPolicies()
      .then((rows) => rows.find((r) => r.id === props.existing!.id)),
  );
  if (fresh.error)
    return (
      <FreshRowError
        title="Edit DNSSEC policy"
        error={fresh.error}
        onRetry={fresh.retry}
        onClose={props.onClose}
      />
    );
  if (!fresh.ready) return null;
  return <PolicyModalForm {...props} existing={fresh.row ?? null} />;
}

function PolicyModalForm({ existing, onClose }: PolicyModalProps) {
  const qc = useQueryClient();
  const [keyMode, setKeyMode] = useState<"split" | "csk">(
    existing?.key_mode ?? "split",
  );
  const [cskLife, setCskLife] = useState(existing?.csk_lifetime_days ?? 0);
  const [confirmRollover, setConfirmRollover] = useState(false);
  const [timings, setTimings] = useState<Record<TimingKnob, string>>(
    () =>
      Object.fromEntries(
        TIMING_KNOBS.map(([k]) => [k, existing?.[k]?.toString() ?? ""]),
      ) as Record<TimingKnob, string>,
  );
  const [cdnskey, setCdnskey] = useState<"" | "yes" | "no">(
    existing?.cdnskey == null ? "" : existing.cdnskey ? "yes" : "no",
  );
  const [cdsDigests, setCdsDigests] = useState<string[]>(
    existing?.cds_digest_types ?? [],
  );
  const keyModeChanged =
    !!existing && keyMode !== (existing.key_mode ?? "split");
  const [name, setName] = useState(existing?.name ?? "");
  const [description, setDescription] = useState(existing?.description ?? "");
  const [algorithm, setAlgorithm] = useState(
    existing?.algorithm ?? "ecdsap256sha256",
  );
  const [kskLife, setKskLife] = useState(existing?.ksk_lifetime_days ?? 0);
  const [zskLife, setZskLife] = useState(existing?.zsk_lifetime_days ?? 90);
  const [nsec3, setNsec3] = useState(existing?.nsec3 ?? false);
  const [saltLen, setSaltLen] = useState(existing?.nsec3_salt_length ?? 0);
  const [optout, setOptout] = useState(existing?.nsec3_optout ?? false);
  const [error, setError] = useState<string | null>(null);

  const mut = useMutation({
    mutationFn: () => {
      const body: Partial<DNSSECPolicy> = {
        description,
        algorithm,
        ksk_lifetime_days: kskLife,
        zsk_lifetime_days: zskLife,
        key_mode: keyMode,
        csk_lifetime_days: cskLife,
        ...Object.fromEntries(
          TIMING_KNOBS.map(([k]) => [
            k,
            timings[k].trim() === "" ? null : Number(timings[k]),
          ]),
        ),
        cdnskey: cdnskey === "" ? null : cdnskey === "yes",
        cds_digest_types: cdsDigests.length ? cdsDigests : null,
        nsec3,
        nsec3_iterations: 0,
        nsec3_salt_length: saltLen,
        nsec3_optout: optout,
      };
      if (existing) {
        const diff = changedFields(
          {
            description: existing.description ?? "",
            algorithm: existing.algorithm,
            ksk_lifetime_days: existing.ksk_lifetime_days,
            zsk_lifetime_days: existing.zsk_lifetime_days,
            key_mode: existing.key_mode ?? "split",
            csk_lifetime_days: existing.csk_lifetime_days ?? 0,
            ...Object.fromEntries(
              TIMING_KNOBS.map(([k]) => [k, existing[k] ?? null]),
            ),
            cdnskey: existing.cdnskey ?? null,
            cds_digest_types: existing.cds_digest_types ?? null,
            nsec3: existing.nsec3,
            nsec3_iterations: existing.nsec3_iterations ?? 0,
            nsec3_salt_length: existing.nsec3_salt_length,
            nsec3_optout: existing.nsec3_optout,
          },
          { ...body },
        );
        if (Object.keys(diff).length === 0) return Promise.resolve(existing);
        const update: DNSSECPolicyUpdate = { ...diff };
        if (keyModeChanged) update.confirm_rollover = confirmRollover;
        return dnsApi.updateDnssecPolicy(existing.id, update);
      }
      return dnsApi.createDnssecPolicy({ ...body, name });
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["dns-dnssec-policies"] });
      onClose();
    },
    onError: (e: unknown) => {
      setError(formatApiError(e, "Save failed"));
    },
  });

  return (
    <Modal
      title={existing ? "Edit DNSSEC policy" : "New DNSSEC policy"}
      onClose={onClose}
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          mut.mutate();
        }}
        className="space-y-3"
      >
        {!existing && (
          <label className="block text-xs font-medium text-muted-foreground">
            Name
            <input
              className={cn(inputCls, "mt-1")}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. nsec3-ecdsa"
              required
            />
          </label>
        )}
        <label className="block text-xs font-medium text-muted-foreground">
          Description
          <input
            className={cn(inputCls, "mt-1")}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />
        </label>
        <label className="block text-xs font-medium text-muted-foreground">
          Algorithm
          <select
            className={cn(inputCls, "mt-1")}
            value={algorithm}
            onChange={(e) => setAlgorithm(e.target.value)}
          >
            {ALGORITHMS.map((a) => (
              <option key={a} value={a}>
                {a}
              </option>
            ))}
          </select>
        </label>
        <label className="block text-xs font-medium text-muted-foreground">
          Keys
          <select
            className={cn(inputCls, "mt-1")}
            value={keyMode}
            onChange={(e) => setKeyMode(e.target.value as "split" | "csk")}
          >
            <option value="split">Split: a KSK and a ZSK</option>
            <option value="csk">CSK: one combined key</option>
          </select>
        </label>
        {keyModeChanged && (
          <div className="rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-xs">
            <p>
              Switching between split keys and a CSK rolls the signing keys of
              every signed zone that uses this policy. BIND publishes the new
              key and retires the old ones, and the parent zone&rsquo;s DS
              record has to follow the new key.
            </p>
            <label className="mt-2 flex items-center gap-2">
              <input
                type="checkbox"
                checked={confirmRollover}
                onChange={(e) => setConfirmRollover(e.target.checked)}
              />
              I understand; roll the keys of the zones using this policy
            </label>
          </div>
        )}
        {keyMode === "csk" ? (
          <label className="block text-xs font-medium text-muted-foreground">
            CSK lifetime (days, 0 = unlimited)
            <input
              type="number"
              min={0}
              className={cn(inputCls, "mt-1")}
              value={cskLife}
              onChange={(e) => setCskLife(Number(e.target.value))}
            />
          </label>
        ) : (
          <div className="grid grid-cols-2 gap-3">
            <label className="block text-xs font-medium text-muted-foreground">
              KSK lifetime (days, 0 = unlimited)
              <input
                type="number"
                min={0}
                className={cn(inputCls, "mt-1")}
                value={kskLife}
                onChange={(e) => setKskLife(Number(e.target.value))}
              />
            </label>
            <label className="block text-xs font-medium text-muted-foreground">
              ZSK lifetime (days, 0 = unlimited)
              <input
                type="number"
                min={0}
                className={cn(inputCls, "mt-1")}
                value={zskLife}
                onChange={(e) => setZskLife(Number(e.target.value))}
              />
            </label>
          </div>
        )}
        {(existing?.timing_warnings?.length ?? 0) > 0 && (
          <div className="rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-xs">
            <p>
              BIND would refuse this policy&rsquo;s stored timings, so the
              agents ship it without them and BIND signs with its own defaults.
              Fix or clear them:
            </p>
            <ul className="mt-1 list-disc pl-4">
              {existing?.timing_warnings?.map((w) => (
                <li key={w}>{w}</li>
              ))}
            </ul>
          </div>
        )}
        <details className="rounded-md border p-2">
          <summary className="cursor-pointer text-xs font-medium text-muted-foreground">
            Signature timing and CDS / CDNSKEY (optional)
          </summary>
          <p className="mt-2 text-[11px] text-muted-foreground">
            Leave a field empty to keep BIND&rsquo;s default (shown as the
            placeholder). BIND refuses a refresh that is not under 90% of the
            signature validity, and a key that expires before a rollover of it
            can finish; the server checks both and says which.
          </p>
          <div className="mt-2 grid grid-cols-2 gap-3">
            {TIMING_KNOBS.map(([k, label, def]) => (
              <label
                key={k}
                className="block text-xs font-medium text-muted-foreground"
              >
                {label}
                <input
                  type="number"
                  min={0}
                  className={cn(inputCls, "mt-1")}
                  value={timings[k]}
                  placeholder={def}
                  onChange={(e) =>
                    setTimings({ ...timings, [k]: e.target.value })
                  }
                />
              </label>
            ))}
          </div>
          <div className="mt-3 grid grid-cols-2 gap-3">
            <label className="block text-xs font-medium text-muted-foreground">
              Publish CDNSKEY (BIND 9.20+)
              <select
                className={cn(inputCls, "mt-1")}
                value={cdnskey}
                onChange={(e) =>
                  setCdnskey(e.target.value as "" | "yes" | "no")
                }
              >
                <option value="">BIND default</option>
                <option value="yes">Yes</option>
                <option value="no">No</option>
              </select>
            </label>
            <fieldset className="text-xs font-medium text-muted-foreground">
              <legend>CDS digest types (BIND 9.20+)</legend>
              <div className="mt-1 flex gap-3 text-sm font-normal text-foreground">
                {CDS_DIGESTS.map((d) => (
                  <label key={d} className="flex items-center gap-1">
                    <input
                      type="checkbox"
                      checked={cdsDigests.includes(d)}
                      onChange={(e) =>
                        setCdsDigests(
                          e.target.checked
                            ? [...cdsDigests, d]
                            : cdsDigests.filter((x) => x !== d),
                        )
                      }
                    />
                    {d}
                  </label>
                ))}
              </div>
            </fieldset>
          </div>
        </details>
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={nsec3}
            onChange={(e) => setNsec3(e.target.checked)}
          />
          NSEC3 (instead of NSEC)
        </label>
        {nsec3 && (
          <div className="grid grid-cols-3 gap-3 pl-6">
            <label className="block text-xs font-medium text-muted-foreground">
              Iterations
              <input
                type="number"
                className={cn(inputCls, "mt-1")}
                value={0}
                readOnly
                disabled
                aria-label="Iterations"
                title="BIND 9.20 only accepts 0 (RFC 9276)"
              />
            </label>
            <label className="block text-xs font-medium text-muted-foreground">
              Salt length
              <input
                type="number"
                min={0}
                max={255}
                className={cn(inputCls, "mt-1")}
                value={saltLen}
                onChange={(e) => setSaltLen(Number(e.target.value))}
              />
            </label>
            <label className="flex items-end gap-2 text-sm">
              <input
                type="checkbox"
                checked={optout}
                onChange={(e) => setOptout(e.target.checked)}
              />
              Opt-out
            </label>
          </div>
        )}
        {nsec3 && (
          <p className="text-[11px] text-muted-foreground">
            Iterations are fixed at 0: BIND 9.20 refuses any other value (RFC
            9276), and a refused policy stops the whole server group&rsquo;s
            config from applying.
          </p>
        )}
        {error && (
          <FormError className="text-xs text-destructive">{error}</FormError>
        )}
        <div className="flex justify-end gap-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={mut.isPending}
            className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            {mut.isPending ? "Saving…" : "Save"}
          </button>
        </div>
      </form>
    </Modal>
  );
}
