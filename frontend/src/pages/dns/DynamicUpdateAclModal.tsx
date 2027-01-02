import { useMemo, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { AlertTriangle, Plus, ShieldAlert, Trash2 } from "lucide-react";
import { Modal } from "@/components/ui/modal";
import { HeaderButton } from "@/components/ui/header-button";
import {
  dnsApi,
  formatApiError,
  type UpdateAclEntryInput,
  type ZoneUpdateAcl,
} from "@/lib/api";
import { FreshRowError } from "@/components/FreshRowError";
import { useFreshRow } from "@/hooks/useFreshRow";
import { FormError } from "@/components/ui/form-error";

/**
 * Dynamic-update (RFC 2136) ACL editor for a single zone (issue #641).
 *
 * Lets an operator authorize third-party DDNS writers (an AD DC, a DHCP
 * server) to the zone by TSIG key or source IP/CIDR — a full ordered
 * replace. The controls render only what the zone's DNS backend can
 * express (from the group's driver capabilities): a cloud-driver group
 * greys the whole thing out, and BIND9-P1 hides the not-yet-supported
 * name-scoping / per-type / deny controls.
 *
 * Secrets never appear here — TSIG entries reference a key by id/name; the
 * key material stays server-side.
 */

// ``_types_text`` holds the raw record-types input so an in-progress comma /
// space isn't stripped on every keystroke (the parsed array drives logic + save).
type Row = UpdateAclEntryInput & { _key: number; _types_text?: string };

// BIND update-policy ruletypes that take a name argument. The self family
// (self, selfsub, selfwild) matches on the signing key alone: no name is sent.
const NAMED_SCOPES = ["subdomain", "name", "wildcard"];

type AclModalProps = {
  groupId: string;
  zoneId: string;
  zoneName: string;
  onClose: () => void;
};

const takesName = (scope: string | null | undefined) =>
  !!scope && NAMED_SCOPES.includes(scope);

// The canonical wire form of one entry, so the saved ACL and the edited rows
// compare equal regardless of which side produced them. It holds only what the
// row shows (#6768): an address has no deny, scope or types, and a scope that
// takes no name has no name, whatever was chosen before the row was changed.
function wireEntry(r: UpdateAclEntryInput): UpdateAclEntryInput {
  return {
    match_kind: r.match_kind,
    action: r.match_kind === "tsig_key" ? (r.action ?? "grant") : "grant",
    ip_cidr: r.match_kind === "ip" ? (r.ip_cidr ?? null) : null,
    tsig_key_id: r.match_kind === "tsig_key" ? (r.tsig_key_id ?? null) : null,
    name_scope: r.match_kind === "tsig_key" ? r.name_scope || null : null,
    name_pattern:
      r.match_kind === "tsig_key" && takesName(r.name_scope)
        ? r.name_pattern || null
        : null,
    record_types:
      r.match_kind === "tsig_key" && r.record_types && r.record_types.length
        ? r.record_types
        : null,
  };
}

const WINDOWS_MODES: Record<string, string> = {
  none: "None: every dynamic update is refused",
  secure: "Secure: the computers of the domain register here",
  nonsecure_and_secure: "Nonsecure and secure: any client may send updates",
};

// What the box shows: on a Windows zone what the servers have (#7389), and the
// stored flag where none of them could be read.
function shownEnabled(acl: ZoneUpdateAcl): boolean {
  const modes = (acl.windows_servers ?? []).flatMap((s) => s.mode ?? []);
  return modes.length
    ? modes.some((m) => m !== "none")
    : acl.dynamic_update_enabled;
}

// The ACL is read fresh on open (#3379): the save replaces the whole set, so
// seeding from a cached read would delete an entry added elsewhere since.
export function DynamicUpdateAclModal(props: AclModalProps) {
  // The ACL is always "present", so the placeholder only switches the hook
  // into edit mode; the loaded value is what the form uses.
  const fresh = useFreshRow<ZoneUpdateAcl>({} as ZoneUpdateAcl, () =>
    dnsApi.getZoneUpdateAcl(props.groupId, props.zoneId),
  );
  if (fresh.error)
    return (
      <FreshRowError
        title={`Dynamic updates · ${props.zoneName.replace(/\.$/, "")}`}
        error={fresh.error}
        onRetry={fresh.retry}
        onClose={props.onClose}
      />
    );
  if (!fresh.ready || !fresh.row) return null;
  return <DynamicUpdateAclForm {...props} acl={fresh.row} />;
}

function DynamicUpdateAclForm({
  groupId,
  zoneId,
  zoneName,
  onClose,
  acl,
}: AclModalProps & { acl: ZoneUpdateAcl }) {
  const qc = useQueryClient();
  const rowKey = useRef(0);
  const nextKey = () => (rowKey.current += 1);

  const [enabled, setEnabled] = useState(() => shownEnabled(acl));
  const seedRows = (from: ZoneUpdateAcl): Row[] =>
    from.entries.map((e) => ({
      _key: nextKey(),
      match_kind: e.match_kind,
      action: e.action,
      ip_cidr: e.ip_cidr,
      tsig_key_id: e.tsig_key_id,
      name_scope: e.name_scope,
      name_pattern: e.name_pattern,
      record_types: e.record_types,
    }));
  const [rows, setRows] = useState<Row[]>(() => seedRows(acl));
  // What the server holds as far as this dialog knows: the fresh read, then
  // the last saved response (the dialog stays open after a save). Its
  // ``version`` goes back with the save, so a stale one answers 409 (#3381).
  const [stored, setStored] = useState(acl);
  const [conflict, setConflict] = useState(false);

  const keysQuery = useQuery({
    queryKey: ["dns-tsig-keys", groupId],
    queryFn: () => dnsApi.listTSIGKeys(groupId),
  });

  const windows = acl.driver_names.includes("windows_dns");
  const switched = enabled !== shownEnabled(stored);

  const caps = acl.caps;
  const supported = caps?.supported ?? false;
  const fineGrained = caps?.supports_name_scoping ?? false;
  const hasIpEntry = rows.some((r) => r.match_kind === "ip");
  const needsName = (r: Row) => takesName(r.name_scope);
  const rowIsFine = (r: Row) => {
    const sent = wireEntry(r);
    return (
      sent.action === "deny" || !!sent.name_scope || !!sent.record_types?.length
    );
  };
  // update-policy (any fine-grained row) is TSIG-only; mixing it with an IP
  // row is unsatisfiable — the backend 422s it, so block Save + warn.
  const mixingConflict = rows.some(rowIsFine) && hasIpEntry;
  // Every row must be complete before Save: an IP row needs a CIDR, a TSIG
  // row needs a key (and a name pattern when its scope takes one).
  const rowsComplete = rows.every((r) =>
    r.match_kind === "ip"
      ? !!(r.ip_cidr && r.ip_cidr.trim())
      : !!r.tsig_key_id &&
        (!needsName(r) || !!(r.name_pattern && r.name_pattern.trim())),
  );

  const saveMut = useMutation({
    mutationFn: async () => {
      const entries = rows.map(wireEntry);
      const unchanged =
        !switched &&
        JSON.stringify(entries) ===
          JSON.stringify(stored.entries.map(wireEntry));
      // Nothing changed against the fresh read: send nothing (#3379).
      if (unchanged) return null;
      // The flag goes only when it changed: the server reads an absent flag as
      // "leave as is", so editing the entries cannot undo a toggle made
      // elsewhere since this dialog opened. The entries are a whole-set
      // replace, so they always go.
      return dnsApi.replaceZoneUpdateAcl(groupId, zoneId, {
        expected_version: stored.version,
        ...(switched ? { dynamic_update_enabled: enabled } : {}),
        // Only a box the operator moved writes a Windows server's setting.
        ...(switched && windows
          ? { windows_updates: enabled ? "allow" : "refuse_all" }
          : {}),
        entries,
      });
    },
    onMutate: () => setConflict(false),
    onError: (err) => {
      if ((err as { response?: { status?: number } })?.response?.status === 409)
        setConflict(true);
    },
    onSuccess: (data) => {
      if (!data) {
        onClose();
        return;
      }
      setStored(data);
      setEnabled(shownEnabled(data));
      qc.setQueryData(["dns-zone-update-acl", groupId, zoneId], data);
      qc.invalidateQueries({ queryKey: ["dns-zones"] });
      qc.invalidateQueries({ queryKey: ["dns-records", zoneId] });
    },
  });

  // Reload after a 409: re-read the ACL and re-seed the editor from it.
  const reload = async () => {
    let fresh: ZoneUpdateAcl;
    try {
      fresh = await dnsApi.getZoneUpdateAcl(groupId, zoneId);
    } catch {
      return; // the conflict banner stays; Reload can be pressed again
    }
    saveMut.reset();
    setConflict(false);
    setStored(fresh);
    setEnabled(shownEnabled(fresh));
    setRows(seedRows(fresh));
    qc.setQueryData(["dns-zone-update-acl", groupId, zoneId], fresh);
  };

  const savedWarnings = saveMut.data?.warnings ?? stored.warnings ?? [];

  const addRow = () =>
    setRows((rs) => [
      ...rs,
      {
        _key: nextKey(),
        match_kind: caps?.supports_tsig_acl ? "tsig_key" : "ip",
        action: "grant",
        ip_cidr: "",
        tsig_key_id: null,
      },
    ]);

  const updateRow = (key: number, patch: Partial<Row>) =>
    setRows((rs) => rs.map((r) => (r._key === key ? { ...r, ...patch } : r)));

  const removeRow = (key: number) =>
    setRows((rs) => rs.filter((r) => r._key !== key));

  const displayName = zoneName.replace(/\.$/, "");
  const tsigKeys = useMemo(() => keysQuery.data ?? [], [keysQuery.data]);

  return (
    <Modal title={`Dynamic updates · ${displayName}`} onClose={onClose} wide>
      <div className="space-y-4 text-sm">
        {acl && (
          <>
            <p className="text-xs text-muted-foreground">
              Authorize external RFC 2136 dynamic-update writers to this zone —
              by TSIG key or source IP/CIDR. This is on top of SpatiumDDI's own
              internal writes. Driver:{" "}
              <span className="font-mono">{acl.driver_names.join(", ")}</span>
            </p>

            {!supported && (
              <div className="rounded border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-700 dark:text-amber-300">
                This zone's DNS backend has no RFC 2136 dynamic-update surface,
                so this feature is unavailable. (Cloud-hosted DNS providers
                can't express update ACLs.)
              </div>
            )}

            <label className="flex items-center gap-2">
              <input
                type="checkbox"
                checked={enabled}
                disabled={!supported || saveMut.isPending}
                onChange={(e) => setEnabled(e.target.checked)}
              />
              <span>Accept dynamic updates on this zone</span>
            </label>

            {(stored.windows_servers ?? []).length > 0 && (
              <ul className="space-y-0.5 text-xs text-muted-foreground">
                {stored.windows_servers?.map((s) => (
                  <li key={s.server_name}>
                    <span className="font-mono">{s.server_name}</span>:{" "}
                    {s.mode ? WINDOWS_MODES[s.mode] : (s.error ?? "unknown")}
                  </li>
                ))}
              </ul>
            )}

            {windows && switched && !enabled && (
              <div
                role="alert"
                className="rounded border border-destructive/50 bg-destructive/10 p-2 text-xs text-destructive"
              >
                Saving sets this zone to None on Windows DNS: computers and
                domain controllers of the domain can no longer register their
                names in this zone.
              </div>
            )}

            {supported && (
              <>
                <div className="flex items-center justify-between">
                  <div className="text-xs font-medium text-muted-foreground">
                    Authorized writers (first match wins)
                  </div>
                  <HeaderButton icon={Plus} onClick={addRow}>
                    Add entry
                  </HeaderButton>
                </div>

                {rows.length === 0 && (
                  <p className="text-xs text-muted-foreground italic">
                    {windows
                      ? "No entries. Windows DNS keeps one setting for the whole zone, shown above."
                      : "No entries — only SpatiumDDI's internal loopback writer is authorized."}
                  </p>
                )}

                <div className="space-y-2">
                  {rows.map((r) => (
                    <div
                      key={r._key}
                      className="flex flex-wrap items-center gap-2 rounded border p-2"
                    >
                      <select
                        className="rounded border bg-background px-2 py-1 text-xs"
                        value={r.match_kind}
                        disabled={saveMut.isPending}
                        onChange={(e) =>
                          updateRow(r._key, {
                            match_kind: e.target.value as "ip" | "tsig_key",
                          })
                        }
                      >
                        {caps?.supports_tsig_acl && (
                          <option value="tsig_key">TSIG key</option>
                        )}
                        {caps?.supports_ip_acl && (
                          <option value="ip">Source IP/CIDR</option>
                        )}
                      </select>

                      {r.match_kind === "tsig_key" ? (
                        <select
                          className="min-w-40 flex-1 rounded border bg-background px-2 py-1 text-xs"
                          value={r.tsig_key_id ?? ""}
                          disabled={saveMut.isPending}
                          onChange={(e) =>
                            updateRow(r._key, {
                              tsig_key_id: e.target.value || null,
                            })
                          }
                        >
                          <option value="">— pick a TSIG key —</option>
                          {tsigKeys.map((k) => (
                            <option key={k.id} value={k.id}>
                              {k.name} ({k.algorithm})
                            </option>
                          ))}
                        </select>
                      ) : (
                        <input
                          className="min-w-40 flex-1 rounded border bg-background px-2 py-1 font-mono text-xs"
                          placeholder="10.0.0.0/24 or 10.0.0.5"
                          value={r.ip_cidr ?? ""}
                          disabled={saveMut.isPending}
                          onChange={(e) =>
                            updateRow(r._key, { ip_cidr: e.target.value })
                          }
                        />
                      )}

                      {fineGrained && r.match_kind === "tsig_key" && (
                        <>
                          <select
                            className="rounded border bg-background px-2 py-1 text-xs"
                            value={r.action ?? "grant"}
                            disabled={saveMut.isPending}
                            title="grant or (BIND update-policy only) deny"
                            onChange={(e) =>
                              updateRow(r._key, {
                                action: e.target.value as "grant" | "deny",
                              })
                            }
                          >
                            <option value="grant">grant</option>
                            <option value="deny">deny</option>
                          </select>
                          <select
                            className="rounded border bg-background px-2 py-1 text-xs"
                            value={r.name_scope ?? ""}
                            disabled={saveMut.isPending}
                            title="Name scope (BIND update-policy ruletype)"
                            onChange={(e) =>
                              updateRow(r._key, {
                                name_scope: e.target.value || null,
                              })
                            }
                          >
                            <option value="">any name</option>
                            <option value="zonesub">whole zone</option>
                            <option value="subdomain">subdomain of…</option>
                            <option value="name">exact name…</option>
                            <option value="wildcard">wildcard…</option>
                            <option value="self">self (own name only)</option>
                            <option value="selfsub">
                              self + below (own name and everything under it)
                            </option>
                            <option value="selfwild">
                              below self (everything under own name)
                            </option>
                          </select>
                          {needsName(r) && (
                            <input
                              className="min-w-32 flex-1 rounded border bg-background px-2 py-1 font-mono text-xs"
                              placeholder="wks.example.com."
                              value={r.name_pattern ?? ""}
                              disabled={saveMut.isPending}
                              onChange={(e) =>
                                updateRow(r._key, {
                                  name_pattern: e.target.value,
                                })
                              }
                            />
                          )}
                          <input
                            className="min-w-24 rounded border bg-background px-2 py-1 font-mono text-xs"
                            placeholder="types (A, PTR…)"
                            title="Restrict to these record types (comma-separated); empty = all"
                            value={
                              r._types_text ?? (r.record_types ?? []).join(", ")
                            }
                            disabled={saveMut.isPending}
                            onChange={(e) =>
                              updateRow(r._key, {
                                _types_text: e.target.value,
                                record_types: e.target.value
                                  .split(",")
                                  .map((t) => t.trim().toUpperCase())
                                  .filter(Boolean),
                              })
                            }
                          />
                        </>
                      )}

                      <button
                        type="button"
                        className="rounded p-1 text-muted-foreground hover:text-destructive"
                        title="Remove"
                        disabled={saveMut.isPending}
                        onClick={() => removeRow(r._key)}
                      >
                        <Trash2 className="h-4 w-4" />
                      </button>
                    </div>
                  ))}
                </div>

                {hasIpEntry && (
                  <div className="flex items-start gap-2 rounded border border-amber-500/40 bg-amber-500/10 p-2 text-xs text-amber-700 dark:text-amber-300">
                    <ShieldAlert className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                    <span>
                      IP-based authorization is UDP-spoofable. For any writer
                      outside a trusted segment, prefer a TSIG key.
                    </span>
                  </div>
                )}

                {mixingConflict && (
                  <div className="flex items-start gap-2 rounded border border-destructive/50 bg-destructive/10 p-2 text-xs text-destructive">
                    <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
                    <span>
                      A name-scoped / per-type / deny grant renders as BIND{" "}
                      <span className="font-mono">update-policy</span>, which
                      matches TSIG identity only — it can't be combined with an
                      IP entry. Remove the IP row(s) or the fine-grained fields.
                    </span>
                  </div>
                )}
              </>
            )}

            {savedWarnings.length > 0 && (
              <div
                role="status"
                className="space-y-1 rounded border border-amber-500/40 bg-amber-500/10 p-2 text-xs text-amber-700 dark:text-amber-300"
              >
                {savedWarnings.map((w, i) => (
                  <div key={i} className="flex items-start gap-1.5">
                    <AlertTriangle className="mt-0.5 h-3 w-3 shrink-0" />
                    <span>{w}</span>
                  </div>
                ))}
              </div>
            )}

            {conflict && (
              <div
                role="alert"
                className="flex items-center justify-between gap-2 rounded border border-amber-500/40 bg-amber-500/10 p-2 text-xs text-amber-700 dark:text-amber-300"
              >
                <span>
                  Someone changed this ACL since you opened it. Reload to see
                  the current entries; your edits here will be discarded.
                </span>
                <button
                  type="button"
                  className="shrink-0 rounded-md border px-2 py-1"
                  onClick={reload}
                >
                  Reload
                </button>
              </div>
            )}

            {saveMut.error && !conflict && (
              <FormError className="text-xs text-destructive">
                {formatApiError(saveMut.error, "Could not save the ACL")}
              </FormError>
            )}

            <div className="flex items-center justify-end gap-2 pt-2">
              <button
                type="button"
                className="rounded-md border px-3 py-1.5 text-sm"
                onClick={onClose}
                disabled={saveMut.isPending}
              >
                Close
              </button>
              <button
                type="button"
                className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground disabled:opacity-50"
                disabled={
                  !supported ||
                  saveMut.isPending ||
                  !rowsComplete ||
                  mixingConflict
                }
                title={
                  mixingConflict
                    ? "Can't mix IP entries with name-scoped / per-type / deny grants."
                    : !rowsComplete
                      ? "Every entry needs a source IP/CIDR, or a TSIG key (and a name where the scope requires one)."
                      : undefined
                }
                onClick={() => saveMut.mutate()}
              >
                {saveMut.isPending ? "Saving…" : "Save ACL"}
              </button>
            </div>
          </>
        )}
      </div>
    </Modal>
  );
}
