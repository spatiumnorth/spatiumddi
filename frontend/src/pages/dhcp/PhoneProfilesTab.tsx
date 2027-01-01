import { useEffect, useMemo, useState } from "react";
import { ListEmpty } from "@/components/ui/list-read-error";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Pencil, Phone, Plus, Sparkles, Trash2 } from "lucide-react";

import {
  dhcpApi,
  formatApiError,
  ipamApi,
  type PhoneOption,
  type PhoneProfile,
  type PhoneProfileCreate,
  type VoIPVendor,
} from "@/lib/api";
import {
  Modal,
  Field,
  Btns,
  inputCls,
  errMsg,
  DeleteConfirmModal,
} from "./_shared";
import { permissionGate, usePermissions } from "@/hooks/usePermissions";
import { FreshRowError } from "@/components/FreshRowError";
import { changedFields, useFreshRow } from "@/hooks/useFreshRow";
import { mergeList, mergeStringList } from "./dhcpOptionKeys";
import { FormError } from "@/components/ui/form-error";
import { UngroupedServerNote } from "./UngroupedServerNote";
import { VendorPresetPicker } from "./VendorPresetPicker";

const PROFILE_KEY_BASE = "dhcp-phone-profiles";

/**
 * Phone Profiles tab — VoIP DHCP option recipes for a server group
 * (issue #112 phase 1). Mirrors the PXE Profiles surface but flatter:
 * one vendor-class-id prefix match + a curated option set, attached
 * to scopes via a M:N join. Operators seed the curated 9-vendor
 * starter pack and tweak from there, or roll their own from scratch.
 */
export function PhoneProfilesTab({ groupId }: { groupId: string }) {
  // #1339, #1861 — writes take write, deletes delete, on ``dhcp_scope``.
  const perms = usePermissions();
  const writeGate = permissionGate(
    perms.can("write", "dhcp_scope"),
    "Requires write permission on DHCP scopes",
  );
  const deleteGate = permissionGate(
    perms.can("delete", "dhcp_scope"),
    "Requires delete permission on DHCP scopes",
  );
  const qc = useQueryClient();
  const [showCreate, setShowCreate] = useState(false);
  const [edit, setEdit] = useState<PhoneProfile | null>(null);
  const [del, setDel] = useState<PhoneProfile | null>(null);

  const {
    data: profiles = [],
    isFetching,
    error: profilesError,
  } = useQuery({
    queryKey: [PROFILE_KEY_BASE, groupId],
    queryFn: () => dhcpApi.listPhoneProfiles(groupId),
    enabled: !!groupId,
  });

  const seedMut = useMutation({
    mutationFn: () => dhcpApi.seedPhoneProfileStarterPack(groupId),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: [PROFILE_KEY_BASE, groupId] });
    },
  });

  const delMut = useMutation({
    mutationFn: (id: string) => dhcpApi.deletePhoneProfile(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: [PROFILE_KEY_BASE, groupId] });
      setDel(null);
    },
  });

  if (!groupId) {
    return <UngroupedServerNote what="Phone profiles" />;
  }

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-2">
        <p className="text-xs text-muted-foreground">
          {profiles.length} phone profile{profiles.length === 1 ? "" : "s"} on
          this group.
          {isFetching && (
            <span className="ml-2 italic text-muted-foreground/70">
              refreshing…
            </span>
          )}
        </p>
        <div className="flex items-center gap-2">
          {profiles.length === 0 && (
            <button
              type="button"
              onClick={() => seedMut.mutate()}
              disabled={seedMut.isPending}
              title="Create disabled starter profiles for the 9 curated VoIP vendors. You'll need to fill in your provisioning server values before enabling each."
              className="inline-flex items-center gap-1 rounded-md border px-2.5 py-1.5 text-xs hover:bg-accent disabled:opacity-50"
              {...writeGate}
            >
              <Sparkles className="h-3 w-3" />
              {seedMut.isPending ? "Seeding…" : "Seed starter pack"}
            </button>
          )}
          <button
            type="button"
            onClick={() => setShowCreate(true)}
            className="inline-flex items-center gap-1 rounded-md bg-primary px-3 py-1.5 text-xs text-primary-foreground hover:bg-primary/90 disabled:cursor-not-allowed disabled:opacity-50"
            {...writeGate}
          >
            <Plus className="h-3 w-3" /> New Phone Profile
          </button>
        </div>
      </div>
      <div className="rounded-lg border">
        {profiles.length === 0 ? (
          <div className="p-8 text-center text-sm text-muted-foreground">
            <Phone className="mx-auto mb-2 h-8 w-8 text-muted-foreground/30" />
            <ListEmpty error={profilesError} what="the phone profiles">
              No phone profiles defined. Use{" "}
              <span className="font-medium">Seed starter pack</span> for the
              curated 9 vendors, or roll your own.
            </ListEmpty>
          </div>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[640px] text-sm">
              <thead>
                <tr className="border-b bg-muted/30 text-xs">
                  <th className="px-3 py-2 text-left font-medium">Profile</th>
                  <th className="px-3 py-2 text-left font-medium">Vendor</th>
                  <th className="px-3 py-2 text-left font-medium">Match</th>
                  <th className="px-3 py-2 text-left font-medium">Options</th>
                  <th className="px-3 py-2 text-left font-medium">Scopes</th>
                  <th className="px-3 py-2 text-left font-medium">State</th>
                  <th className="px-3 py-2"></th>
                </tr>
              </thead>
              <tbody>
                {profiles.map((p) => (
                  <tr key={p.id} className="border-b last:border-0">
                    <td className="px-3 py-2 font-medium">{p.name}</td>
                    <td className="px-3 py-2 text-muted-foreground">
                      {p.vendor ?? "—"}
                    </td>
                    <td
                      className="px-3 py-2 font-mono text-xs text-muted-foreground"
                      title={
                        p.vendor_class_match ??
                        "Every client of the attached scopes"
                      }
                    >
                      {p.vendor_class_match ? (
                        <span className="rounded bg-muted px-1.5 py-0.5">
                          {`option-60 ~ "${p.vendor_class_match}"`}
                        </span>
                      ) : (
                        <span className="text-muted-foreground/60">
                          (always)
                        </span>
                      )}
                    </td>
                    <td className="px-3 py-2 text-xs text-muted-foreground">
                      {p.option_set.length}
                    </td>
                    <td className="px-3 py-2 text-xs text-muted-foreground">
                      {p.scope_ids.length}
                    </td>
                    <td className="px-3 py-2">
                      {p.enabled ? (
                        <span className="inline-flex rounded bg-emerald-500/10 px-1.5 py-0.5 text-[11px] text-emerald-700 dark:text-emerald-400">
                          enabled
                        </span>
                      ) : (
                        <span className="inline-flex rounded bg-muted px-1.5 py-0.5 text-[11px] text-muted-foreground">
                          disabled
                        </span>
                      )}
                    </td>
                    <td className="px-3 py-2 text-right">
                      <button
                        onClick={() => setEdit(p)}
                        className="rounded p-1 text-muted-foreground hover:text-foreground disabled:cursor-not-allowed disabled:opacity-50"
                        title="Edit profile"
                        aria-label="Edit profile"
                        {...writeGate}
                      >
                        <Pencil className="h-3.5 w-3.5" />
                      </button>
                      <button
                        onClick={() => setDel(p)}
                        className="rounded p-1 text-muted-foreground hover:text-destructive disabled:cursor-not-allowed disabled:opacity-50"
                        title="Delete profile"
                        aria-label="Delete profile"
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
        )}
      </div>

      {showCreate && (
        <PhoneProfileEditorModal
          groupId={groupId}
          onClose={() => setShowCreate(false)}
        />
      )}
      {edit && (
        <PhoneProfileEditorModal
          groupId={groupId}
          profile={edit}
          onClose={() => setEdit(null)}
        />
      )}
      {del && (
        <DeleteConfirmModal
          title="Delete Phone Profile"
          description={`Delete profile "${del.name}"? Any client matching its vendor-class fence will stop receiving its option set on the next bundle push.`}
          onConfirm={() => delMut.mutate(del.id)}
          onClose={() => {
            delMut.reset();
            setDel(null);
          }}
          isPending={delMut.isPending}
          error={
            delMut.isError
              ? formatApiError(delMut.error, "Delete failed")
              : null
          }
        />
      )}
    </div>
  );
}

// ── Editor modal ───────────────────────────────────────────────────────────

type PhoneProfileEditorProps = {
  groupId: string;
  profile?: PhoneProfile;
  onClose: () => void;
};

// Edit reads the profile (scope set included) fresh on open and Save sends
// only what changed (#3379): the clicked row comes from a list loaded earlier.
export function PhoneProfileEditorModal(props: PhoneProfileEditorProps) {
  const fresh = useFreshRow(props.profile, () =>
    dhcpApi
      .listPhoneProfiles(props.groupId)
      .then((rows) => rows.find((p) => p.id === props.profile!.id)),
  );
  if (fresh.error)
    return (
      <FreshRowError
        title="Edit Phone Profile"
        error={fresh.error}
        onRetry={fresh.retry}
        onClose={props.onClose}
      />
    );
  if (!fresh.ready) return null;
  return <PhoneProfileEditorForm {...props} profile={fresh.row} />;
}

function PhoneProfileEditorForm({
  groupId,
  profile,
  onClose,
}: PhoneProfileEditorProps) {
  const qc = useQueryClient();
  const isEdit = !!profile;

  const { data: vendors = [] } = useQuery({
    queryKey: ["dhcp-voip-vendors"],
    queryFn: () => dhcpApi.listVoipVendors(),
    staleTime: 5 * 60 * 1000,
  });
  // Group's scopes — populates the M:N attachment picker.
  const { data: groupScopes = [], error: groupScopesError } = useQuery({
    queryKey: ["dhcp-scopes-group", groupId],
    queryFn: () => dhcpApi.listScopesByGroup(groupId),
    enabled: !!groupId,
  });
  // Subnet CIDR lookup so the picker shows "10.0.20.0/24 — voice-vlan-20"
  // instead of opaque scope names.
  const { data: subnets = [] } = useQuery({
    queryKey: ["subnets"],
    queryFn: () => ipamApi.listSubnets(),
  });
  const subnetById = useMemo(
    () => new Map(subnets.map((s) => [s.id, s])),
    [subnets],
  );

  const [name, setName] = useState(profile?.name ?? "");
  const [description, setDescription] = useState(profile?.description ?? "");
  const [enabled, setEnabled] = useState(profile?.enabled ?? true);
  const [vendor, setVendor] = useState(profile?.vendor ?? "");
  const [vendorClassMatch, setVendorClassMatch] = useState(
    profile?.vendor_class_match ?? "",
  );
  const [optionSet, setOptionSet] = useState<PhoneOption[]>(
    profile?.option_set ?? [],
  );
  const [scopeIds, setScopeIds] = useState<string[]>(profile?.scope_ids ?? []);
  const [error, setError] = useState<string | null>(null);
  // #6430: who filled the fields, as long as nobody has edited them since. A
  // value a preset or a curated vendor filled follows the next one; a value
  // the operator typed (or the profile already had) stays.
  const [matchFrom, setMatchFrom] = useState<"preset" | "vendor" | null>(null);
  const [vendorFromPreset, setVendorFromPreset] = useState(false);
  // The last preset taken in this dialog, to say when the match is not its own.
  const [preset, setPreset] = useState<{
    vendor: string;
    vendorClassMatch: string | null;
  } | null>(null);

  // When the operator picks a vendor from the curated catalog, pre-fill
  // the vendor-class-match + option_set if they're empty (don't clobber
  // operator edits silently). A match an earlier curated vendor filled follows
  // the new one; a preset's stays with the preset's option 43 (#6430).
  function applyVendorRecipe(v: VoIPVendor) {
    setVendor(v.vendor);
    setVendorFromPreset(false);
    if (matchFrom === "vendor" || (!vendorClassMatch && !matchFrom)) {
      setVendorClassMatch(v.match_hint || "");
      setMatchFrom("vendor");
    }
    if (optionSet.length === 0) {
      setOptionSet(
        v.options.map((o) => ({ code: o.code, name: o.name, value: "" })),
      );
    }
  }

  const saveMut = useMutation({
    mutationFn: async () => {
      const body: PhoneProfileCreate = {
        name: name.trim(),
        description,
        enabled,
        vendor: vendor.trim() || null,
        vendor_class_match: vendorClassMatch.trim() || null,
        option_set: optionSet
          .filter((o) => o.value.trim())
          .map((o) => ({ code: o.code, name: o.name ?? null, value: o.value })),
        scope_ids: scopeIds,
      };
      if (isEdit) {
        // Only what changed against the fresh read (#3379); the scope set is
        // its own endpoint and is replaced only when it differs.
        const { scope_ids: _scopes, ...fields } = body;
        void _scopes;
        const diff = changedFields(
          {
            name: profile.name,
            description: profile.description ?? "",
            enabled: profile.enabled,
            vendor: profile.vendor ?? null,
            vendor_class_match: profile.vendor_class_match ?? null,
            // Filtered the way the body is, so a stored blank-valued row
            // does not read as a change on an untouched Save.
            option_set: (profile.option_set ?? [])
              .filter((o) => o.value.trim())
              .map((o) => ({
                code: o.code,
                name: o.name ?? null,
                value: o.value,
              })),
          },
          fields,
        );
        if (diff.option_set) {
          // The API stores the option set as sent, so re-read the profile and
          // apply only the options the operator added, edited or removed onto
          // what is stored now (#5178): an option another client changed
          // stays, and one both changed refuses the Save. Options are keyed
          // by code; a set carrying one code twice is applied whole only when
          // nothing else changed it.
          const stored = (await dhcpApi.listPhoneProfiles(groupId)).find(
            (p) => p.id === profile.id,
          );
          if (stored) {
            const keep = (l: PhoneOption[]) =>
              l
                .filter((o) => o.value.trim())
                .map((o) => ({
                  code: o.code,
                  name: o.name ?? null,
                  value: o.value,
                }));
            const storedSet = keep(stored.option_set ?? []);
            const merged = mergeList(
              keep(profile.option_set ?? []),
              fields.option_set ?? [],
              storedSet,
              (o) => String(o.code),
              (o) => `${o.name ? `${o.name} ` : ""}(option ${o.code})`,
              "the option set",
            );
            if (JSON.stringify(merged) === JSON.stringify(storedSet))
              delete diff.option_set;
            else diff.option_set = merged;
          }
        }
        let updated: PhoneProfile = profile;
        if (Object.keys(diff).length > 0)
          updated = await dhcpApi.updatePhoneProfile(profile.id, diff);
        const sorted = (ids: string[]) => [...ids].sort().join(",");
        if (sorted(scopeIds) !== sorted(profile.scope_ids ?? [])) {
          // The route replaces the whole attachment list, so apply only the
          // scopes the operator ticked or unticked onto what is stored now
          // (#5605): a scope another client attached or detached since the
          // dialog opened stays as that client left it.
          const storedNow = (await dhcpApi.listPhoneProfiles(groupId)).find(
            (p) => p.id === profile.id,
          );
          const storedIds = storedNow?.scope_ids ?? profile.scope_ids ?? [];
          const mergedIds = storedNow
            ? mergeStringList(profile.scope_ids ?? [], scopeIds, storedIds)
            : scopeIds;
          if (sorted(mergedIds) !== sorted(storedIds))
            updated = await dhcpApi.setPhoneProfileScopes(
              profile.id,
              mergedIds,
              storedIds,
            );
        }
        return updated;
      }
      return dhcpApi.createPhoneProfile(groupId, body);
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: [PROFILE_KEY_BASE, groupId] });
      onClose();
    },
    onError: (e) => {
      setError(errMsg(e, "Save failed"));
      // The scopes changed under the dialog (#5798): reload the list so the
      // next Save merges against what is stored now.
      const d = (
        e as { response?: { status?: number; data?: { detail?: unknown } } }
      )?.response;
      if (
        d?.status === 409 &&
        (d.data?.detail as { code?: string } | undefined)?.code ===
          "SCOPE_ATTACHMENTS_CONFLICT"
      )
        qc.invalidateQueries({ queryKey: [PROFILE_KEY_BASE, groupId] });
    },
  });

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!name.trim()) {
      setError("Profile name is required");
      return;
    }
    setError(null);
    saveMut.mutate();
  }

  function addOptionRow() {
    setOptionSet((prev) => [...prev, { code: 66, name: "", value: "" }]);
  }
  function updateOption(i: number, patch: Partial<PhoneOption>) {
    setOptionSet((prev) =>
      prev.map((o, k) => (k === i ? { ...o, ...patch } : o)),
    );
  }
  // #4490: a vendor preset's encoded option 43 replaces any existing 43 row.
  // #6430: the option-60 fence goes with those bytes. An empty one, or one an
  // earlier preset or curated vendor filled, becomes this preset's (or empty,
  // when its vendor documents none). One the operator typed stays.
  function applyPreset(r: {
    value: string;
    vendor: string;
    vendorClassMatch: string | null;
  }) {
    setOptionSet((prev) => [
      ...prev.filter((o) => o.code !== 43),
      { code: 43, name: "vendor-encapsulated-options", value: r.value },
    ]);
    if (!vendor || vendorFromPreset) {
      setVendor(r.vendor);
      setVendorFromPreset(true);
    }
    if (!vendorClassMatch || matchFrom) {
      setVendorClassMatch(r.vendorClassMatch ?? "");
      setMatchFrom("preset");
    }
    setPreset(r);
  }
  function removeOption(i: number) {
    setOptionSet((prev) => prev.filter((_, k) => k !== i));
  }

  function toggleScope(id: string) {
    setScopeIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id],
    );
  }

  // If the form is fresh and there's exactly one vendor matching the
  // typed-in name, surface a hint to seed from that recipe.
  useEffect(() => {
    if (isEdit) return;
    if (!vendor) return;
    const match = vendors.find(
      (v) => v.vendor.toLowerCase() === vendor.toLowerCase(),
    );
    if (match && optionSet.length === 0 && !vendorClassMatch) {
      applyVendorRecipe(match);
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [vendors, vendor]);

  return (
    <Modal
      title={
        isEdit ? `Edit Phone Profile — ${profile.name}` : "New Phone Profile"
      }
      onClose={onClose}
      wide
    >
      <form onSubmit={handleSubmit} className="space-y-4">
        <div className="grid grid-cols-2 gap-3">
          <Field label="Name">
            <input
              className={inputCls}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="e.g. Polycom Voice"
              autoFocus
            />
          </Field>
          <Field
            label="Curated vendor (optional)"
            // #6577: which phones and firmware the entry covers.
            hint={vendors.find((v) => v.vendor === vendor)?.description}
          >
            <select
              className={inputCls}
              value={vendor}
              onChange={(e) => {
                const v = e.target.value;
                setVendor(v);
                setVendorFromPreset(false);
                const recipe = vendors.find((rec) => rec.vendor === v);
                if (recipe) applyVendorRecipe(recipe);
              }}
            >
              <option value="">— custom —</option>
              {vendors.map((v) => (
                <option key={v.vendor} value={v.vendor}>
                  {v.vendor}
                </option>
              ))}
            </select>
          </Field>
        </div>

        <Field label="Description">
          <textarea
            className={inputCls}
            rows={2}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Free-text notes about this profile."
          />
        </Field>

        <Field
          label="Vendor-class-id match (option 60)"
          hint="Matches the start of option 60, e.g. 'Polycom' or 'yealink'. Empty = every client of the selected scopes."
        >
          <input
            className={inputCls}
            value={vendorClassMatch}
            onChange={(e) => {
              setVendorClassMatch(e.target.value);
              setMatchFrom(null);
              setPreset(null);
            }}
            placeholder="Polycom"
          />
        </Field>

        <VendorPresetPicker onApply={applyPreset} />
        {preset &&
          vendorClassMatch &&
          vendorClassMatch !== preset.vendorClassMatch && (
            <p role="status" className="text-xs text-amber-600">
              Option 60 match is still "{vendorClassMatch}": the {preset.vendor}{" "}
              option 43 will be sent only to devices that match it.
            </p>
          )}

        <div>
          <div className="mb-2 flex items-center justify-between">
            <span className="text-xs font-medium text-muted-foreground">
              Option set
            </span>
            <button
              type="button"
              onClick={addOptionRow}
              className="inline-flex items-center gap-1 rounded-md border px-2 py-1 text-[11px] hover:bg-accent"
            >
              <Plus className="h-3 w-3" /> Add option
            </button>
          </div>
          {optionSet.length === 0 ? (
            <p className="rounded-md border bg-muted/20 p-3 text-xs text-muted-foreground">
              No options yet. Pick a curated vendor above to pre-fill the common
              codes, or click <span className="font-medium">Add option</span>.
            </p>
          ) : (
            <div className="overflow-x-auto rounded-md border">
              <table className="w-full text-xs">
                <thead className="bg-muted/30">
                  <tr className="border-b">
                    <th className="px-2 py-1.5 text-left font-medium">Code</th>
                    <th className="px-2 py-1.5 text-left font-medium">
                      Name (label)
                    </th>
                    <th className="px-2 py-1.5 text-left font-medium">Value</th>
                    <th className="px-2 py-1.5"></th>
                  </tr>
                </thead>
                <tbody>
                  {optionSet.map((o, i) => (
                    <tr key={i} className="border-b last:border-0">
                      <td className="px-2 py-1">
                        <input
                          className={`${inputCls} w-20`}
                          type="number"
                          min={1}
                          max={254}
                          value={o.code}
                          onChange={(e) =>
                            updateOption(i, { code: Number(e.target.value) })
                          }
                        />
                      </td>
                      <td className="px-2 py-1">
                        <input
                          className={inputCls}
                          value={o.name ?? ""}
                          onChange={(e) =>
                            updateOption(i, { name: e.target.value })
                          }
                          placeholder="tftp-server-name"
                        />
                      </td>
                      <td className="px-2 py-1">
                        <input
                          className={inputCls}
                          value={o.value}
                          onChange={(e) =>
                            updateOption(i, { value: e.target.value })
                          }
                          placeholder="tftp.example.com"
                        />
                      </td>
                      <td className="px-2 py-1 text-right">
                        <button
                          type="button"
                          onClick={() => removeOption(i)}
                          className="rounded p-1 text-muted-foreground hover:text-destructive"
                          title="Remove this option"
                        >
                          <Trash2 className="h-3.5 w-3.5" />
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>

        <Field
          label="Attached scopes"
          hint="The profile's options apply to clients leasing from any of the selected scopes (and matching the vendor-class fence)."
        >
          {groupScopes.length === 0 ? (
            <p className="rounded-md border bg-muted/20 p-3 text-xs text-muted-foreground">
              <ListEmpty error={groupScopesError} what="the group's scopes">
                No scopes on this group yet — create a scope first, then attach.
              </ListEmpty>
            </p>
          ) : (
            <div className="max-h-40 overflow-auto rounded-md border">
              {groupScopes.map((sc) => {
                const subnet = subnetById.get(sc.subnet_id);
                const checked = scopeIds.includes(sc.id);
                return (
                  <label
                    key={sc.id}
                    className="flex cursor-pointer items-center gap-2 px-2 py-1.5 text-xs hover:bg-accent"
                  >
                    <input
                      type="checkbox"
                      className="h-3.5 w-3.5"
                      checked={checked}
                      onChange={() => toggleScope(sc.id)}
                    />
                    <span className="font-mono">{subnet?.network ?? "—"}</span>
                    <span className="text-muted-foreground">{sc.name}</span>
                  </label>
                );
              })}
            </div>
          )}
        </Field>

        <Field label="Enabled">
          <label className="inline-flex cursor-pointer items-center gap-2 text-xs">
            <input
              type="checkbox"
              className="h-3.5 w-3.5"
              checked={enabled}
              onChange={(e) => setEnabled(e.target.checked)}
            />
            <span>
              {enabled
                ? "Active — clients matching the fence get this option set."
                : "Disabled — no client-class is rendered for this profile."}
            </span>
          </label>
        </Field>

        {error && (
          <FormError className="rounded-md border border-destructive/40 bg-destructive/10 px-3 py-2 text-xs text-destructive">
            {error}
          </FormError>
        )}

        <Btns onClose={onClose} pending={saveMut.isPending} />
      </form>
    </Modal>
  );
}
