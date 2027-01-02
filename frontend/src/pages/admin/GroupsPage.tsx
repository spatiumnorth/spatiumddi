import { useMemo, useState } from "react";
import { Field } from "@/components/ui/field";
import { FormError } from "@/components/ui/form-error";
import { FreshRowError } from "@/components/FreshRowError";
import { changedFields, refetchRow, useFreshRow } from "@/hooks/useFreshRow";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Pencil, Plus, Trash2 } from "lucide-react";
import {
  formatApiError,
  formatDialogError,
  groupsApi,
  rolesApi,
  usersApi,
  type AppRole,
  type AppUser,
  type InternalGroup,
  type InternalGroupCreate,
  type InternalGroupUpdate,
  tenantsApi,
} from "@/lib/api";
import { apiErrorStatus } from "@/lib/refusal";
import { breakLongWords } from "@/lib/longWords";
import { cn, zebraBodyCls } from "@/lib/utils";
import { Modal } from "@/components/ui/modal";
import { ListReadError } from "@/components/ui/list-read-error";
import { StepUpSection } from "@/components/StepUpSection";
import { isStepUpRequired, stepUpBody } from "@/lib/stepup";
import { TimeBoundGrantsPanel } from "./TimeBoundGrantsPanel";
import { permissionGate, usePermissions } from "@/hooks/usePermissions";
import { useModuleOn } from "@/hooks/useModuleOn";

const inputCls =
  "w-full rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-ring";

function MultiPicker<T extends { id: string }>({
  items,
  selected,
  onChange,
  labelFor,
  secondaryFor,
  placeholder = "No items",
  readError,
  what = "items",
}: {
  items: T[] | undefined;
  selected: string[];
  onChange: (ids: string[]) => void;
  labelFor: (item: T) => string;
  secondaryFor?: (item: T) => string | null;
  placeholder?: string;
  /** The list's read failed (a 403, say): say so, never "No users" (#2437). */
  readError?: unknown;
  what?: string;
}) {
  const [filter, setFilter] = useState("");
  const filtered = useMemo(() => {
    if (!items) return [];
    const f = filter.trim().toLowerCase();
    if (!f) return items;
    return items.filter((i) => labelFor(i).toLowerCase().includes(f));
  }, [items, filter, labelFor]);

  function toggle(id: string) {
    if (selected.includes(id)) {
      onChange(selected.filter((x) => x !== id));
    } else {
      onChange([...selected, id]);
    }
  }

  return (
    <div className="space-y-2">
      <input
        className={inputCls}
        placeholder="Filter…"
        value={filter}
        onChange={(e) => setFilter(e.target.value)}
      />
      <div className="max-h-52 overflow-y-auto rounded-md border">
        {readError != null && !items ? (
          <p className="p-3 text-xs">
            <ListReadError error={readError} what={what} />
          </p>
        ) : filtered.length === 0 ? (
          <p className="p-3 text-xs text-muted-foreground">{placeholder}</p>
        ) : (
          filtered.map((item) => {
            const isOn = selected.includes(item.id);
            return (
              <label
                key={item.id}
                className={cn(
                  "flex cursor-pointer items-center gap-2 px-3 py-1.5 text-sm hover:bg-muted/40",
                  isOn && "bg-muted/60",
                )}
              >
                <input
                  type="checkbox"
                  checked={isOn}
                  onChange={() => toggle(item.id)}
                />
                <span className="flex-1">{labelFor(item)}</span>
                {secondaryFor && (
                  <span className="text-xs text-muted-foreground">
                    {secondaryFor(item)}
                  </span>
                )}
              </label>
            );
          })
        )}
      </div>
      <p className="text-xs text-muted-foreground">
        {selected.length} selected
      </p>
    </div>
  );
}

// Edit reads the group when it opens: the row the list holds can be stale, and
// the Save used to send the whole `role_ids` and `user_ids` back, re-adding a
// member another administrator removed since. It now sends only what was
// changed against the row read here.
function GroupModal({
  group: listed,
  ...rest
}: {
  group: InternalGroup | null;
  roles: AppRole[] | undefined;
  users: AppUser[] | undefined;
  rolesError?: unknown;
  usersError?: unknown;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const fresh = useFreshRow<InternalGroup>(listed ?? undefined, () =>
    refetchRow<InternalGroup>(qc, [["groups"]], (listed as InternalGroup).id),
  );
  if (fresh.error)
    return (
      <FreshRowError
        title={`Edit group — ${listed?.name ?? ""}`}
        error={fresh.error}
        onRetry={fresh.retry}
        onClose={rest.onClose}
      />
    );
  if (!fresh.ready) return null;
  return <GroupForm group={fresh.row ?? null} {...rest} />;
}

function GroupForm({
  group,
  roles,
  users,
  rolesError,
  usersError,
  onClose,
}: {
  group: InternalGroup | null;
  roles: AppRole[] | undefined;
  users: AppUser[] | undefined;
  rolesError?: unknown;
  usersError?: unknown;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [name, setName] = useState(group?.name ?? "");
  const [description, setDescription] = useState(group?.description ?? "");
  const [roleIds, setRoleIds] = useState<string[]>(group?.role_ids ?? []);
  const [userIds, setUserIds] = useState<string[]>(group?.user_ids ?? []);
  // #4263 — binding a group to a tenant is a superadmin act, and the tenant
  // list needs the Tenants module; anyone else is shown neither the field nor
  // a way to unbind (the stored tenant rides along untouched).
  const tenantsOn = useModuleOn("ipam.tenants");
  const { isSuperadmin } = usePermissions();
  const canBindTenant = tenantsOn && isSuperadmin;
  const tenants = useQuery({
    queryKey: ["tenants"],
    queryFn: () => tenantsApi.list(),
    enabled: canBindTenant,
  });
  const [tenantId, setTenantId] = useState<string>(group?.tenant_id ?? "");
  const [error, setError] = useState<string | null>(null);
  // #1412 — shown once the server says this change makes someone a
  // superadmin; the dialog cannot work that out itself.
  const [needsStepUp, setNeedsStepUp] = useState(false);
  const [stepPassword, setStepPassword] = useState("");
  const [stepTotp, setStepTotp] = useState("");

  const mutation = useMutation({
    mutationFn: async () => {
      if (!group) {
        return groupsApi.create({
          name,
          description,
          role_ids: roleIds,
          user_ids: userIds,
          ...(canBindTenant && tenantId ? { tenant_id: tenantId } : {}),
        } as InternalGroupCreate);
      }
      // Only what changed; an untouched Save sends nothing (#4452).
      const diff = changedFields(
        {
          name: group.name,
          description: group.description,
          role_ids: group.role_ids,
          user_ids: group.user_ids,
          tenant_id: group.tenant_id ?? null,
        },
        {
          name,
          description,
          role_ids: roleIds,
          user_ids: userIds,
          // Not bindable by this caller: send the stored value, so no diff.
          tenant_id: canBindTenant
            ? tenantId || null
            : (group.tenant_id ?? null),
        },
      ) as InternalGroupUpdate;
      if (Object.keys(diff).length === 0 && !needsStepUp) return null;
      return groupsApi.update(group.id, {
        ...diff,
        ...(needsStepUp ? stepUpBody(stepPassword, stepTotp) : {}),
      });
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["groups"] });
      onClose();
    },
    onError: (err: unknown) => {
      if (isStepUpRequired(err)) {
        setNeedsStepUp(true);
        setError(null);
        return;
      }
      setError(formatDialogError(err, "Failed to save group"));
    },
  });

  return (
    <Modal
      title={group ? `Edit group — ${group.name}` : "New Group"}
      onClose={onClose}
      wide
    >
      <div className="space-y-4">
        <div className="grid grid-cols-2 gap-3">
          <Field label="Name">
            <input
              className={inputCls}
              value={name}
              onChange={(e) => setName(e.target.value)}
              autoFocus
            />
          </Field>
          <Field label="Description">
            <input
              className={inputCls}
              value={description}
              onChange={(e) => setDescription(e.target.value)}
            />
          </Field>
        </div>

        {canBindTenant && (
          <Field
            label="Tenant"
            hint="Members of a group bound to a tenant work only inside that tenant's IP spaces."
          >
            <select
              className={inputCls}
              value={tenantId}
              onChange={(e) => setTenantId(e.target.value)}
            >
              <option value="">— None (whole install) —</option>
              {(tenants.data ?? []).map((t) => (
                <option key={t.id} value={t.id}>
                  {t.name}
                </option>
              ))}
            </select>
          </Field>
        )}

        <div className="grid grid-cols-2 gap-4">
          <div>
            <p className="mb-1 text-xs font-medium text-muted-foreground">
              Roles
            </p>
            <MultiPicker
              items={roles}
              selected={roleIds}
              onChange={setRoleIds}
              labelFor={(r) => r.name}
              secondaryFor={(r) => (r.is_builtin ? "built-in" : null)}
              placeholder="No roles defined"
              readError={rolesError}
              what="roles"
            />
          </div>
          <div>
            <p className="mb-1 text-xs font-medium text-muted-foreground">
              Members
            </p>
            <MultiPicker
              items={users}
              selected={userIds}
              onChange={setUserIds}
              labelFor={(u) => u.username}
              secondaryFor={(u) => u.display_name}
              placeholder="No users"
              readError={usersError}
              what="users"
            />
          </div>
        </div>

        {needsStepUp && (
          <StepUpSection
            reason="This change makes accounts superadmins: members of this group, or directory accounts that a group mapping brings into it when they sign in. Confirm it's you to save it."
            password={stepPassword}
            onPassword={setStepPassword}
            totp={stepTotp}
            onTotp={setStepTotp}
          />
        )}
        <FormError>{error}</FormError>
        <div className="flex justify-end gap-2 pt-2">
          <button
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
          >
            Cancel
          </button>
          <button
            onClick={() => {
              setError(null);
              mutation.mutate();
            }}
            disabled={
              !name ||
              mutation.isPending ||
              (needsStepUp && !stepPassword && !stepTotp)
            }
            className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            {mutation.isPending ? "Saving…" : "Save"}
          </button>
        </div>

        {/* Time-bound grants (#65) — only available once the group exists
            so a grant has something to attach to. */}
        {group && (
          <div className="border-t pt-4">
            <TimeBoundGrantsPanel groupId={group.id} groupName={group.name} />
          </div>
        )}
      </div>
    </Modal>
  );
}

function DeleteModal({
  group,
  onClose,
}: {
  group: InternalGroup;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const mutation = useMutation({
    mutationFn: () => groupsApi.delete(group.id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["groups"] });
      onClose();
    },
    // 404: already gone (another tab or admin), which is what was asked for,
    // so refresh the list and close. Any other refusal is shown (#2436).
    onError: (err: unknown) => {
      if (apiErrorStatus(err) === 404) {
        qc.invalidateQueries({ queryKey: ["groups"] });
        onClose();
      }
    },
  });
  // #6831 — the delete also takes the sign-in mappings that point here.
  const impact = useQuery({
    queryKey: ["group-delete-impact", group.id],
    queryFn: () => groupsApi.deleteImpact(group.id),
    gcTime: 0,
  });
  const mappings = impact.data?.sign_in_mappings ?? [];
  const grants = impact.data?.active_time_bound_grants ?? 0;
  return (
    <Modal title="Delete Group" onClose={onClose}>
      <div className="space-y-4">
        <p className="text-sm text-muted-foreground">
          Delete group <strong className="text-foreground">{group.name}</strong>
          ? Users will lose any permissions carried by this group's roles. This
          cannot be undone.
        </p>
        {mappings.length > 0 && (
          <div className="rounded-md border border-amber-500/30 bg-amber-500/5 p-3 text-xs text-amber-700 dark:text-amber-400">
            <p>
              These sign-in mappings point at the group and are deleted with it.
              People who sign in only through them will be refused at their next
              sign-in.
            </p>
            <ul className="mt-1 max-h-32 list-disc overflow-y-auto pl-4">
              {mappings.map((m) => (
                <li
                  key={`${m.provider_name}:${m.external_group}`}
                  className="break-all"
                >
                  {m.provider_name} ({m.provider_type.toUpperCase()}):{" "}
                  {m.external_group}
                </li>
              ))}
            </ul>
          </div>
        )}
        {grants > 0 && (
          <p className="text-xs text-muted-foreground">
            Its time-bound grants still in force ({grants}) are deleted with it.
          </p>
        )}
        {impact.isError && (
          <p className="text-xs text-amber-700 dark:text-amber-400">
            Could not check for sign-in mappings. Any that point at the group
            are deleted with it, and people who sign in only through them will
            be refused.
          </p>
        )}
        {mutation.isError && apiErrorStatus(mutation.error) !== 404 && (
          <FormError className="text-xs text-destructive">
            {formatApiError(mutation.error)}
          </FormError>
        )}
        <div className="flex justify-end gap-2">
          <button
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
          >
            Cancel
          </button>
          <button
            onClick={() => mutation.mutate()}
            disabled={mutation.isPending || impact.isLoading}
            className="rounded-md bg-destructive px-3 py-1.5 text-sm text-destructive-foreground hover:bg-destructive/90 disabled:opacity-50"
          >
            {mutation.isPending ? "Deleting…" : "Delete"}
          </button>
        </div>
      </div>
    </Modal>
  );
}

export function GroupsPage() {
  // #1341 — a read-only user is offered no write it would be refused:
  // the router asks admin on 'group'.
  const perms = usePermissions();
  const adminGate = permissionGate(
    perms.can("admin", "group"),
    "Requires admin permission on groups",
  );
  const [showCreate, setShowCreate] = useState(false);
  const [editGroup, setEditGroup] = useState<InternalGroup | null>(null);
  const [deleteGroup, setDeleteGroup] = useState<InternalGroup | null>(null);

  const {
    data: groups,
    isLoading,
    error: groupsError,
  } = useQuery({
    queryKey: ["groups"],
    queryFn: groupsApi.list,
  });
  const { data: roles, error: rolesError } = useQuery({
    queryKey: ["roles"],
    queryFn: rolesApi.list,
  });
  const { data: users, error: usersError } = useQuery({
    queryKey: ["users"],
    queryFn: usersApi.list,
  });

  const roleById = useMemo(() => {
    const m = new Map<string, AppRole>();
    (roles ?? []).forEach((r) => m.set(r.id, r));
    return m;
  }, [roles]);

  return (
    <div className="h-full overflow-auto p-6">
      <div className="space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 flex-1">
            <h1 className="text-2xl font-bold tracking-tight">Groups</h1>
            <p className="text-sm text-muted-foreground">
              Collect users and assign roles. Manage the role definitions under{" "}
              <a href="/admin/roles" className="underline">
                Roles
              </a>
              .
            </p>
          </div>
          <button
            onClick={() => setShowCreate(true)}
            className="flex shrink-0 items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:cursor-not-allowed disabled:opacity-50"
            {...adminGate}
          >
            <Plus className="h-3.5 w-3.5" />
            New Group
          </button>
        </div>

        <div className="rounded-lg border">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b bg-muted/50 text-xs">
                <th className="px-4 py-3 text-left font-medium">Name</th>
                <th className="px-4 py-3 text-left font-medium">Description</th>
                <th className="px-4 py-3 text-left font-medium">Source</th>
                <th className="px-4 py-3 text-left font-medium">Roles</th>
                <th className="px-4 py-3 text-left font-medium">Members</th>
                <th className="px-4 py-3" />
              </tr>
            </thead>
            <tbody className={zebraBodyCls}>
              {isLoading && (
                <tr>
                  <td
                    colSpan={6}
                    className="px-4 py-6 text-center text-muted-foreground"
                  >
                    Loading…
                  </td>
                </tr>
              )}
              {groupsError != null && !groups && (
                <tr>
                  <td
                    colSpan={6}
                    className="px-4 py-6 text-center"
                    role="alert"
                  >
                    <ListReadError error={groupsError} what="groups" />
                  </td>
                </tr>
              )}
              {groups?.map((group) => (
                <tr
                  key={group.id}
                  className="border-b last:border-0 hover:bg-muted/20"
                >
                  <td
                    className={cn(
                      "px-4 py-3 font-medium",
                      breakLongWords(group.name),
                    )}
                  >
                    {group.name}
                  </td>
                  <td
                    className={cn(
                      "px-4 py-3 text-muted-foreground",
                      breakLongWords(group.description),
                    )}
                  >
                    {group.description || <span className="opacity-40">—</span>}
                  </td>
                  <td className="px-4 py-3">
                    <span className="rounded-full bg-muted px-2 py-0.5 text-xs">
                      {group.auth_source}
                    </span>
                  </td>
                  <td className="px-4 py-3 text-xs">
                    {(group.role_ids ?? []).length === 0 ? (
                      <span className="text-muted-foreground">none</span>
                    ) : (
                      <div className="flex flex-wrap gap-1">
                        {(group.role_ids ?? []).map((rid) => (
                          <span
                            key={rid}
                            className={cn(
                              "rounded bg-primary/10 px-1.5 py-0.5 text-primary",
                              breakLongWords(roleById.get(rid)?.name),
                            )}
                          >
                            {roleById.get(rid)?.name ?? rid}
                          </span>
                        ))}
                      </div>
                    )}
                  </td>
                  <td className="px-4 py-3 text-xs text-muted-foreground">
                    {(group.user_ids ?? []).length}
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex items-center justify-end gap-1">
                      <button
                        onClick={() => setEditGroup(group)}
                        className="rounded p-1 text-muted-foreground hover:text-foreground disabled:cursor-not-allowed disabled:opacity-50"
                        title="Edit"
                        aria-label="Edit"
                        {...adminGate}
                      >
                        <Pencil className="h-3.5 w-3.5" />
                      </button>
                      <button
                        onClick={() => setDeleteGroup(group)}
                        className="rounded p-1 text-muted-foreground hover:text-destructive disabled:cursor-not-allowed disabled:opacity-50"
                        title="Delete"
                        aria-label="Delete"
                        {...adminGate}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {showCreate && (
        <GroupModal
          group={null}
          roles={roles}
          users={users}
          rolesError={rolesError}
          usersError={usersError}
          onClose={() => setShowCreate(false)}
        />
      )}
      {editGroup && (
        <GroupModal
          group={editGroup}
          roles={roles}
          users={users}
          rolesError={rolesError}
          usersError={usersError}
          onClose={() => setEditGroup(null)}
        />
      )}
      {deleteGroup && (
        <DeleteModal group={deleteGroup} onClose={() => setDeleteGroup(null)} />
      )}
    </div>
  );
}
