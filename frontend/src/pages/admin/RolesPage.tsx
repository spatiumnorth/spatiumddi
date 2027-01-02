import { useId, useState } from "react";
import { Field } from "@/components/ui/field";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Copy, Pencil, Plus, Trash2 } from "lucide-react";
import {
  formatApiError,
  formatDialogError,
  rolesApi,
  type AppRole,
  type PermissionEntry,
  type RoleUpdate,
} from "@/lib/api";
import { breakLongWords } from "@/lib/longWords";
import { cn, zebraBodyCls } from "@/lib/utils";
import { Modal } from "@/components/ui/modal";
import { ListReadError } from "@/components/ui/list-read-error";
import { StepUpSection } from "@/components/StepUpSection";
import { isStepUpRequired, stepUpBody } from "@/lib/stepup";
import { ResourceIdPicker } from "@/components/ownership/ResourceIdPicker";
import { permissionGate, usePermissions } from "@/hooks/usePermissions";
import {
  GRANT_ACTIONS,
  GRANT_RESOURCE_TYPES,
} from "@/lib/permissionVocabulary";
import { FormError } from "@/components/ui/form-error";
import { FreshRowError } from "@/components/FreshRowError";
import { changedFields, refetchRow, useFreshRow } from "@/hooks/useFreshRow";

// What a new grant row offers: the shared vocabulary (lib/permissionVocabulary).
// A role can hold more than these lists name — the built-in roles do
// (`appliance`, …) — so each select also offers the value its row holds
// (`withHeld`), and shows it (#1394).
const ACTIONS = GRANT_ACTIONS;
const RESOURCE_TYPES = GRANT_RESOURCE_TYPES;

/** A list's options plus the value a grant holds, when the list does not
 * name it. A controlled select whose value is not among its options shows
 * the first option instead, so a role's dialog showed `admin · *` for its
 * `admin · appliance` grant (#1394). */
function withHeld(list: readonly string[], held: string): string[] {
  return list.includes(held) ? [...list] : [...list, held];
}

const inputCls =
  "w-full rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-ring";

function PermissionEditor({
  value,
  onChange,
}: {
  value: PermissionEntry[];
  onChange: (next: PermissionEntry[]) => void;
}) {
  const headingId = useId();
  function update(idx: number, patch: Partial<PermissionEntry>) {
    const next = value.slice();
    next[idx] = { ...next[idx], ...patch };
    onChange(next);
  }
  function remove(idx: number) {
    onChange(value.filter((_, i) => i !== idx));
  }
  function add() {
    onChange([...value, { action: "read", resource_type: "*" }]);
  }

  return (
    <div role="group" aria-labelledby={headingId} className="space-y-2">
      <div className="flex items-center justify-between">
        <h3
          id={headingId}
          className="text-xs font-medium text-muted-foreground"
        >
          Permissions
        </h3>
        <button
          onClick={add}
          type="button"
          // The list around it fades a read-only role already (#7299).
          className="flex items-center gap-1 rounded-md border px-2 py-1 text-xs hover:bg-muted disabled:opacity-100"
        >
          <Plus className="h-3 w-3" /> Add row
        </button>
      </div>
      {value.length === 0 && (
        <p className="text-xs text-muted-foreground">
          No permissions. Add rows to grant access.
        </p>
      )}
      {value.map((p, idx) => (
        <div
          key={idx}
          className="grid grid-cols-[110px_1fr_1fr_32px] gap-2 items-center"
        >
          <select
            aria-label={`Action, row ${idx + 1}`}
            className={inputCls}
            value={p.action}
            onChange={(e) => update(idx, { action: e.target.value })}
          >
            {withHeld(ACTIONS, p.action).map((a) => (
              <option key={a}>{a}</option>
            ))}
          </select>
          <select
            aria-label={`Resource type, row ${idx + 1}`}
            className={inputCls}
            value={p.resource_type}
            onChange={(e) => update(idx, { resource_type: e.target.value })}
          >
            {withHeld(RESOURCE_TYPES, p.resource_type).map((t) => (
              <option key={t}>{t}</option>
            ))}
          </select>
          <ResourceIdPicker
            className={inputCls}
            resourceType={p.resource_type}
            value={p.resource_id ?? null}
            onChange={(id) => update(idx, { resource_id: id })}
          />
          <button
            onClick={() => remove(idx)}
            type="button"
            className="flex h-full items-center justify-center rounded p-1 text-muted-foreground hover:text-destructive disabled:opacity-100"
            title="Remove row"
          >
            <Trash2 className="h-3.5 w-3.5" />
          </button>
        </div>
      ))}
    </div>
  );
}

// Edit reads the role when it opens: the row the list holds can be stale, and
// the Save used to send the whole `permissions` list back, re-granting what
// another administrator revoked since. It now sends only what was changed
// against the row read here.
function RoleModal({
  role: listed,
  onClose,
  canEdit = true,
}: {
  role: AppRole | null;
  onClose: () => void;
  /** #1341 — false for a caller without `admin` on `role`: the modal
   *  shows the role read-only, as it does a built-in one. */
  canEdit?: boolean;
}) {
  const qc = useQueryClient();
  const fresh = useFreshRow<AppRole>(listed ?? undefined, () =>
    refetchRow<AppRole>(qc, [["roles"]], (listed as AppRole).id),
  );
  if (fresh.error)
    return (
      <FreshRowError
        title={`Edit role — ${listed?.name ?? ""}`}
        error={fresh.error}
        onRetry={fresh.retry}
        onClose={onClose}
      />
    );
  if (!fresh.ready) return null;
  return (
    <RoleForm role={fresh.row ?? null} onClose={onClose} canEdit={canEdit} />
  );
}

function RoleForm({
  role,
  onClose,
  canEdit,
}: {
  role: AppRole | null;
  onClose: () => void;
  canEdit: boolean;
}) {
  const qc = useQueryClient();
  const [name, setName] = useState(role?.name ?? "");
  const [description, setDescription] = useState(role?.description ?? "");
  const [permissions, setPermissions] = useState<PermissionEntry[]>(
    role?.permissions ?? [],
  );
  const [error, setError] = useState<string | null>(null);
  // #1412 — shown once the server says this change makes someone a
  // superadmin; the dialog cannot work that out itself.
  const [needsStepUp, setNeedsStepUp] = useState(false);
  const [stepPassword, setStepPassword] = useState("");
  const [stepTotp, setStepTotp] = useState("");

  const mutation = useMutation({
    mutationFn: async () => {
      if (!role) return rolesApi.create({ name, description, permissions });
      // Only what changed; an untouched Save sends nothing (#4452).
      const diff = changedFields(
        {
          name: role.name,
          description: role.description,
          permissions: role.permissions,
        },
        { name, description, permissions },
      ) as RoleUpdate;
      if (Object.keys(diff).length === 0 && !needsStepUp) return null;
      return rolesApi.update(role.id, {
        ...diff,
        ...(needsStepUp ? stepUpBody(stepPassword, stepTotp) : {}),
      });
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["roles"] });
      onClose();
    },
    onError: (err: unknown) => {
      if (isStepUpRequired(err)) {
        setNeedsStepUp(true);
        setError(null);
        return;
      }
      setError(formatDialogError(err, "Failed to save role"));
    },
  });

  const readOnly = (role?.is_builtin ?? false) || !canEdit;

  return (
    <Modal
      title={role ? `Edit role — ${role.name}` : "New Role"}
      onClose={onClose}
      wide
    >
      <div className="space-y-3">
        {readOnly && (
          <p className="rounded-md bg-muted px-3 py-2 text-xs text-muted-foreground">
            {role?.is_builtin
              ? "Built-in roles cannot be edited directly. Clone this role to make a customised copy."
              : "View only: editing a role requires admin permission on roles."}
          </p>
        )}
        <Field label="Name">
          <input
            className={inputCls}
            value={name}
            disabled={readOnly}
            onChange={(e) => setName(e.target.value)}
            autoFocus
          />
        </Field>
        <Field label="Description">
          <input
            className={inputCls}
            value={description}
            disabled={readOnly}
            onChange={(e) => setDescription(e.target.value)}
          />
        </Field>
        <fieldset disabled={readOnly} className="disabled:opacity-60">
          <PermissionEditor value={permissions} onChange={setPermissions} />
        </fieldset>
        {needsStepUp && (
          <StepUpSection
            reason="This change makes accounts superadmins: members of the groups holding this role, or directory accounts that a group mapping brings into those groups when they sign in. Confirm it's you to save it."
            password={stepPassword}
            onPassword={setStepPassword}
            totp={stepTotp}
            onTotp={setStepTotp}
          />
        )}
        {error && (
          <FormError className="text-xs text-destructive">{error}</FormError>
        )}
        <div className="flex justify-end gap-2 pt-2">
          <button
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
          >
            {readOnly ? "Close" : "Cancel"}
          </button>
          {!readOnly && (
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
          )}
        </div>
      </div>
    </Modal>
  );
}

function CloneModal({ role, onClose }: { role: AppRole; onClose: () => void }) {
  const qc = useQueryClient();
  const [name, setName] = useState(`${role.name} (copy)`);
  const [error, setError] = useState<string | null>(null);
  const mutation = useMutation({
    mutationFn: () => rolesApi.clone(role.id, name),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["roles"] });
      onClose();
    },
    onError: (err: unknown) => {
      setError(formatDialogError(err, "Clone failed"));
    },
  });

  return (
    <Modal title={`Clone role — ${role.name}`} onClose={onClose}>
      <div className="space-y-3">
        <Field label="New name">
          <input
            className={inputCls}
            value={name}
            onChange={(e) => setName(e.target.value)}
            autoFocus
          />
        </Field>
        {error && (
          <FormError className="text-xs text-destructive">{error}</FormError>
        )}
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
            disabled={!name || mutation.isPending}
            className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            {mutation.isPending ? "Cloning…" : "Clone"}
          </button>
        </div>
      </div>
    </Modal>
  );
}

function DeleteModal({
  role,
  onClose,
}: {
  role: AppRole;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const mutation = useMutation({
    mutationFn: () => rolesApi.delete(role.id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["roles"] });
      onClose();
    },
  });
  return (
    <Modal title="Delete Role" onClose={onClose}>
      <div className="space-y-4">
        <p className="text-sm text-muted-foreground">
          Delete role <strong className="text-foreground">{role.name}</strong>?
          Any groups referencing it will lose those permissions. This cannot be
          undone.
        </p>
        {/* A refused or failed delete says so; the dialog stays (#1344). */}
        {mutation.isError && (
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
            disabled={mutation.isPending}
            className="rounded-md bg-destructive px-3 py-1.5 text-sm text-destructive-foreground hover:bg-destructive/90 disabled:opacity-50"
          >
            {mutation.isPending ? "Deleting…" : "Delete"}
          </button>
        </div>
      </div>
    </Modal>
  );
}

export function RolesPage() {
  // #1341 — every role write takes `admin` on `role` (roles/router.py).
  const canAdmin = usePermissions().can("admin", "role");
  const adminGate = permissionGate(
    canAdmin,
    "Requires admin permission on roles",
  );
  const [showCreate, setShowCreate] = useState(false);
  const [editRole, setEditRole] = useState<AppRole | null>(null);
  const [cloneRole, setCloneRole] = useState<AppRole | null>(null);
  const [deleteRole, setDeleteRole] = useState<AppRole | null>(null);

  const {
    data: roles,
    isLoading,
    error: rolesError,
  } = useQuery({
    queryKey: ["roles"],
    queryFn: rolesApi.list,
  });

  return (
    <div className="h-full overflow-auto p-6">
      <div className="space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 flex-1">
            <h1 className="text-2xl font-bold tracking-tight">Roles</h1>
            <p className="text-sm text-muted-foreground">
              Named permission sets. Assign roles to groups under{" "}
              <a href="/admin/groups" className="underline">
                Groups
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
            New Role
          </button>
        </div>

        <div className="rounded-lg border">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b bg-muted/50 text-xs">
                <th className="px-4 py-3 text-left font-medium">Name</th>
                <th className="px-4 py-3 text-left font-medium">Description</th>
                <th className="px-4 py-3 text-left font-medium">Permissions</th>
                <th className="px-4 py-3 text-left font-medium">Built-in</th>
                <th className="px-4 py-3" />
              </tr>
            </thead>
            <tbody className={zebraBodyCls}>
              {isLoading && (
                <tr>
                  <td
                    colSpan={5}
                    className="px-4 py-6 text-center text-muted-foreground"
                  >
                    Loading…
                  </td>
                </tr>
              )}
              {rolesError != null && !roles && (
                <tr>
                  <td
                    colSpan={5}
                    className="px-4 py-6 text-center"
                    role="alert"
                  >
                    <ListReadError error={rolesError} what="roles" />
                  </td>
                </tr>
              )}
              {roles?.map((role) => (
                <tr
                  key={role.id}
                  className="border-b last:border-0 hover:bg-muted/20"
                >
                  <td
                    className={cn(
                      "px-4 py-3 font-medium",
                      breakLongWords(role.name),
                    )}
                  >
                    {role.name}
                  </td>
                  <td
                    className={cn(
                      "px-4 py-3 text-muted-foreground",
                      breakLongWords(role.description),
                    )}
                  >
                    {role.description || <span className="opacity-40">—</span>}
                  </td>
                  <td className="px-4 py-3 text-xs text-muted-foreground">
                    {role.permissions.length === 0
                      ? "none"
                      : `${role.permissions.length} entr${role.permissions.length === 1 ? "y" : "ies"}`}
                  </td>
                  <td className="px-4 py-3">
                    {role.is_builtin ? (
                      <span className="rounded-full bg-amber-100 px-2 py-0.5 text-xs font-medium text-amber-800 dark:bg-amber-900/30 dark:text-amber-400">
                        built-in
                      </span>
                    ) : (
                      <span className="text-xs text-muted-foreground">—</span>
                    )}
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex items-center justify-end gap-1">
                      <button
                        onClick={() => setEditRole(role)}
                        className="rounded p-1 text-muted-foreground hover:text-foreground"
                        title={role.is_builtin || !canAdmin ? "View" : "Edit"}
                      >
                        <Pencil className="h-3.5 w-3.5" />
                      </button>
                      <button
                        onClick={() => setCloneRole(role)}
                        className="rounded p-1 text-muted-foreground hover:text-foreground disabled:cursor-not-allowed disabled:opacity-50"
                        title="Copy this role's permissions into a new role you name. The original is unchanged."
                        aria-label="Clone"
                        {...adminGate}
                      >
                        <Copy className="h-3.5 w-3.5" />
                      </button>
                      <button
                        onClick={() => setDeleteRole(role)}
                        disabled={role.is_builtin}
                        className="rounded p-1 text-muted-foreground hover:text-destructive disabled:cursor-not-allowed disabled:opacity-30"
                        title={
                          role.is_builtin
                            ? "Built-in roles cannot be deleted"
                            : "Delete"
                        }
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
        <RoleModal role={null} onClose={() => setShowCreate(false)} />
      )}
      {editRole && (
        <RoleModal
          role={editRole}
          onClose={() => setEditRole(null)}
          canEdit={canAdmin}
        />
      )}
      {cloneRole && (
        <CloneModal role={cloneRole} onClose={() => setCloneRole(null)} />
      )}
      {deleteRole && (
        <DeleteModal role={deleteRole} onClose={() => setDeleteRole(null)} />
      )}
    </div>
  );
}
