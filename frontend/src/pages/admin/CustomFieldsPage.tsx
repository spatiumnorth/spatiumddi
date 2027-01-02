import { useState } from "react";
import { ListEmpty } from "@/components/ui/list-read-error";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { customFieldsApi, formatApiError, type CustomField } from "@/lib/api";
import {
  customFieldCreatePayload,
  customFieldUpdatePayload,
  type CustomFieldForm,
} from "@/lib/formPayloads";
import { Plus, Pencil, Trash2, X, Check } from "lucide-react";
import { usePermissions } from "@/hooks/usePermissions";
import { useFreshRow, changedFields } from "@/hooks/useFreshRow";
import { mergeMemberList } from "@/lib/keyedMerge";
import { FreshRowError } from "@/components/FreshRowError";
import { useModalDialog } from "@/components/ui/use-draggable-modal";
import { FormError } from "@/components/ui/form-error";
import { hasOptions } from "@/lib/customFieldValues";

// An IP space keeps no custom fields (#5180): a new definition is not offered
// for it, but one that already exists stays listed so it can be deleted.
const CREATABLE_TYPES = ["ip_block", "subnet", "ip_address"];
const RESOURCE_TYPES = ["ip_space", ...CREATABLE_TYPES];
const FIELD_TYPES = [
  "text",
  "number",
  "boolean",
  "date",
  "select",
  "multi_select",
  "url",
  "email",
];

const RESOURCE_LABELS: Record<string, string> = {
  ip_space: "IP Space",
  ip_block: "IP Block",
  subnet: "Subnet",
  ip_address: "IP Address",
};

const FIELD_TYPE_LABELS: Record<string, string> = {
  text: "Text",
  number: "Number",
  boolean: "Boolean",
  date: "Date",
  select: "Select (dropdown)",
  multi_select: "Multi-select (several options)",
  url: "URL",
  email: "Email",
};

type ModalMode = "create" | "edit";

type FieldForm = CustomFieldForm;

const EMPTY_FORM: FieldForm = {
  resource_type: "subnet",
  name: "",
  label: "",
  field_type: "text",
  options: "",
  is_required: false,
  is_searchable: false,
  default_value: "",
  display_order: 0,
  description: "",
};

/**
 * An edited choice list, as the stored list now allows (#5390, #5694). Nobody
 * else changed the list since the dialog read it: it is sent as typed, so an
 * order the operator chose (a renamed choice, one typed in front) is kept. It
 * moved: the operator's added and removed choices are applied onto it
 * (`mergeMemberList`, the stored order kept), and a reorder-only edit is
 * refused, since it has no delta to apply.
 */
function mergeChoices(
  was: readonly string[],
  mine: readonly string[],
  fresh: readonly string[],
): string[] {
  // A choice typed twice is one choice.
  const typed = mine.filter((x, i) => mine.indexOf(x) === i);
  if (JSON.stringify(fresh) === JSON.stringify(was)) return typed;
  const w = new Set(was);
  const m = new Set(mine);
  if (mine.every((x) => w.has(x)) && was.every((x) => m.has(x)))
    throw new Error(
      "The choices were changed by someone else since this dialog opened, " +
        "and you reordered them. Nothing was saved. Close the dialog and " +
        "open it again to see the stored choices, then make your change.",
    );
  return mergeMemberList(was, mine, fresh);
}

// Edit reads the field when it opens (#3863), not from the list's copy.
function EditFieldModal({
  field,
  onClose,
  onSave,
  error,
  saving,
}: {
  field: CustomField;
  onClose: () => void;
  onSave: (form: FieldForm, base: CustomField) => void;
  error?: string;
  saving: boolean;
}) {
  const fresh = useFreshRow<CustomField>(field, () =>
    customFieldsApi.get(field.id),
  );
  if (fresh.error)
    return (
      <FreshRowError
        title="Edit Custom Field"
        error={fresh.error}
        onRetry={fresh.retry}
        onClose={onClose}
      />
    );
  if (!fresh.ready || !fresh.row) return null;
  const base = fresh.row;
  return (
    <FieldModal
      mode="edit"
      initial={fieldToForm(base)}
      onClose={onClose}
      onSave={(f) => onSave(f, base)}
      error={error}
      saving={saving}
    />
  );
}

function FieldModal({
  mode,
  initial,
  onClose,
  onSave,
  error,
  saving,
}: {
  mode: ModalMode;
  initial: FieldForm;
  onClose: () => void;
  onSave: (form: FieldForm) => void;
  error?: string;
  saving: boolean;
}) {
  const [form, setForm] = useState<FieldForm>(initial);

  function set<K extends keyof FieldForm>(key: K, value: FieldForm[K]) {
    setForm((prev) => ({ ...prev, [key]: value }));
  }

  const { dialogProps, titleProps } = useModalDialog(onClose);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center">
      <div className="absolute inset-0 bg-black/50" onClick={onClose} />
      <div
        {...dialogProps}
        className="relative z-10 w-full max-w-lg rounded-xl border bg-card shadow-2xl focus:outline-none"
      >
        <div className="flex items-center justify-between border-b px-5 py-4">
          <h2 {...titleProps} className="font-semibold">
            {mode === "create" ? "New Custom Field" : "Edit Custom Field"}
          </h2>
          <button
            onClick={onClose}
            aria-label="Close dialog"
            className="text-muted-foreground hover:text-foreground"
          >
            <X className="h-4 w-4" />
          </button>
        </div>
        <div className="space-y-4 px-5 py-4">
          {error && (
            <FormError className="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm">
              {error}
            </FormError>
          )}
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label
                htmlFor="custom-fields-resource-type"
                className="mb-1 block text-xs font-medium text-muted-foreground"
              >
                Resource Type
              </label>
              <select
                id="custom-fields-resource-type"
                value={form.resource_type}
                onChange={(e) => set("resource_type", e.target.value)}
                disabled={mode === "edit"}
                className="w-full rounded-md border bg-background px-3 py-1.5 text-sm disabled:opacity-60"
              >
                {/* Edit keeps the field's own type, IP Space included, so the
                    locked select shows what the field is (#5180). */}
                {(mode === "edit" ? RESOURCE_TYPES : CREATABLE_TYPES).map(
                  (t) => (
                    <option key={t} value={t}>
                      {RESOURCE_LABELS[t]}
                    </option>
                  ),
                )}
              </select>
            </div>
            <div>
              <label
                htmlFor="custom-fields-field-type"
                className="mb-1 block text-xs font-medium text-muted-foreground"
              >
                Field Type
              </label>
              <select
                id="custom-fields-field-type"
                value={form.field_type}
                onChange={(e) => set("field_type", e.target.value)}
                disabled={mode === "edit"}
                className="w-full rounded-md border bg-background px-3 py-1.5 text-sm disabled:opacity-60"
              >
                {FIELD_TYPES.map((t) => (
                  <option key={t} value={t}>
                    {FIELD_TYPE_LABELS[t]}
                  </option>
                ))}
              </select>
            </div>
          </div>

          {mode === "create" && (
            <div>
              <label
                htmlFor="custom-fields-name"
                className="mb-1 block text-xs font-medium text-muted-foreground"
              >
                Name{" "}
                <span className="text-muted-foreground/60">
                  (lowercase, underscores)
                </span>
              </label>
              <input
                id="custom-fields-name"
                value={form.name}
                onChange={(e) =>
                  set(
                    "name",
                    e.target.value.toLowerCase().replace(/[^a-z0-9_]/g, "_"),
                  )
                }
                placeholder="e.g. location_code"
                className="w-full rounded-md border bg-background px-3 py-1.5 text-sm font-mono"
              />
            </div>
          )}

          <div>
            <label
              htmlFor="custom-fields-label"
              className="mb-1 block text-xs font-medium text-muted-foreground"
            >
              Label
            </label>
            <input
              id="custom-fields-label"
              value={form.label}
              onChange={(e) => set("label", e.target.value)}
              placeholder="e.g. Location Code"
              className="w-full rounded-md border bg-background px-3 py-1.5 text-sm"
            />
          </div>

          <div>
            <label
              htmlFor="custom-fields-description"
              className="mb-1 block text-xs font-medium text-muted-foreground"
            >
              Description
            </label>
            <input
              id="custom-fields-description"
              value={form.description}
              onChange={(e) => set("description", e.target.value)}
              placeholder="Optional description"
              className="w-full rounded-md border bg-background px-3 py-1.5 text-sm"
            />
          </div>

          {hasOptions(form.field_type) && (
            <div>
              <label
                htmlFor="custom-fields-options"
                className="mb-1 block text-xs font-medium text-muted-foreground"
              >
                Options{" "}
                <span className="text-muted-foreground/60">
                  (comma-separated)
                </span>
              </label>
              <input
                id="custom-fields-options"
                value={form.options}
                onChange={(e) => set("options", e.target.value)}
                placeholder="Option A, Option B, Option C"
                className="w-full rounded-md border bg-background px-3 py-1.5 text-sm"
              />
            </div>
          )}

          <div className="grid grid-cols-2 gap-4">
            <div>
              <label
                htmlFor="custom-fields-default-value"
                className="mb-1 block text-xs font-medium text-muted-foreground"
              >
                Default Value
              </label>
              <input
                id="custom-fields-default-value"
                value={form.default_value}
                onChange={(e) => set("default_value", e.target.value)}
                placeholder="Optional"
                className="w-full rounded-md border bg-background px-3 py-1.5 text-sm"
              />
            </div>
            <div>
              <label
                htmlFor="custom-fields-display-order"
                className="mb-1 block text-xs font-medium text-muted-foreground"
              >
                Display Order
              </label>
              <input
                id="custom-fields-display-order"
                type="number"
                value={form.display_order}
                onChange={(e) => set("display_order", Number(e.target.value))}
                className="w-full rounded-md border bg-background px-3 py-1.5 text-sm"
              />
            </div>
          </div>

          <div className="flex gap-6">
            <label className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={form.is_required}
                onChange={(e) => set("is_required", e.target.checked)}
                className="h-4 w-4"
              />
              Required
            </label>
            <label className="flex items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={form.is_searchable}
                onChange={(e) => set("is_searchable", e.target.checked)}
                className="h-4 w-4"
              />
              Searchable
            </label>
          </div>
        </div>
        <div className="flex justify-end gap-2 border-t px-5 py-4">
          <button
            onClick={onClose}
            className="rounded-md px-4 py-1.5 text-sm text-muted-foreground hover:bg-accent"
          >
            Cancel
          </button>
          <button
            onClick={() => onSave(form)}
            disabled={saving || !form.name || !form.label}
            className="flex items-center gap-2 rounded-md bg-primary px-4 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-40"
          >
            <Check className="h-3.5 w-3.5" />
            {saving ? "Saving…" : mode === "create" ? "Create" : "Save"}
          </button>
        </div>
      </div>
    </div>
  );
}

function fieldToForm(field: CustomField): FieldForm {
  return {
    resource_type: field.resource_type,
    name: field.name,
    label: field.label,
    field_type: field.field_type,
    options: field.options ? field.options.join(", ") : "",
    is_required: field.is_required,
    is_searchable: field.is_searchable,
    default_value: field.default_value ?? "",
    display_order: field.display_order,
    description: field.description,
  };
}

// Its own component (#1156) so the dialog hook's Esc binding and focus trap
// mount and unmount with the dialog, not with the page.
function DeleteFieldDialog({
  field,
  pending,
  error,
  onConfirm,
  onClose,
}: {
  field: CustomField;
  pending: boolean;
  error?: string | null;
  onConfirm: () => void;
  onClose: () => void;
}) {
  const { dialogProps, titleProps } = useModalDialog(onClose);
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center">
      <div className="absolute inset-0 bg-black/50" onClick={onClose} />
      <div
        {...dialogProps}
        className="relative z-10 w-full max-w-sm rounded-xl border bg-card p-6 shadow-2xl focus:outline-none"
      >
        <h2 {...titleProps} className="font-semibold">
          Delete Custom Field?
        </h2>
        <p className="mt-2 text-sm text-muted-foreground">
          Delete <span className="font-mono font-medium">{field.name}</span>{" "}
          from {RESOURCE_LABELS[field.resource_type]}? Existing data stored in
          this field will be lost.
        </p>
        <FormError className="mt-2 text-sm">{error}</FormError>
        <div className="mt-4 flex justify-end gap-2">
          <button
            onClick={onClose}
            className="rounded-md px-4 py-1.5 text-sm text-muted-foreground hover:bg-accent"
          >
            Cancel
          </button>
          <button
            onClick={onConfirm}
            disabled={pending}
            className="rounded-md bg-destructive px-4 py-1.5 text-sm text-destructive-foreground hover:bg-destructive/90 disabled:opacity-40"
          >
            {pending ? "Deleting…" : "Delete"}
          </button>
        </div>
      </div>
    </div>
  );
}

export function CustomFieldsPage() {
  const qc = useQueryClient();
  // The router takes `require_resource_permission("custom_field")`: write for
  // create / update, delete for delete. Gate on those grants, not on
  // superadmin (#2697): the built-in IPAM Editor holds admin on it.
  const perms = usePermissions();
  const canWrite = perms.can("write", "custom_field");
  const canDelete = perms.can("delete", "custom_field");
  const canAct = canWrite || canDelete;

  const [filterType, setFilterType] = useState<string>("all");
  const [modal, setModal] = useState<{
    mode: ModalMode;
    field?: CustomField;
  } | null>(null);
  const [deleteConfirm, setDeleteConfirm] = useState<CustomField | null>(null);
  const [modalError, setModalError] = useState<string>("");

  const {
    data: fields = [],
    isLoading,
    error: fieldsError,
  } = useQuery({
    queryKey: ["custom-fields"],
    queryFn: () => customFieldsApi.list(),
  });

  const createMutation = useMutation({
    mutationFn: customFieldsApi.create,
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["custom-fields"] });
      setModal(null);
      setModalError("");
    },
    onError: (e: unknown) => {
      setModalError(formatApiError(e, "Failed to create field"));
    },
  });

  const updateMutation = useMutation({
    mutationFn: ({
      id,
      data,
    }: {
      id: string;
      data: Parameters<typeof customFieldsApi.update>[1];
    }) => customFieldsApi.update(id, data),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["custom-fields"] });
      setModal(null);
      setModalError("");
    },
    onError: (e: unknown) => {
      setModalError(formatApiError(e, "Failed to update field"));
    },
  });

  const deleteMutation = useMutation({
    mutationFn: customFieldsApi.delete,
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["custom-fields"] });
      setDeleteConfirm(null);
    },
  });

  // `base` is the field as read when Edit opened (#3863): the Save sends only
  // what the operator changed against it.
  async function handleSave(form: FieldForm, base?: CustomField) {
    setModalError("");
    if (modal?.mode === "create") {
      createMutation.mutate(customFieldCreatePayload(form));
    } else if (modal?.mode === "edit" && base) {
      const data = changedFields(
        customFieldUpdatePayload(fieldToForm(base)),
        customFieldUpdatePayload(form),
      );
      if (Object.keys(data).length === 0) {
        setModal(null);
        return;
      }
      // The choices go out as one whole list the API stores as sent (#5390):
      // re-read the field and apply only the choices the operator added or
      // removed onto what is stored now.
      if (data.options !== undefined) {
        try {
          const stored = await customFieldsApi.get(base.id);
          const merged = mergeChoices(
            base.options ?? [],
            data.options ?? [],
            stored.options ?? [],
          );
          if (JSON.stringify(merged) === JSON.stringify(stored.options ?? []))
            delete data.options;
          else data.options = merged;
        } catch (e) {
          setModalError(
            e instanceof Error && e.message.startsWith("The choices")
              ? e.message
              : (e as { response?: { status?: number } })?.response?.status ===
                  404
                ? "This custom field no longer exists; it may have been deleted since the dialog opened. Nothing was saved. Close the dialog and refresh the list."
                : "Could not re-read the field to check that nobody else changed its choices, so nothing was saved. Try again.",
          );
          return;
        }
        if (Object.keys(data).length === 0) {
          setModal(null);
          return;
        }
      }
      updateMutation.mutate({ id: base.id, data });
    }
  }

  const displayed =
    filterType === "all"
      ? fields
      : fields.filter((f) => f.resource_type === filterType);

  const grouped = RESOURCE_TYPES.reduce<Record<string, CustomField[]>>(
    (acc, rt) => {
      acc[rt] = displayed.filter((f) => f.resource_type === rt);
      return acc;
    },
    {},
  );

  if (isLoading) {
    return <div className="p-8 text-sm text-muted-foreground">Loading…</div>;
  }

  return (
    <div className="space-y-4 p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <h1 className="text-2xl font-semibold">Custom Fields</h1>
          <p className="text-sm text-muted-foreground">
            Define extra metadata fields for IPAM resources.
          </p>
        </div>
        {canWrite && (
          <button
            onClick={() => {
              setModal({ mode: "create" });
              setModalError("");
            }}
            className="flex shrink-0 items-center gap-2 rounded-md bg-primary px-4 py-2 text-sm font-medium text-primary-foreground hover:bg-primary/90"
          >
            <Plus className="h-4 w-4" />
            New Field
          </button>
        )}
      </div>

      {/* Filter */}
      <div className="flex gap-2">
        <button
          aria-pressed={filterType === "all"}
          onClick={() => setFilterType("all")}
          className={`rounded-md px-3 py-1 text-sm ${filterType === "all" ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:bg-accent"}`}
        >
          All
        </button>
        {RESOURCE_TYPES.filter(
          (rt) =>
            rt !== "ip_space" || fields.some((f) => f.resource_type === rt),
        ).map((rt) => (
          <button
            key={rt}
            aria-pressed={filterType === rt}
            onClick={() => setFilterType(rt)}
            className={`rounded-md px-3 py-1 text-sm ${filterType === rt ? "bg-primary text-primary-foreground" : "text-muted-foreground hover:bg-accent"}`}
          >
            {RESOURCE_LABELS[rt]}
          </button>
        ))}
      </div>

      {fields.length === 0 && (
        <div className="rounded-lg border border-dashed py-12 text-center text-sm text-muted-foreground">
          <ListEmpty error={fieldsError} what="custom fields">
            No custom fields defined yet.
            {canWrite && ' Click "New Field" to add one.'}
          </ListEmpty>
        </div>
      )}

      {RESOURCE_TYPES.map((rt) => {
        const items = grouped[rt];
        if (!items || items.length === 0) return null;
        return (
          <div key={rt} className="rounded-lg border bg-card">
            <div className="border-b px-5 py-3">
              <h2 className="text-sm font-semibold">{RESOURCE_LABELS[rt]}</h2>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full min-w-[640px] text-sm">
                <thead>
                  <tr className="border-b text-xs text-muted-foreground">
                    <th className="px-5 py-2 text-left font-medium">Name</th>
                    <th className="px-5 py-2 text-left font-medium">Label</th>
                    <th className="px-5 py-2 text-left font-medium">Type</th>
                    <th className="px-5 py-2 text-left font-medium">Flags</th>
                    {canAct && (
                      <th className="px-5 py-2 text-right font-medium">
                        Actions
                      </th>
                    )}
                  </tr>
                </thead>
                <tbody className="divide-y">
                  {items.map((field) => (
                    <tr key={field.id} className="hover:bg-muted/30">
                      <td className="px-5 py-2 font-mono text-xs">
                        {field.name}
                      </td>
                      <td className="px-5 py-2">{field.label}</td>
                      <td className="px-5 py-2">
                        <span className="rounded bg-muted px-1.5 py-0.5 text-xs">
                          {FIELD_TYPE_LABELS[field.field_type] ??
                            field.field_type}
                        </span>
                      </td>
                      <td className="px-5 py-2">
                        <div className="flex gap-1">
                          {field.is_required && (
                            <span className="rounded bg-amber-500/10 px-1.5 py-0.5 text-[10px] font-medium text-amber-600">
                              required
                            </span>
                          )}
                          {field.is_searchable && (
                            <span className="rounded bg-blue-500/10 px-1.5 py-0.5 text-[10px] font-medium text-blue-600">
                              searchable
                            </span>
                          )}
                        </div>
                      </td>
                      {canAct && (
                        <td className="px-5 py-2 text-right">
                          <div className="flex justify-end gap-1">
                            {canWrite && (
                              <button
                                onClick={() => {
                                  setModal({ mode: "edit", field });
                                  setModalError("");
                                }}
                                className="rounded p-1 text-muted-foreground hover:bg-accent hover:text-foreground"
                                title="Edit"
                              >
                                <Pencil className="h-3.5 w-3.5" />
                              </button>
                            )}
                            {canDelete && (
                              <button
                                onClick={() => setDeleteConfirm(field)}
                                className="rounded p-1 text-muted-foreground hover:bg-destructive/10 hover:text-destructive"
                                title="Delete"
                              >
                                <Trash2 className="h-3.5 w-3.5" />
                              </button>
                            )}
                          </div>
                        </td>
                      )}
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        );
      })}

      {/* Create/Edit Modal */}
      {modal?.mode === "edit" && modal.field && (
        <EditFieldModal
          field={modal.field}
          onClose={() => setModal(null)}
          onSave={handleSave}
          error={modalError}
          saving={updateMutation.isPending}
        />
      )}
      {modal?.mode === "create" && (
        <FieldModal
          mode="create"
          initial={EMPTY_FORM}
          onClose={() => setModal(null)}
          onSave={(f) => handleSave(f)}
          error={modalError}
          saving={createMutation.isPending}
        />
      )}

      {/* Delete confirm */}
      {deleteConfirm && (
        <DeleteFieldDialog
          field={deleteConfirm}
          pending={deleteMutation.isPending}
          error={
            deleteMutation.error
              ? formatApiError(deleteMutation.error, "Delete failed")
              : null
          }
          onConfirm={() => deleteMutation.mutate(deleteConfirm.id)}
          onClose={() => {
            setDeleteConfirm(null);
            deleteMutation.reset();
          }}
        />
      )}
    </div>
  );
}
