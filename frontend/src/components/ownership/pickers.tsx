import { useQuery } from "@tanstack/react-query";

import { TenantRefusedSelect } from "@/components/tenant-refused";
import { useFieldControl } from "@/components/ui/field";
import {
  customersApi,
  providersApi,
  sitesApi,
  type CustomerListResponse,
} from "@/lib/api";
import { cn } from "@/lib/utils";
import { useOwnershipModules } from "@/hooks/useOwnershipModules";
import { usePermissions } from "@/hooks/usePermissions";
import { useTenantUser } from "@/hooks/useTenantUser";
import { missingCustomerLabel, useReadsEveryCustomer } from "./missingCustomer";

interface PickerProps {
  value: string | null;
  onChange: (id: string | null) => void;
  className?: string;
  disabled?: boolean;
  /** When set, only providers of this kind are listed (e.g. "registrar"). */
  kind?: string;
}

/** What a list held back for want of a grant reports: the server's 403. */
const WITHHELD = { response: { status: 403 } };

/** Whether to send one of the three lists (#6365). Each refusal writes a
 *  `denied` audit row, so a tenant user, whom the API refuses whatever their
 *  roles grant (#6027), and a role with no read on the type are not asked. A
 *  grant on a single row is enough: the list answers it, narrowed (#3039). A
 *  failed permissions read says nothing about the role, so then the server is
 *  asked. ``checking`` is true while the permissions are still being read. */
function useMayList(type: "customer" | "site" | "provider") {
  const tenantUser = useTenantUser();
  const perms = usePermissions();
  const may =
    !tenantUser && (perms.isError || perms.hasAnyGrantFor("read", type));
  return { tenantUser, may, checking: !may && perms.isLoading };
}

// All three pickers use a 60s staleTime + a shared query key so multiple
// modals on the same page share one underlying fetch instead of each
// modal triggering its own list call.

/**
 * The `<option>` an edit form shows for a stored customer the live list does
 * not hold (#3192). A customer in the Trash keeps every row that names it
 * pointing at it, and the update saves while the reference is unchanged, so
 * the form must keep that id selected rather than fall back to its
 * placeholder. Nothing is shown until the list has loaded: a list that failed
 * says nothing about the customer. When the list is truncated (more customers
 * than one page) the id may simply be on a later page, so it is named as the
 * current customer, not as one in the Trash; so is one missing from a list
 * narrowed to the caller's per-customer grants (#3506).
 */
export function MissingCustomerOption({
  customerId,
  list,
}: {
  customerId: string | null | undefined;
  list: { isSuccess: boolean; data?: CustomerListResponse; error?: unknown };
}) {
  const readsEvery = useReadsEveryCustomer();
  const label = missingCustomerLabel(customerId, list, readsEvery);
  return label ? <option value={customerId!}>{label}</option> : null;
}

export function CustomerPicker({
  value,
  onChange,
  className,
  disabled,
}: PickerProps) {
  const fieldControl = useFieldControl();
  const show = useOwnershipModules().customer;
  const { tenantUser, may, checking } = useMayList("customer");
  const list = useQuery({
    queryKey: ["customers-picker"],
    queryFn: () => customersApi.list({ limit: 500 }),
    staleTime: 60_000,
    enabled: show && may,
  });
  if (!show) return null;
  if (tenantUser)
    return <TenantRefusedSelect className={className} linked={!!value} />;
  const items = list.data?.items ?? [];
  return (
    <select
      {...fieldControl}
      className={className}
      value={value ?? ""}
      onChange={(e) => onChange(e.target.value || null)}
      disabled={disabled}
    >
      <option value="">— None —</option>
      <MissingCustomerOption
        customerId={value}
        // Not asked: the stored customer is still named, as after a
        // refusal (#3527).
        list={may || checking ? list : { isSuccess: false, error: WITHHELD }}
      />
      {items.map((c) => (
        <option key={c.id} value={c.id}>
          {c.name}
          {c.account_number ? ` · ${c.account_number}` : ""}
        </option>
      ))}
    </select>
  );
}

export function SitePicker({
  value,
  onChange,
  className,
  disabled,
}: PickerProps) {
  const fieldControl = useFieldControl();
  const show = useOwnershipModules().site;
  const { tenantUser, may, checking } = useMayList("site");
  const { data, isLoading } = useQuery({
    queryKey: ["sites-picker"],
    queryFn: () => sitesApi.list({ limit: 500 }),
    staleTime: 60_000,
    enabled: show && may,
  });
  if (!show) return null;
  if (tenantUser)
    return <TenantRefusedSelect className={className} linked={!!value} />;
  const items = data?.items ?? [];
  // A site the list cannot hold (the caller may not read sites, #3904, or it
  // sits past the first page) keeps its value, named as the current site,
  // instead of the select drawing "None" over a link the record has. Nothing
  // is shown while the list is still loading.
  const missing =
    !!value && !isLoading && !checking && !items.some((s) => s.id === value);
  return (
    <select
      {...fieldControl}
      className={className}
      value={value ?? ""}
      onChange={(e) => onChange(e.target.value || null)}
      disabled={disabled}
    >
      <option value="">— None —</option>
      {missing && <option value={value!}>(current site)</option>}
      {items.map((s) => (
        <option key={s.id} value={s.id}>
          {s.name}
          {s.code ? ` (${s.code})` : ""}
        </option>
      ))}
    </select>
  );
}

export function ProviderPicker({
  value,
  onChange,
  className,
  disabled,
  kind,
}: PickerProps) {
  const fieldControl = useFieldControl();
  const show = useOwnershipModules().provider;
  const { tenantUser, may } = useMayList("provider");
  const { data } = useQuery({
    queryKey: ["providers-picker"],
    queryFn: () => providersApi.list({ limit: 500 }),
    staleTime: 60_000,
    enabled: show && may,
  });
  if (!show) return null;
  if (tenantUser)
    return <TenantRefusedSelect className={className} linked={!!value} />;
  const items = (data?.items ?? []).filter((p) => !kind || p.kind === kind);
  return (
    <select
      {...fieldControl}
      className={className}
      value={value ?? ""}
      onChange={(e) => onChange(e.target.value || null)}
      disabled={disabled}
    >
      <option value="">— None —</option>
      {items.map((p) => (
        <option key={p.id} value={p.id}>
          {p.name}
          {!kind ? ` · ${p.kind}` : ""}
        </option>
      ))}
    </select>
  );
}

// ── Chips ────────────────────────────────────────────────────────────
//
// Tiny inline badges rendered alongside resource names in list / tree
// views. Each takes the FK id and resolves to the row's display name
// via the same shared queries the pickers use, so multiple chips on
// one page share one fetch.
//
// Chips for a module that is off render nothing and fetch nothing (#4101):
// the stored id stays on the row, the detail views just do not name an
// entity the operator turned the feature off for.
//
// Returns null when the id is null OR when the lookup hasn't loaded
// yet — saves a render-flash and keeps row heights stable. A customer id
// a complete list read with type-wide customer read does not hold is a
// customer in the Trash (#3506): the chip says so rather than vanishing.

const chipBaseCls =
  "inline-flex items-center rounded border px-1.5 py-0.5 text-[10px] font-medium";

export function CustomerChip({
  customerId,
  className,
}: {
  customerId: string | null | undefined;
  className?: string;
}) {
  const show = useOwnershipModules().customer;
  const { may } = useMayList("customer");
  const list = useQuery({
    queryKey: ["customers-picker"],
    queryFn: () => customersApi.list({ limit: 500 }),
    staleTime: 60_000,
    enabled: show && !!customerId && may,
  });
  const readsEvery = useReadsEveryCustomer();
  if (!customerId || !show) return null;
  const c = (list.data?.items ?? []).find((x) => x.id === customerId);
  if (!c) {
    // Only a complete, unnarrowed list can say Trash; a truncated one, or one
    // narrowed to the caller's per-customer grants, shows nothing.
    if (
      missingCustomerLabel(customerId, list, readsEvery) !==
      "(customer in Trash)"
    )
      return null;
    return (
      <span
        className={cn(
          chipBaseCls,
          "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300",
          className,
        )}
        title="This customer is in the Trash; it is still linked here"
      >
        (customer in Trash)
      </span>
    );
  }
  return (
    <span
      className={cn(
        chipBaseCls,
        "border-sky-500/40 bg-sky-500/10 text-sky-700 dark:text-sky-300",
        className,
      )}
      title={`Customer: ${c.name}`}
    >
      {c.name}
    </span>
  );
}

export function SiteChip({
  siteId,
  className,
}: {
  siteId: string | null | undefined;
  className?: string;
}) {
  const show = useOwnershipModules().site;
  const { may } = useMayList("site");
  const { data } = useQuery({
    queryKey: ["sites-picker"],
    queryFn: () => sitesApi.list({ limit: 500 }),
    staleTime: 60_000,
    enabled: show && !!siteId && may,
  });
  if (!siteId || !show) return null;
  const s = (data?.items ?? []).find((x) => x.id === siteId);
  if (!s) return null;
  const label = s.code || s.name;
  return (
    <span
      className={cn(
        chipBaseCls,
        "border-violet-500/40 bg-violet-500/10 text-violet-700 dark:text-violet-300",
        className,
      )}
      title={`Site: ${s.name}${s.code ? ` (${s.code})` : ""}`}
    >
      {label}
    </span>
  );
}

export function ProviderChip({
  providerId,
  className,
}: {
  providerId: string | null | undefined;
  className?: string;
}) {
  const show = useOwnershipModules().provider;
  const { may } = useMayList("provider");
  const { data } = useQuery({
    queryKey: ["providers-picker"],
    queryFn: () => providersApi.list({ limit: 500 }),
    staleTime: 60_000,
    enabled: show && !!providerId && may,
  });
  if (!providerId || !show) return null;
  const p = (data?.items ?? []).find((x) => x.id === providerId);
  if (!p) return null;
  return (
    <span
      className={cn(
        chipBaseCls,
        "border-amber-500/40 bg-amber-500/10 text-amber-700 dark:text-amber-300",
        className,
      )}
      title={`Provider: ${p.name} (${p.kind})`}
    >
      {p.name}
    </span>
  );
}
