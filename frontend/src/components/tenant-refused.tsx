import { useFieldControl } from "@/components/ui/field";
import { NOT_FOR_TENANT_USERS } from "@/hooks/useTenantUser";

/** What a tenant user is shown in place of a list the API refuses them, so
 *  the refused read is not drawn as "None" (#6027). */
export function TenantRefusedNote({ what }: { what: string }) {
  return (
    <p className="py-1 text-xs text-muted-foreground">
      {what} not available to tenant users.
    </p>
  );
}

/** A picker whose list the API refuses every tenant user (#6027): disabled,
 *  so the form keeps the stored link (never a clear). */
export function TenantRefusedSelect({
  linked,
  linkedLabel = "Linked (not available to tenant users)",
  ...rest
}: {
  linked: boolean;
  linkedLabel?: string;
} & Omit<React.SelectHTMLAttributes<HTMLSelectElement>, "value">) {
  const fieldControl = useFieldControl();
  return (
    <select
      {...fieldControl}
      {...rest}
      value={linked ? "linked" : ""}
      disabled
      title={NOT_FOR_TENANT_USERS}
    >
      {linked ? (
        <option value="linked">{linkedLabel}</option>
      ) : (
        <option value="">{NOT_FOR_TENANT_USERS}</option>
      )}
    </select>
  );
}
