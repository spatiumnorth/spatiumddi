import { useQuery } from "@tanstack/react-query";

import { useModuleOn } from "@/hooks/useModuleOn";
import { usePermissions } from "@/hooks/usePermissions";
import { tenantsApi, type IPSpace } from "@/lib/api";

/** A space's option text in a picker: its name, plus the tenant that owns it
 *  ("Corporate — tenant: Acme"). Two tenants can each own a space called
 *  "Corporate", and the install's own can share the name too (#5922). */
export function spaceOptionLabel(
  space: Pick<IPSpace, "name" | "tenant_id">,
  tenantNames: Map<string, string>,
  allSpaces: Pick<IPSpace, "id" | "name">[] = [],
): string {
  if (!space.tenant_id) return space.name;
  const tenant = tenantNames.get(space.tenant_id);
  if (tenant) return `${space.name} — tenant: ${tenant}`;
  // A caller who cannot read tenant names still gets a tell-apart marker when
  // the name alone is ambiguous: the tenant id is on the space row already.
  const twins = allSpaces.filter((s) => s.name === space.name).length > 1;
  return twins
    ? `${space.name} — tenant ${space.tenant_id.slice(0, 8)}`
    : space.name;
}

/** Tenant id -> name, for labelling spaces. Same gate as TenantChip: only a
 *  superadmin can read the tenant list, and a tenant user's every space is
 *  their own, so anyone else gets an empty map (and no request). */
export function useTenantNames(): Map<string, string> {
  const on = useModuleOn("ipam.tenants");
  const { isSuperadmin } = usePermissions();
  const list = useQuery({
    queryKey: ["tenants"],
    queryFn: () => tenantsApi.list(),
    staleTime: 60_000,
    enabled: on && isSuperadmin,
  });
  return new Map((list.data ?? []).map((t) => [t.id, t.name]));
}
