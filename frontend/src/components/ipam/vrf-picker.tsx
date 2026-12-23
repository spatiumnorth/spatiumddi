import { useQuery } from "@tanstack/react-query";

import { useFieldControl } from "@/components/ui/field";
import { TenantRefusedSelect } from "@/components/tenant-refused";
import { usePermissions } from "@/hooks/usePermissions";
import { useTenantUser } from "@/hooks/useTenantUser";
import { vrfsApi, type VRF } from "@/lib/api";

interface VrfPickerProps {
  value: string | null;
  onChange: (vrfId: string | null) => void;
  className?: string;
  disabled?: boolean;
}

/** Single-select dropdown bound to the VRF list. NULL = "no VRF". */
export function VrfPicker({
  value,
  onChange,
  className,
  disabled,
}: VrfPickerProps) {
  const fieldControl = useFieldControl();
  // The list route needs read on "vrf"; without it the list is never
  // asked (#3451) and the picker says why instead of offering only "None".
  const perms = usePermissions();
  // The list also refuses every tenant user, whatever their roles (#6027).
  const tenantUser = useTenantUser();
  const canRead = !tenantUser && perms.can("read", "vrf");
  const { data } = useQuery({
    queryKey: ["vrfs-picker"],
    queryFn: () => vrfsApi.list(),
    staleTime: 60_000,
    enabled: canRead,
  });
  const vrfs = data ?? [];

  if (tenantUser) {
    return <TenantRefusedSelect className={className} linked={!!value} />;
  }

  if (!canRead) {
    // Permissions not read yet, or the read failed, is not a role without
    // the grant (#3546): say so, still disabled so the unchanged id is sent
    // back.
    if (perms.unanswered) {
      return (
        <select
          {...fieldControl}
          className={className}
          value={value ? "linked" : ""}
          disabled
          title={perms.unanswered}
        >
          <option value="">
            {perms.isError
              ? "— permissions could not be read —"
              : "— checking permissions —"}
          </option>
          {value && (
            <option value="linked">
              {perms.isError
                ? "Linked (could not be read)"
                : "Linked (kept as is)"}
            </option>
          )}
        </select>
      );
    }
    // Disabled, so the form still sends the unchanged id (never a clear).
    return (
      <select
        {...fieldControl}
        className={className}
        value={value ? "linked" : ""}
        disabled
        title="Your role cannot read VRFs, so this cannot be changed here."
      >
        <option value="">— None —</option>
        {value && (
          <option value="linked">Linked (not visible to your role)</option>
        )}
      </select>
    );
  }

  return (
    <select
      {...fieldControl}
      className={className}
      value={value ?? ""}
      onChange={(e) => onChange(e.target.value || null)}
      disabled={disabled}
    >
      <option value="">— None —</option>
      {vrfs.map((v: VRF) => (
        <option key={v.id} value={v.id}>
          {v.name}
          {v.route_distinguisher ? ` — RD ${v.route_distinguisher}` : ""}
        </option>
      ))}
    </select>
  );
}
