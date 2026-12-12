import { Link } from "react-router-dom";
import { useQuery } from "@tanstack/react-query";
import { applianceTlsApi } from "@/lib/api";
import { useModuleOn } from "@/hooks/useModuleOn";

/**
 * #5071 — what Appliance → Fleet keeps of the certificate store: the
 * certificate nginx serves for the Web UI, its expiry, and a link to the
 * Certificates page where the store itself now lives.
 */
export function WebUiCertificateCard() {
  // #5372 — name Let's Encrypt only while the ACME module is on (#5070).
  const acmeOn = useModuleOn("security.certificates");
  const { data, isLoading, error } = useQuery({
    queryKey: ["appliance", "tls"],
    queryFn: applianceTlsApi.list,
  });
  const active = (data ?? []).find((c) => c.is_active);
  return (
    <div className="space-y-3">
      <h2 className="text-base font-semibold">Web UI Certificate</h2>
      <div className="rounded-md border bg-card p-4 text-sm">
        {isLoading ? (
          <p className="text-muted-foreground">Loading…</p>
        ) : error ? (
          <p className="text-muted-foreground">
            The served certificate could not be read.
          </p>
        ) : active ? (
          <dl className="grid grid-cols-[8rem_1fr] gap-y-1">
            <dt className="text-muted-foreground">Serving</dt>
            <dd>
              <span>{active.name}</span> ({active.subject_cn})
            </dd>
            <dt className="text-muted-foreground">SHA-256</dt>
            <dd className="break-all font-mono text-xs">
              {active.fingerprint_sha256 ?? "—"}
            </dd>
            <dt className="text-muted-foreground">Expires</dt>
            <dd>
              {active.valid_to
                ? new Date(active.valid_to).toLocaleDateString()
                : "—"}
            </dd>
          </dl>
        ) : (
          <p className="text-muted-foreground">No certificate is active.</p>
        )}
      </div>
      <p className="text-xs text-muted-foreground">
        {acmeOn
          ? "Upload, CSR, Let's Encrypt, activate and delete"
          : "Upload, CSR, activate and delete"}{" "}
        are on the{" "}
        <Link to="/admin/certificates" className="text-primary hover:underline">
          Certificates
        </Link>{" "}
        page.
      </p>
    </div>
  );
}
