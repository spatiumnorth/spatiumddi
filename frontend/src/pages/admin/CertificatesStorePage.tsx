import { FileKey } from "lucide-react";
import { usePermissions } from "@/hooks/usePermissions";
import { CertificatesTab } from "@/pages/appliance/CertificatesTab";

/**
 * #5071 — the TLS certificate store as a top-level page.
 *
 * It used to live under Appliance → Fleet, but the store is not appliance
 * only: DNS server groups pick their DoT / DoH / DoQ certificate from it on
 * every install type, and Docker Compose / Kubernetes have no appliance
 * surface to look under. The REST API (``/appliance/tls``) and the
 * permissions (``certificate_store``) are unchanged.
 *
 * Reached by URL without a read grant, the page says so instead of mounting
 * the store, whose list would 403 under an "Upload certificate" button.
 * The grants mirror the server's ``require_certificate_store("read")``.
 */
export function CertificatesStorePage() {
  const { can, unanswered } = usePermissions();
  const canRead = can("read", "certificate_store") || can("read", "appliance");
  return (
    <div className="mx-auto max-w-5xl space-y-4 p-6">
      <div className="flex items-center gap-2">
        <FileKey className="h-5 w-5 text-muted-foreground" />
        <h1 className="text-lg font-semibold">Certificates</h1>
      </div>
      {canRead ? (
        <CertificatesTab />
      ) : (
        <p
          role="alert"
          className="rounded-md border bg-muted/40 p-4 text-sm text-muted-foreground"
        >
          {unanswered ??
            "Your role cannot read the certificate store. It needs read on certificate_store (or on appliance)."}
        </p>
      )}
    </div>
  );
}
