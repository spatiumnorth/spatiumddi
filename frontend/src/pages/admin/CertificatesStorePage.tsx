import { FileKey } from "lucide-react";
import { CertificatesTab } from "@/pages/appliance/CertificatesTab";

/**
 * #5071 — the TLS certificate store as a top-level page.
 *
 * It used to live under Appliance → Fleet, but the store is not appliance
 * only: DNS server groups pick their DoT / DoH / DoQ certificate from it on
 * every install type, and Docker Compose / Kubernetes have no appliance
 * surface to look under. The REST API (``/appliance/tls``) and the
 * permissions (``certificate_store``) are unchanged.
 */
export function CertificatesStorePage() {
  return (
    <div className="mx-auto max-w-5xl space-y-4 p-6">
      <div className="flex items-center gap-2">
        <FileKey className="h-5 w-5 text-muted-foreground" />
        <h1 className="text-lg font-semibold">Certificates</h1>
      </div>
      <CertificatesTab />
    </div>
  );
}
