import { certNoteForReader } from "./certNote";
import { useModuleOn } from "@/hooks/useModuleOn";
import { copyOrAlert } from "@/lib/clipboard";
import { useEffect, useId, useMemo, useRef, useState } from "react";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { Link } from "react-router-dom";
import {
  AlertCircle,
  CheckCircle2,
  Copy,
  Download,
  FilePlus2,
  Globe,
  KeyRound,
  Loader2,
  Lock,
  Plus,
  RefreshCw,
  ShieldCheck,
  Trash2,
  Upload,
  XCircle,
} from "lucide-react";

import {
  type CertificateActivationRisk,
  ACME_DIRECTORY_PRESETS,
  applianceAcmeApi,
  applianceApi,
  applianceSystemApi,
  applianceTlsApi,
  type ACMEDomainResolution,
  type AcmeChallengeType,
  type AcmeOrder,
  type ApplianceCertificate,
  type CSRKeyType,
  type CertificateSource,
  formatApiError,
  versionApi,
} from "@/lib/api";
import { type PreviewRequest, usePreviewResult } from "@/lib/previewResult";
import { Modal, ModalTabs } from "@/components/ui/modal";
import { ConfirmModal } from "@/components/ui/confirm-modal";
import { HeaderButton } from "@/components/ui/header-button";
import { useFeatureModules } from "@/hooks/useFeatureModules";
import { permissionGate, usePermissions } from "@/hooks/usePermissions";
import { NEEDS_APPLIANCE_ADMIN } from "@/hooks/useApplianceAdmin";
import { FormError } from "@/components/ui/form-error";

/** #3067 — the store's own permission. Each store route also accepts the
 *  `appliance` grant it took before (`admin` for a write or delete). */
const NEEDS_STORE_WRITE =
  "Requires write permission on the TLS certificate store (certificate_store)";
const NEEDS_STORE_DELETE =
  "Requires delete permission on the TLS certificate store (certificate_store)";

/**
 * Phase 4b.1 + 4b.3 — Web UI Certificate management tab.
 *
 * Surfaces:
 *   - list of certs + CSR-pending rows in the DB; active row pinned
 *     to the top
 *   - "Upload" path (4b.1): paste cert + key PEM, save, optionally
 *     activate
 *   - "Generate CSR" path (4b.3): the appliance generates a private
 *     key locally (never leaves the server), builds + signs a CSR
 *     against operator-supplied subject + SANs, and surfaces the CSR
 *     PEM for the operator to copy / download. When the CA returns
 *     the signed cert, operator pastes it back via the row's "Paste
 *     signed cert" action.
 *   - Activate (non-pending rows only) / Delete (non-active rows only)
 *
 * Phase 4b.4 will add "Issue via Let's Encrypt"; 4b.5 will pre-populate
 * a self-signed default on first boot.
 */
export function CertificatesTab() {
  const qc = useQueryClient();
  // #3061 — off-appliance (Docker Compose / Kubernetes) the store is the
  // same, but there is no appliance nginx to activate a cert on, so the
  // activation controls and the Active badge go away.
  //
  // #3067 — which install this is comes from the public `/version`, never
  // from `/appliance/info`: that needs read on `appliance`, and a
  // store-only caller (a DNS Editor) gets 403 there. Reading the refusal as
  // "not an appliance" hid the served cert's Active badge and enabled its
  // Delete. Until `/version` answers, treat the install as an appliance:
  // an unknown answer must never unlock the served certificate.
  const { data: versionInfo } = useQuery({
    queryKey: ["version"],
    queryFn: versionApi.get,
    staleTime: 5 * 60 * 1000,
  });
  const isApplianceHost = versionInfo?.appliance_mode !== false;
  const [uploadOpen, setUploadOpen] = useState(false);
  const [csrOpen, setCsrOpen] = useState(false);
  const [acmeOpen, setAcmeOpen] = useState(false);
  const [csrViewing, setCsrViewing] = useState<ApplianceCertificate | null>(
    null,
  );
  const [importTarget, setImportTarget] = useState<ApplianceCertificate | null>(
    null,
  );
  const [deleteTarget, setDeleteTarget] = useState<ApplianceCertificate | null>(
    null,
  );

  // #438 — the whole ACME surface is gated on the "security.certificates"
  // feature module; hide the Issue button (and its modal) when it's off.
  const { enabled: moduleEnabled } = useFeatureModules();
  const acmeModuleOn = moduleEnabled("security.certificates");
  const { isSuperadmin } = usePermissions();

  // #3067 — what the store's routes check. Making a cert the Web UI cert
  // (Activate, or "Use it as this appliance's Web UI certificate" on an
  // upload, a signed-CSR paste or an ACME issue)
  // deploys it to nginx and stays on `admin` on `appliance`.
  const { can } = usePermissions();
  const applianceAdmin = can("admin", "appliance");
  const canActivate = isApplianceHost && applianceAdmin;
  const writeGate = permissionGate(
    applianceAdmin || can("write", "certificate_store"),
    NEEDS_STORE_WRITE,
  );
  const deleteGate = permissionGate(
    applianceAdmin || can("delete", "certificate_store"),
    NEEDS_STORE_DELETE,
  );

  const { data, isLoading, error } = useQuery({
    queryKey: ["appliance", "tls"],
    queryFn: applianceTlsApi.list,
  });

  const invalidate = () =>
    qc.invalidateQueries({ queryKey: ["appliance", "tls"] });

  const activate = useMutation({
    mutationFn: applianceTlsApi.activate,
    onSuccess: invalidate,
  });
  // #7305 — Activate asks first when it would lock appliances out. Read at
  // the click, so the answer is the current one; a failed read does not stand
  // in the way.
  const [riskyActivate, setRiskyActivate] = useState<{
    cert: ApplianceCertificate;
    risk: CertificateActivationRisk;
  } | null>(null);
  const requestActivate = async (cert: ApplianceCertificate) => {
    const risk = await qc
      .fetchQuery({ ...activationRiskQuery, staleTime: 0, retry: false })
      .catch(() => null);
    if (risk?.stranded_appliances.length) setRiskyActivate({ cert, risk });
    else activate.mutate(cert.id);
  };
  const remove = useMutation({
    mutationFn: applianceTlsApi.remove,
    onSuccess: () => {
      invalidate();
      setDeleteTarget(null);
    },
  });

  return (
    <div className="mx-auto max-w-4xl space-y-4">
      <div className="flex flex-col gap-3 sm:flex-row sm:items-start sm:justify-between">
        <div>
          <h2 className="flex items-center gap-2 text-base font-semibold">
            <ShieldCheck className="h-4 w-4 text-muted-foreground" />
            {isApplianceHost ? "Web UI Certificate" : "TLS certificates"}
          </h2>
          {isApplianceHost ? (
            <p className="mt-1 text-xs text-muted-foreground">
              The certificate nginx serves on the appliance's HTTPS frontend.{" "}
              {writeGate.disabled
                ? "A user with write permission on the TLS certificate store can upload a PEM cert + private key from an existing CA, or generate a CSR locally (key stays on the server) and bring back the signed cert."
                : "Upload a PEM cert + private key from an existing CA, or generate a CSR locally (key stays on the server) and bring back the signed cert."}{" "}
              DNS server groups pick their DoT / DoH / DoQ certificate from here
              too. Activating a certificate makes nginx serve it for this
              console; adding one does not, unless you ask for it.
            </p>
          ) : (
            <p className="mt-1 text-xs text-muted-foreground">
              The certificate store. DNS server groups pick a certificate from
              here for DNS-over-TLS / DNS-over-HTTPS / DNS-over-QUIC.{" "}
              {writeGate.disabled
                ? `A user with write permission on the TLS certificate store can upload a PEM cert + private key, generate a CSR locally (key stays on the server)${acmeModuleOn ? ", or issue one with Let's Encrypt" : ""}.`
                : `Upload a PEM cert + private key, generate a CSR locally (key stays on the server)${acmeModuleOn ? ", or issue one with Let's Encrypt" : ""}.`}{" "}
              This install does not terminate TLS itself, so certificates here
              are not served as a Web UI certificate; put one on your own
              reverse proxy or ingress.
            </p>
          )}
          <AcmeNote
            on={acmeModuleOn}
            canToggle={isSuperadmin}
            canWrite={!writeGate.disabled}
          />
        </div>
        <div className="flex flex-wrap gap-2 sm:shrink-0 sm:justify-end">
          {acmeModuleOn && (
            <HeaderButton
              icon={ShieldCheck}
              onClick={() => setAcmeOpen(true)}
              title="Request a CA-trusted cert from Let's Encrypt via DNS-01"
              {...writeGate}
            >
              Issue via Let's Encrypt
            </HeaderButton>
          )}
          <button
            type="button"
            onClick={() => setCsrOpen(true)}
            {...writeGate}
            className="inline-flex items-center gap-1.5 rounded-md border bg-background px-3 py-1.5 text-sm font-medium hover:bg-accent disabled:cursor-not-allowed disabled:opacity-50"
          >
            <FilePlus2 className="h-3.5 w-3.5" />
            Generate CSR
          </button>
          <button
            type="button"
            onClick={() => setUploadOpen(true)}
            {...writeGate}
            className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-primary-foreground hover:bg-primary/90 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Plus className="h-3.5 w-3.5" />
            Upload certificate
          </button>
        </div>
      </div>

      {acmeModuleOn && <AcmeStatusBlock />}

      {error && (
        <FormError className="rounded-md border border-destructive/50 bg-destructive/10 p-3 text-sm text-destructive">
          Failed to load certificates: {formatApiError(error)}
        </FormError>
      )}

      {activate.error && !riskyActivate && (
        <FormError className="rounded-md border border-destructive/50 bg-destructive/10 p-3 text-sm text-destructive">
          The certificate was not activated: {extractError(activate.error)}
        </FormError>
      )}

      {isLoading ? (
        <div className="py-12 text-center text-sm text-muted-foreground">
          Loading…
        </div>
      ) : !data || data.length === 0 ? (
        <EmptyState
          isApplianceHost={isApplianceHost}
          acmeModuleOn={acmeModuleOn}
          canWrite={!writeGate.disabled}
        />
      ) : (
        <div className="space-y-3">
          {data.map((cert) => (
            <CertificateCard
              key={cert.id}
              cert={cert}
              isApplianceHost={isApplianceHost}
              canActivate={applianceAdmin}
              writeGate={writeGate}
              deleteGate={deleteGate}
              onActivate={() => void requestActivate(cert)}
              onDelete={() => setDeleteTarget(cert)}
              onViewCsr={() => setCsrViewing(cert)}
              onPasteCert={() => setImportTarget(cert)}
              activating={activate.isPending && activate.variables === cert.id}
            />
          ))}
        </div>
      )}

      {uploadOpen && (
        <UploadCertificateModal
          canActivate={canActivate}
          onClose={() => setUploadOpen(false)}
          onSuccess={() => {
            setUploadOpen(false);
            invalidate();
          }}
        />
      )}

      {csrOpen && (
        <GenerateCsrModal
          onClose={() => setCsrOpen(false)}
          onSuccess={(newRow) => {
            setCsrOpen(false);
            invalidate();
            // Pop the CSR-viewer immediately so the operator can copy
            // the PEM they just generated.
            setCsrViewing(newRow);
          }}
        />
      )}

      {csrViewing && (
        <ViewCsrModal
          cert={csrViewing}
          pasteGate={writeGate}
          onClose={() => setCsrViewing(null)}
          onPasteCertNow={() => {
            const target = csrViewing;
            setCsrViewing(null);
            setImportTarget(target);
          }}
        />
      )}

      {importTarget && (
        <ImportSignedCertModal
          canActivate={canActivate}
          cert={importTarget}
          onClose={() => setImportTarget(null)}
          onSuccess={() => {
            setImportTarget(null);
            invalidate();
          }}
        />
      )}

      {acmeOpen && (
        <AcmeIssueModal
          isApplianceHost={isApplianceHost}
          canActivate={canActivate}
          onClose={() => setAcmeOpen(false)}
          onIssued={() => {
            setAcmeOpen(false);
            // The Celery task lands a new letsencrypt cert when the order
            // turns valid — refresh both the cert list and the status block.
            invalidate();
            qc.invalidateQueries({ queryKey: ["appliance", "acme", "orders"] });
          }}
        />
      )}

      <ConfirmModal
        open={riskyActivate !== null}
        title="Activate and lock appliances out?"
        message={
          riskyActivate && <ActivationRiskText risk={riskyActivate.risk} />
        }
        confirmLabel="Activate anyway"
        tone="destructive"
        onClose={() => {
          setRiskyActivate(null);
          activate.reset();
        }}
        onConfirm={() =>
          riskyActivate &&
          activate.mutate(riskyActivate.cert.id, {
            onSuccess: () => setRiskyActivate(null),
          })
        }
        loading={activate.isPending}
        error={activate.error ? extractError(activate.error) : null}
      />

      <ConfirmModal
        open={deleteTarget !== null}
        title="Delete certificate"
        message={
          deleteTarget && (
            <span>
              Delete{" "}
              <span className="font-mono text-foreground">
                {deleteTarget.name}
              </span>
              ?
              {deleteTarget.pending ? (
                <>
                  {" "}
                  This is a CSR-pending row — the generated private key will be
                  lost. If the CA later issues a cert against this CSR you won't
                  be able to import it.
                </>
              ) : (
                <> This cannot be undone. The PEM and private key are wiped.</>
              )}
            </span>
          )
        }
        confirmLabel="Delete"
        tone="destructive"
        onClose={() => {
          setDeleteTarget(null);
          remove.reset();
        }}
        onConfirm={() => deleteTarget && remove.mutate(deleteTarget.id)}
        loading={remove.isPending}
        error={remove.error ? extractError(remove.error) : null}
      />
    </div>
  );
}

/** #5070 — what Let's Encrypt needs (module on) or how to get it (off). */
function AcmeNote({
  on,
  canToggle,
  canWrite,
}: {
  on: boolean;
  canToggle: boolean;
  canWrite: boolean;
}) {
  if (!on) {
    // The page is /admin/features; the sidebar calls it "Features &
    // Integrations", and toggling a module takes a superadmin.
    const where =
      "Features & Integrations → Certificates (ACME / Let's Encrypt)";
    return (
      <p className="mt-1 text-xs text-muted-foreground">
        To issue a certificate from Let's Encrypt,{" "}
        {canToggle ? (
          <>
            turn on{" "}
            <Link to="/admin/features" className="underline">
              {where}
            </Link>
          </>
        ) : (
          <>
            a superadmin has to turn on <strong>{where}</strong>
          </>
        )}
        .
      </p>
    );
  }
  // The built-in client writes the challenge TXT at _acme-challenge.<name>
  // in the SpatiumDDI or cloud-driver zone that covers <name>; it does not
  // follow a CNAME (services/acme_client/dns01.py), so a delegated
  // _acme-challenge is the manual-TXT case, not an automatic one.
  return (
    <p className="mt-1 text-xs text-muted-foreground">
      Let's Encrypt only issues for names under a domain you own in public DNS:
      it checks the challenge from the internet. SpatiumDDI publishes the{" "}
      <code>_acme-challenge</code> TXT record itself when it serves that zone
      publicly or manages it through a cloud DNS provider; otherwise you publish
      it yourself (manual challenge). For an internal-only name (
      <code>.lan</code>, <code>.internal</code>, a domain you don't own),{" "}
      {/* #5099: Generate CSR takes write on the store. */}
      {canWrite
        ? "generate a CSR here and sign it with your own CA."
        : "a user with write permission on the TLS certificate store can generate a CSR here for your own CA to sign."}
    </p>
  );
}

function EmptyState({
  isApplianceHost,
  acmeModuleOn,
  canWrite,
}: {
  isApplianceHost: boolean;
  acmeModuleOn: boolean;
  canWrite: boolean;
}) {
  // #5099 — the buttons above take write on the store; a reader without it
  // is told who may rather than to use them. #5070 — Let's Encrypt is offered
  // only while its module is on.
  const le = acmeModuleOn ? ", or issue one with Let's Encrypt" : "";
  const body = canWrite
    ? isApplianceHost
      ? "Use the buttons above to upload an existing cert + key, or generate a CSR so a CA can sign a fresh cert for this appliance. Until you activate something, nginx serves the self-signed default the appliance generated on first boot."
      : `Use the buttons above to upload an existing cert + key, generate a CSR so a CA can sign one${le}.`
    : isApplianceHost
      ? "A user with write permission on the TLS certificate store can upload an existing cert + key, or generate a CSR so a CA can sign a fresh cert for this appliance. Until a certificate is activated, nginx serves the self-signed default the appliance generated on first boot."
      : `A user with write permission on the TLS certificate store can upload an existing cert + key, generate a CSR so a CA can sign one${le}.`;
  return (
    <div className="rounded-lg border border-dashed bg-muted/30 px-6 py-12 text-center">
      <ShieldCheck className="mx-auto h-8 w-8 text-muted-foreground/50" />
      <h3 className="mt-3 text-sm font-medium">No certificates yet</h3>
      <p className="mt-1 text-xs text-muted-foreground">{body}</p>
    </div>
  );
}

function CertificateCard({
  cert,
  onActivate,
  onDelete,
  onViewCsr,
  onPasteCert,
  activating,
  isApplianceHost,
  canActivate,
  writeGate,
  deleteGate,
}: {
  isApplianceHost: boolean;
  canActivate: boolean;
  writeGate: { disabled?: boolean; title?: string };
  deleteGate: { disabled?: boolean; title?: string };
  cert: ApplianceCertificate;
  onActivate: () => void;
  onDelete: () => void;
  onViewCsr: () => void;
  onPasteCert: () => void;
  activating: boolean;
}) {
  const acmeOn = useModuleOn("security.certificates");
  const expiresInDays =
    cert.valid_to !== null
      ? Math.floor(
          (new Date(cert.valid_to).getTime() - Date.now()) / 86_400_000,
        )
      : null;
  const expiryTone =
    expiresInDays === null
      ? "text-muted-foreground"
      : expiresInDays < 0
        ? "text-destructive"
        : expiresInDays < 14
          ? "text-amber-600 dark:text-amber-400"
          : expiresInDays < 30
            ? "text-amber-500"
            : "text-muted-foreground";

  const expiryLabel =
    expiresInDays === null
      ? "—"
      : expiresInDays < 0
        ? `expired ${Math.abs(expiresInDays)}d ago`
        : `expires in ${expiresInDays}d`;

  return (
    <div
      className={`rounded-lg border bg-card p-4 shadow-sm ${
        isApplianceHost && cert.is_active
          ? "ring-1 ring-primary/40"
          : cert.pending
            ? "ring-1 ring-amber-500/30 bg-amber-500/[0.03]"
            : ""
      }`}
    >
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            <h3 className="truncate text-sm font-semibold">{cert.name}</h3>
            {isApplianceHost && cert.is_active && (
              <span className="inline-flex items-center gap-1 rounded-full bg-primary/10 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-primary">
                <CheckCircle2 className="h-3 w-3" />
                Active
              </span>
            )}
            {cert.pending && (
              <span className="inline-flex items-center gap-1 rounded-full bg-amber-500/15 px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-amber-700 dark:text-amber-400">
                <KeyRound className="h-3 w-3" />
                Awaiting signed cert
              </span>
            )}
            <SourceBadge source={cert.source} />
          </div>

          <dl className="mt-3 grid grid-cols-1 gap-x-4 gap-y-1 text-xs sm:grid-cols-2">
            <Field label="Subject" value={cert.subject_cn} mono />
            <Field
              label="Issuer"
              value={cert.issuer_cn ?? "— (CSR pending)"}
              mono
            />
            <Field
              label="SANs"
              value={cert.sans.length ? cert.sans.join(", ") : "—"}
              mono
              span={2}
            />
            <Field
              label="Fingerprint"
              value={cert.fingerprint_sha256 ?? "— (cert not signed yet)"}
              mono
              span={2}
              truncate
            />
            <Field
              label="Valid from"
              value={cert.valid_from ? fmtDate(cert.valid_from) : "—"}
            />
            <Field
              label="Valid to"
              value={
                cert.valid_to ? (
                  <span className={expiryTone}>
                    {fmtDate(cert.valid_to)} · {expiryLabel}
                  </span>
                ) : (
                  "—"
                )
              }
            />
          </dl>

          {cert.notes && (
            <p className="mt-2 text-xs italic text-muted-foreground">
              {certNoteForReader(cert.notes, !writeGate.disabled, acmeOn)}
            </p>
          )}
        </div>

        <div className="flex shrink-0 flex-col gap-1.5">
          {cert.pending ? (
            <>
              <button
                type="button"
                onClick={onViewCsr}
                className="inline-flex items-center gap-1 rounded-md border bg-background px-2 py-1 text-xs hover:bg-accent"
              >
                <Download className="h-3 w-3" />
                View CSR
              </button>
              <button
                type="button"
                onClick={onPasteCert}
                {...writeGate}
                className="inline-flex items-center gap-1 rounded-md border bg-amber-500/10 px-2 py-1 text-xs font-medium text-amber-700 hover:bg-amber-500/20 disabled:cursor-not-allowed disabled:opacity-50 dark:text-amber-400"
              >
                <Upload className="h-3 w-3" />
                Paste signed cert
              </button>
            </>
          ) : (
            isApplianceHost &&
            !cert.is_active && (
              <button
                type="button"
                onClick={onActivate}
                disabled={
                  !canActivate ||
                  activating ||
                  (expiresInDays !== null && expiresInDays < 0)
                }
                className="inline-flex items-center gap-1 rounded-md border bg-background px-2 py-1 text-xs hover:bg-accent disabled:cursor-not-allowed disabled:opacity-50"
                title={
                  !canActivate
                    ? permissionGate(false, NEEDS_APPLIANCE_ADMIN).title
                    : expiresInDays !== null && expiresInDays < 0
                      ? "Cannot activate an expired certificate"
                      : "Make this the cert nginx serves"
                }
              >
                <CheckCircle2 className="h-3 w-3" />
                {activating ? "Activating…" : "Activate"}
              </button>
            )
          )}
          {!cert.pending && (
            <button
              type="button"
              onClick={() => {
                void applianceTlsApi.downloadPem(cert.id).then((pem) => {
                  const url = URL.createObjectURL(
                    new Blob([pem], { type: "application/x-pem-file" }),
                  );
                  const a = document.createElement("a");
                  a.href = url;
                  a.download = `${cert.name}.pem`;
                  document.body.appendChild(a);
                  a.click();
                  document.body.removeChild(a);
                  URL.revokeObjectURL(url);
                });
              }}
              className="inline-flex items-center gap-1 rounded-md border bg-background px-2 py-1 text-xs hover:bg-accent"
              title="Download the public certificate (no key), e.g. for an agent's TLS_CA_PATH"
            >
              <Download className="h-3 w-3" />
              Download cert
            </button>
          )}
          <button
            type="button"
            onClick={onDelete}
            disabled={
              (isApplianceHost && cert.is_active) || deleteGate.disabled
            }
            className="inline-flex items-center gap-1 rounded-md border bg-background px-2 py-1 text-xs text-destructive hover:bg-destructive/10 disabled:cursor-not-allowed disabled:opacity-50"
            // A denial's reason wins (#5382): a reader who may not delete
            // cannot activate either, so "Activate a different certificate
            // first" would point at a step they may not take.
            title={
              deleteGate.title ??
              (isApplianceHost && cert.is_active
                ? "Activate a different certificate first"
                : "Delete this certificate")
            }
          >
            <Trash2 className="h-3 w-3" />
            Delete
          </button>
        </div>
      </div>
    </div>
  );
}

function SourceBadge({ source }: { source: CertificateSource }) {
  const label =
    source === "letsencrypt"
      ? "Let's Encrypt"
      : source === "self-signed"
        ? "Self-signed"
        : source === "csr"
          ? "CSR-signed"
          : "Uploaded";
  return (
    <span className="inline-flex items-center rounded-full bg-muted px-1.5 py-0.5 text-[10px] font-medium uppercase tracking-wide text-muted-foreground">
      {label}
    </span>
  );
}

function Field({
  label,
  value,
  mono,
  span,
  truncate,
}: {
  label: string;
  value: React.ReactNode;
  mono?: boolean;
  span?: 1 | 2;
  truncate?: boolean;
}) {
  return (
    <div className={span === 2 ? "sm:col-span-2" : ""}>
      <dt className="text-[10px] uppercase tracking-wide text-muted-foreground/70">
        {label}
      </dt>
      <dd
        className={`mt-0.5 ${mono ? "font-mono" : ""} ${
          truncate ? "truncate" : ""
        }`}
      >
        {value}
      </dd>
    </div>
  );
}

// ── Upload modal (4b.1) ─────────────────────────────────────────────

const activationRiskQuery = {
  queryKey: ["appliance", "tls", "activation-risk"],
  queryFn: () => applianceTlsApi.activationRisk(),
};

function ActivationRiskText({ risk }: { risk: CertificateActivationRisk }) {
  const names = risk.stranded_appliances.join(", ");
  return (
    <span>
      {risk.ca_key_unreadable
        ? "The appliance CA key cannot be read, so it cannot vouch for a new certificate."
        : "These appliances have not checked in since the appliance CA was regenerated, so they cannot verify a new certificate."}{" "}
      A new Web UI certificate would lock out these remote appliances until{" "}
      <code>sudo spatium-pair</code> is run on each:{" "}
      <span className="break-all font-mono">{names}</span>.{" "}
      {risk.ca_key_unreadable
        ? "Regenerate the appliance CA first (see Troubleshooting, 'Appliance CA key unreadable')."
        : "Wait until they have checked in."}
    </span>
  );
}

/** #6426 — the one control that makes a new certificate the Web UI's, the same
 *  in the three dialogs that add one. Off when a dialog opens: the store also
 *  holds certificates for DNS server groups, and a console served with a
 *  certificate for another name is refused by browsers. */
function WebUiCertificateChoice({
  checked,
  onChange,
}: {
  checked: boolean;
  onChange: (checked: boolean) => void;
}) {
  const hintId = useId();
  // #7305 — only rendered for who may activate, so who may ask this.
  const { data: risk } = useQuery(activationRiskQuery);
  return (
    <div>
      {risk && risk.stranded_appliances.length > 0 && (
        <p
          role="alert"
          className="mb-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-2 text-xs text-amber-700 dark:text-amber-300"
        >
          <ActivationRiskText risk={risk} />
        </p>
      )}
      <label className="flex items-center gap-2 text-sm">
        <input
          type="checkbox"
          checked={checked}
          onChange={(e) => onChange(e.target.checked)}
          aria-describedby={hintId}
          className="rounded border-input"
        />
        Use it as this appliance's Web UI certificate
      </label>
      <p id={hintId} className="ml-6 mt-0.5 text-[11px] text-muted-foreground">
        nginx then serves it for this console instead of the current one. Tick
        it only for a certificate that names the address you open the console
        at, not for a DNS server group's DoT / DoH / DoQ certificate. You can
        also activate a stored certificate later.
      </p>
    </div>
  );
}

function UploadCertificateModal({
  canActivate,
  onClose,
  onSuccess,
}: {
  /** Appliance host AND `admin` on `appliance` (#3067): only then can the
   *  upload also make it the Web UI certificate. */
  canActivate: boolean;
  onClose: () => void;
  onSuccess: () => void;
}) {
  const [name, setName] = useState("");
  const [certPem, setCertPem] = useState("");
  const [keyPem, setKeyPem] = useState("");
  const [notes, setNotes] = useState("");
  const [activate, setActivate] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const upload = useMutation({
    mutationFn: applianceTlsApi.upload,
    onSuccess,
    onError: (err) => setError(extractError(err)),
  });

  return (
    <Modal title="Upload certificate" onClose={onClose} wide>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          setError(null);
          upload.mutate({
            name: name.trim(),
            cert_pem: certPem,
            key_pem: keyPem,
            notes: notes.trim() || null,
            activate: canActivate && activate,
          });
        }}
        className="space-y-3"
      >
        <FieldText
          label="Name"
          required
          value={name}
          onChange={setName}
          placeholder="e.g. wildcard-prod-2026"
          hint="Operator label only — independent from the cert's subject CN."
        />
        <FieldTextarea
          label="Certificate PEM"
          required
          value={certPem}
          onChange={setCertPem}
          rows={6}
          placeholder={
            "-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----"
          }
          hint="Paste the full chain (leaf + intermediates concatenated)."
        />
        <FieldTextarea
          label="Private key PEM"
          required
          value={keyPem}
          onChange={setKeyPem}
          rows={6}
          placeholder={
            "-----BEGIN PRIVATE KEY-----\n…\n-----END PRIVATE KEY-----"
          }
          hint="Encrypted at rest with the appliance's credential key. Encrypted private keys aren't supported — decrypt before uploading."
        />
        <FieldText
          label="Notes"
          value={notes}
          onChange={setNotes}
          placeholder="optional — e.g. 'Renewal script in cron'"
        />

        {canActivate && (
          <WebUiCertificateChoice checked={activate} onChange={setActivate} />
        )}

        {error && <ErrorBanner message={error} />}

        <FormActions
          submitLabel={
            <>
              <Upload className="h-3.5 w-3.5" />
              {upload.isPending ? "Uploading…" : "Upload"}
            </>
          }
          submitting={upload.isPending}
          onCancel={onClose}
        />
      </form>
    </Modal>
  );
}

// ── Generate CSR modal (4b.3) ───────────────────────────────────────

const KEY_TYPE_OPTIONS: { value: CSRKeyType; label: string }[] = [
  { value: "rsa-2048", label: "RSA 2048 (default)" },
  { value: "rsa-3072", label: "RSA 3072" },
  { value: "rsa-4096", label: "RSA 4096" },
  { value: "ec-p256", label: "EC P-256" },
  { value: "ec-p384", label: "EC P-384" },
];

function GenerateCsrModal({
  onClose,
  onSuccess,
}: {
  onClose: () => void;
  onSuccess: (cert: ApplianceCertificate) => void;
}) {
  const [name, setName] = useState("");
  const [commonName, setCommonName] = useState("");
  const [sans, setSans] = useState("");
  const [organization, setOrganization] = useState("");
  const [ou, setOu] = useState("");
  const [country, setCountry] = useState("");
  const [state, setState] = useState("");
  const [locality, setLocality] = useState("");
  const [email, setEmail] = useState("");
  const [keyType, setKeyType] = useState<CSRKeyType>("rsa-2048");
  const [notes, setNotes] = useState("");
  const [error, setError] = useState<string | null>(null);

  const generate = useMutation({
    mutationFn: applianceTlsApi.generateCsr,
    onSuccess,
    onError: (err) => setError(extractError(err)),
  });

  return (
    <Modal title="Generate CSR" onClose={onClose} wide>
      <form
        onSubmit={(e) => {
          e.preventDefault();
          setError(null);
          const sanList = sans
            .split(/[\n,]/)
            .map((s) => s.trim())
            .filter(Boolean);
          generate.mutate({
            name: name.trim(),
            common_name: commonName.trim(),
            organization: organization.trim() || null,
            organizational_unit: ou.trim() || null,
            country: country.trim().toUpperCase() || null,
            state: state.trim() || null,
            locality: locality.trim() || null,
            email: email.trim() || null,
            sans: sanList,
            key_type: keyType,
            notes: notes.trim() || null,
          });
        }}
        className="space-y-3"
      >
        <p className="rounded-md bg-muted/50 p-2.5 text-xs text-muted-foreground">
          The appliance generates a fresh private key locally — the key never
          leaves the server. You'll receive a CSR PEM to hand to your CA; when
          the CA returns the signed cert, paste it back via the row's "Paste
          signed cert" button.
        </p>

        <FieldText
          label="Name"
          required
          value={name}
          onChange={setName}
          placeholder="e.g. wildcard-prod-2026"
        />
        <FieldText
          label="Common Name (CN)"
          required
          value={commonName}
          onChange={setCommonName}
          placeholder="appliance.example.com"
          hint="The primary domain. Most modern CAs put this in SAN too."
        />
        <FieldTextarea
          label="Subject Alternative Names"
          value={sans}
          onChange={setSans}
          rows={3}
          placeholder={
            "appliance.example.com\nappliance-alt.example.com\n192.168.1.10"
          }
          hint="One per line (or comma-separated). DNS names + IPs both accepted; the form auto-detects IP literals."
        />

        <div className="grid grid-cols-2 gap-3">
          <FieldText
            label="Organization (O)"
            value={organization}
            onChange={setOrganization}
            placeholder="Acme Corp"
          />
          <FieldText
            label="Org Unit (OU)"
            value={ou}
            onChange={setOu}
            placeholder="IT Operations"
          />
          <FieldText
            label="Country (C)"
            value={country}
            onChange={setCountry}
            placeholder="US"
            hint="2-letter ISO code"
          />
          <FieldText
            label="State / Province (ST)"
            value={state}
            onChange={setState}
            placeholder="California"
          />
          <FieldText
            label="Locality (L)"
            value={locality}
            onChange={setLocality}
            placeholder="San Francisco"
          />
          <FieldText
            label="Email"
            value={email}
            onChange={setEmail}
            placeholder="ops@example.com"
          />
        </div>

        <div>
          <label
            htmlFor="certificates-tab-key-type"
            className="block text-xs font-medium text-muted-foreground"
          >
            Key type
          </label>
          <select
            id="certificates-tab-key-type"
            value={keyType}
            onChange={(e) => setKeyType(e.target.value as CSRKeyType)}
            className="mt-1 w-full rounded-md border bg-background px-2 py-1.5 text-sm"
          >
            {KEY_TYPE_OPTIONS.map((opt) => (
              <option key={opt.value} value={opt.value}>
                {opt.label}
              </option>
            ))}
          </select>
          <p className="mt-0.5 text-[10px] text-muted-foreground">
            RSA-2048 is the safe default (universally accepted). EC keys
            handshake faster and produce shorter chains — pick those if your CA
            supports them.
          </p>
        </div>

        <FieldText
          label="Notes"
          value={notes}
          onChange={setNotes}
          placeholder="optional — e.g. 'Submitted to internal CA on 2026-05-12'"
        />

        {error && <ErrorBanner message={error} />}

        <FormActions
          submitLabel={
            <>
              <FilePlus2 className="h-3.5 w-3.5" />
              {generate.isPending ? "Generating…" : "Generate CSR"}
            </>
          }
          submitting={generate.isPending}
          onCancel={onClose}
        />
      </form>
    </Modal>
  );
}

// ── View CSR modal (4b.3) ───────────────────────────────────────────

function ViewCsrModal({
  cert,
  pasteGate,
  onClose,
  onPasteCertNow,
}: {
  cert: ApplianceCertificate;
  // #3393 — the same gate as the row's "Paste signed cert": the dialog
  // itself is a read, the form it opens is a write.
  pasteGate: { disabled?: boolean; title?: string };
  onClose: () => void;
  onPasteCertNow: () => void;
}) {
  const [copied, setCopied] = useState(false);
  const csr = cert.csr_pem ?? "";

  const copy = async () => {
    if (await copyOrAlert(csr)) {
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    }
  };

  const download = () => {
    const blob = new Blob([csr], { type: "application/pkcs10" });
    const url = URL.createObjectURL(blob);
    const a = document.createElement("a");
    a.href = url;
    a.download = `${cert.name}.csr`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <Modal title={`CSR · ${cert.name}`} onClose={onClose} wide>
      <div className="space-y-3">
        <p className="text-xs text-muted-foreground">
          Submit this CSR to your CA. When they return a signed certificate,
          come back here and click "Paste signed cert" on the same row — the
          appliance pairs it with the stored private key.
        </p>
        <textarea
          readOnly
          value={csr}
          rows={10}
          className="w-full rounded-md border bg-muted/40 px-2 py-1.5 font-mono text-[11px]"
          onClick={(e) => e.currentTarget.select()}
        />
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex gap-2">
            <button
              type="button"
              onClick={copy}
              className="inline-flex items-center gap-1 rounded-md border bg-background px-2.5 py-1.5 text-xs hover:bg-accent"
            >
              <Copy className="h-3 w-3" />
              {copied ? "Copied!" : "Copy"}
            </button>
            <button
              type="button"
              onClick={download}
              className="inline-flex items-center gap-1 rounded-md border bg-background px-2.5 py-1.5 text-xs hover:bg-accent"
            >
              <Download className="h-3 w-3" />
              Download {cert.name}.csr
            </button>
          </div>
          <button
            type="button"
            onClick={onPasteCertNow}
            {...pasteGate}
            className="inline-flex items-center gap-1 rounded-md bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground hover:bg-primary/90 disabled:cursor-not-allowed disabled:opacity-50"
          >
            <Upload className="h-3 w-3" />
            Have the signed cert? Paste it now
          </button>
        </div>
      </div>
    </Modal>
  );
}

// ── Import signed cert modal (4b.3) ─────────────────────────────────

function ImportSignedCertModal({
  canActivate,
  cert,
  onClose,
  onSuccess,
}: {
  canActivate: boolean;
  cert: ApplianceCertificate;
  onClose: () => void;
  onSuccess: () => void;
}) {
  const [certPem, setCertPem] = useState("");
  const [activate, setActivate] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const importIt = useMutation({
    mutationFn: (body: { cert_pem: string; activate: boolean }) =>
      applianceTlsApi.importSignedCert(cert.id, body),
    onSuccess,
    onError: (err) => setError(extractError(err)),
  });

  return (
    <Modal
      title={`Paste signed certificate · ${cert.name}`}
      onClose={onClose}
      wide
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          setError(null);
          importIt.mutate({
            cert_pem: certPem,
            activate: canActivate && activate,
          });
        }}
        className="space-y-3"
      >
        <div className="rounded-md bg-muted/50 p-2.5 text-xs text-muted-foreground">
          <p>
            Paste the certificate your CA returned for{" "}
            <span className="font-mono text-foreground">{cert.subject_cn}</span>
            . The appliance pairs it with the private key you generated for this
            row.
          </p>
          <p className="mt-2">
            If the cert's public key doesn't match the stored private key, the
            paste is rejected — the CA gave you a cert for a different CSR.
          </p>
        </div>

        <FieldTextarea
          label="Signed certificate PEM"
          required
          value={certPem}
          onChange={setCertPem}
          rows={10}
          placeholder={
            "-----BEGIN CERTIFICATE-----\n…\n-----END CERTIFICATE-----"
          }
          hint="Paste the full chain — leaf + intermediates."
        />

        {canActivate && (
          <WebUiCertificateChoice checked={activate} onChange={setActivate} />
        )}

        {error && <ErrorBanner message={error} />}

        <FormActions
          submitLabel={
            <>
              <Upload className="h-3.5 w-3.5" />
              {importIt.isPending ? "Importing…" : "Import"}
            </>
          }
          submitting={importIt.isPending}
          onCancel={onClose}
        />
      </form>
    </Modal>
  );
}

// ── ACME / Let's Encrypt (issue #438 Phase 1) ───────────────────────

const ORDER_TONE: Record<
  AcmeOrder["status"],
  { cls: string; icon: typeof CheckCircle2; label: string }
> = {
  pending: {
    cls: "text-amber-600 dark:text-amber-400",
    icon: Loader2,
    label: "Pending",
  },
  processing: {
    cls: "text-sky-600 dark:text-sky-400",
    icon: Loader2,
    label: "Processing",
  },
  valid: {
    cls: "text-emerald-600 dark:text-emerald-400",
    icon: CheckCircle2,
    label: "Valid",
  },
  invalid: { cls: "text-destructive", icon: XCircle, label: "Failed" },
};

function isLiveOrder(s: AcmeOrder["status"]): boolean {
  return s === "pending" || s === "processing";
}

/** Latest-order status rollup under the header.
 *
 * Adaptive-polls every 2 s while the newest order is pending/processing
 * (the Celery task is driving the DNS-01 flow off-thread); idles to no
 * refetch once it lands valid/invalid. Surfaces the status + last_error.
 */
function AcmeStatusBlock() {
  const { data } = useQuery({
    queryKey: ["appliance", "acme", "orders"],
    queryFn: applianceAcmeApi.listOrders,
    refetchInterval: (q) => {
      const orders = q.state.data;
      return orders && orders.length && isLiveOrder(orders[0].status)
        ? 2000
        : false;
    },
  });

  const latest = data && data.length ? data[0] : null;
  const live = !!latest && isLiveOrder(latest.status);

  // The certificate an order issues lands in the list below, which does not
  // poll: read it again when the order ends (#6106).
  const qc = useQueryClient();
  const wasLive = useRef(false);
  useEffect(() => {
    if (wasLive.current && !live) {
      void qc.invalidateQueries({ queryKey: ["appliance", "tls"] });
    }
    wasLive.current = live;
  }, [live, qc]);

  if (!latest) return null;

  const tone = ORDER_TONE[latest.status];
  const Icon = tone.icon;
  const manual = latest.manual_challenges ?? [];
  const awaitingManual = latest.status === "processing" && manual.length > 0;

  return (
    <div className="rounded-lg border bg-card p-3 text-xs shadow-sm">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-medium text-muted-foreground">
          Latest Let's Encrypt order
        </span>
        <span
          className={`inline-flex items-center gap-1 font-medium ${tone.cls}`}
        >
          <Icon className={`h-3.5 w-3.5 ${live ? "animate-spin" : ""}`} />
          {tone.label}
        </span>
        <span className="font-mono text-muted-foreground">
          {latest.domains.join(", ")}
        </span>
        <span className="ml-auto text-[10px] uppercase tracking-wide text-muted-foreground/70">
          {fmtDate(latest.created_at)}
        </span>
      </div>
      {latest.status === "valid" && (
        <>
          <p className="mt-2 text-emerald-600 dark:text-emerald-400">
            Certificate issued and installed — it appears below as a Let's
            Encrypt source.
          </p>
          <p className="mt-1 flex items-center gap-1 text-muted-foreground">
            <RefreshCw className="h-3 w-3" />
            SpatiumDDI auto-renews active Let's Encrypt certs ~30 days before
            they expire — no operator action needed.
          </p>
        </>
      )}
      {latest.status === "invalid" && latest.last_error && (
        <p className="mt-2 break-words text-destructive">{latest.last_error}</p>
      )}
      {latest.status === "processing" && latest.last_error && (
        // #1686 — why a processing order waits: "retrying: <network error>".
        <p className="mt-2 break-words text-amber-600 dark:text-amber-400">
          {latest.last_error}
        </p>
      )}
      {live && !awaitingManual && (
        <p className="mt-2 text-muted-foreground">
          Solving the
          {latest.challenge_type === "http-01" ? " HTTP-01" : " DNS-01"}{" "}
          challenge — this usually takes a minute or two.
        </p>
      )}
      {awaitingManual && <ManualChallengePanel challenges={manual} />}
    </div>
  );
}

/** Prominent panel listing the TXT records the operator must publish for
 * an allow_manual (unmanaged-domain) order. The order keeps polling and
 * converges automatically once the records are visible in public DNS. */
function ManualChallengePanel({
  challenges,
}: {
  challenges: { fqdn: string; record_name: string; txt_value: string }[];
}) {
  return (
    <div className="mt-3 rounded-md border border-amber-500/40 bg-amber-500/[0.06] p-3">
      <p className="flex items-center gap-1.5 font-medium text-amber-700 dark:text-amber-400">
        <AlertCircle className="h-3.5 w-3.5 shrink-0" />
        Add these TXT records at your DNS provider — the order continues
        automatically once they're visible:
      </p>
      <div className="mt-2 space-y-2">
        {challenges.map((c) => (
          <div
            key={c.record_name + c.txt_value}
            className="rounded-md border bg-background p-2"
          >
            <div className="flex items-center gap-2">
              <span className="text-[10px] uppercase tracking-wide text-muted-foreground/70">
                Record
              </span>
              <span className="break-all font-mono text-[11px]">
                {c.record_name}
              </span>
              <span className="rounded bg-muted px-1 py-0.5 text-[10px] font-medium uppercase tracking-wide text-muted-foreground">
                TXT
              </span>
            </div>
            <div className="mt-1 flex items-center gap-2">
              <span className="text-[10px] uppercase tracking-wide text-muted-foreground/70">
                Value
              </span>
              <span className="min-w-0 flex-1 break-all font-mono text-[11px]">
                {c.txt_value}
              </span>
              <CopyButton text={c.txt_value} />
            </div>
          </div>
        ))}
      </div>
      <p className="mt-2 text-[10px] text-muted-foreground">
        Public DNS propagation can take a few minutes; this panel keeps polling
        and clears once Let's Encrypt sees the records.
      </p>
    </div>
  );
}

/** Tiny copy-to-clipboard button with a transient "Copied!" state. */
function CopyButton({ text }: { text: string }) {
  const [copied, setCopied] = useState(false);
  const copy = async () => {
    if (await copyOrAlert(text)) {
      setCopied(true);
      setTimeout(() => setCopied(false), 1500);
    }
  };
  return (
    <button
      type="button"
      onClick={copy}
      className="inline-flex shrink-0 items-center gap-1 rounded-md border bg-background px-1.5 py-0.5 text-[10px] hover:bg-accent"
    >
      <Copy className="h-3 w-3" />
      {copied ? "Copied!" : "Copy"}
    </button>
  );
}

type AcmeTab = "account" | "challenge" | "domains";

const ACME_CHALLENGE_OPTIONS: {
  value: AcmeChallengeType;
  label: string;
  hint?: string;
  disabled?: boolean;
  disabledReason?: string;
}[] = [
  {
    value: "dns-01",
    label: "DNS-01 (managed + cloud zones, manual fallback)",
    hint: "Solves over SpatiumDDI-managed zones, cloud-hosted zones (Cloudflare / Route 53 / Azure / Google), or a TXT you add by hand.",
  },
  {
    value: "http-01",
    label: "HTTP-01 (CA fetches a token over port 80/443)",
    hint: "No DNS needed — SpatiumDDI must be reachable on port 80/443 at each requested name.",
  },
  {
    value: "tls-alpn-01",
    label: "TLS-ALPN-01",
    disabled: true,
    disabledReason: "Not supported (nginx terminates TLS).",
  },
];

/** Issue-via-Let's-Encrypt modal (Account / Challenge / Domains tabs).
 *
 * Saves/updates the install's single ACME account (PUT /account) then
 * creates an order (POST /issue) that the Celery task drives. The
 * Account tab lets the operator point at the LE staging/production
 * directory + optional EAB; the Domains tab prefills the appliance
 * hostname + any control-plane host IPs.
 */
function AcmeIssueModal({
  isApplianceHost,
  canActivate,
  onClose,
  onIssued,
}: {
  isApplianceHost: boolean;
  /** Appliance host AND `admin` on `appliance` (#3067). Without it the
   *  issued cert is stored for DoT / DoH / DoQ and not activated. */
  canActivate: boolean;
  onClose: () => void;
  onIssued: () => void;
}) {
  const qc = useQueryClient();
  const [tab, setTab] = useState<AcmeTab>("account");
  const [error, setError] = useState<string | null>(null);
  const [confirmDeregister, setConfirmDeregister] = useState(false);

  // Existing account (null when none configured yet).
  const accountQuery = useQuery({
    queryKey: ["appliance", "acme", "account"],
    queryFn: applianceAcmeApi.getAccount,
  });

  // Prefill sources for the Domains tab. Both read the appliance itself,
  // so a certificate-store-only caller (#3067) skips them rather than
  // sending two requests it is known to be refused.
  const { can } = usePermissions();
  const prefill = isApplianceHost && can("read", "appliance");
  const infoQuery = useQuery({
    queryKey: ["appliance", "info"],
    queryFn: applianceApi.getInfo,
    enabled: prefill,
  });
  const systemQuery = useQuery({
    queryKey: ["appliance", "system-info"],
    queryFn: applianceSystemApi.info,
    enabled: prefill,
  });

  // Account form state.
  const [directoryUrl, setDirectoryUrl] = useState(
    ACME_DIRECTORY_PRESETS[0].url,
  );
  const [email, setEmail] = useState("");
  const [eabKid, setEabKid] = useState("");
  const [eabHmac, setEabHmac] = useState("");

  // Challenge + domains.
  const [challengeType, setChallengeType] =
    useState<AcmeChallengeType>("dns-01");
  const [domains, setDomains] = useState("");
  const [domainsTouched, setDomainsTouched] = useState(false);
  // dns-01 only — let an unmanaged domain be solved by a hand-added TXT.
  const [allowManual, setAllowManual] = useState(false);
  // #6426 — only on when asked for.
  const [useForWebUi, setUseForWebUi] = useState(false);

  // Hydrate the account form once the existing row loads.
  const account = accountQuery.data ?? null;
  useEffect(() => {
    if (account) {
      setDirectoryUrl(account.directory_url);
      setEmail(account.email ?? "");
      setEabKid(account.eab_kid ?? "");
    }
  }, [account]);

  // The stored EAB values belong to the CA the account was registered at
  // (#5303): pointing the form at another directory drops them from the form
  // and the server drops the stored HMAC, so the new CA's values (or none)
  // are entered fresh. Going back to the saved directory restores the key ID.
  // Only crossing that boundary touches the EAB fields: editing within the
  // new CA's URL, or typing a first account's URL, keeps what was entered.
  const onSavedCa = (url: string) =>
    !account || sameAcmeDirectory(url, account.directory_url);
  const pickDirectory = (url: string) => {
    const wasSaved = onSavedCa(directoryUrl);
    const isSaved = onSavedCa(url);
    setDirectoryUrl(url);
    if (wasSaved === isSaved) return;
    setEabKid(isSaved ? (account?.eab_kid ?? "") : "");
    setEabHmac("");
  };
  const directoryChanged = !onSavedCa(directoryUrl);

  // Prefill the appliance hostname the first time it resolves (until
  // the operator edits the field themselves). Host IPs are deliberately
  // NOT prefilled — Let's Encrypt only signs FQDNs, never bare IPs; they
  // surface as a hint on the Domains tab instead.
  const prefillDomains = useMemo(() => {
    const out: string[] = [];
    const hostname = infoQuery.data?.appliance_hostname?.trim();
    if (hostname && hostname.includes(".")) out.push(hostname);
    return out;
  }, [infoQuery.data]);

  useEffect(() => {
    if (!domainsTouched && prefillDomains.length) {
      setDomains(prefillDomains.join("\n"));
    }
  }, [prefillDomains, domainsTouched]);

  const saveAccount = useMutation({
    mutationFn: applianceAcmeApi.setAccount,
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["appliance", "acme", "account"] });
    },
    onError: (err) => setError(extractError(err)),
  });

  const deregister = useMutation({
    mutationFn: applianceAcmeApi.deleteAccount,
    onSuccess: () => {
      setConfirmDeregister(false);
      qc.invalidateQueries({ queryKey: ["appliance", "acme", "account"] });
      qc.invalidateQueries({ queryKey: ["appliance", "acme", "orders"] });
    },
  });

  const issue = useMutation({
    mutationFn: applianceAcmeApi.issue,
    onSuccess: onIssued,
    onError: (err) => setError(extractError(err)),
  });

  const domainList = domains
    .split(/[\n,]/)
    .map((d) => d.trim())
    .filter(Boolean);

  // Per-domain dns-01 solvability preview (populated by the Check button).
  // It lasts only while the domains and the challenge type stay as they were,
  // so the table can't lie about a list the operator has since edited (#6913).
  const [previewed, beginPreview] = usePreviewResult<
    { domains: string[]; challengeType: string },
    ACMEDomainResolution[]
  >({ domains: domainList, challengeType });
  const preview = previewed?.value ?? null;

  const previewMut = useMutation({
    mutationFn: (
      req: PreviewRequest<
        { domains: string[]; challengeType: string },
        ACMEDomainResolution[]
      >,
    ) => applianceAcmeApi.preview(req.settings.domains),
    onSuccess: (rows, req) => {
      req.accept(rows);
    },
    onError: (err, req) => {
      if (req.current()) setError(extractError(err));
    },
  });

  const accountConfigured = account !== null;

  // dns-01 gating: if any previewed domain is unmanaged and the operator
  // hasn't opted into manual TXT, block submit until they do.
  const unmanagedDomains =
    preview?.filter((r) => !r.managed).map((r) => r.domain) ?? [];
  const blockedOnUnmanaged =
    challengeType === "dns-01" && unmanagedDomains.length > 0 && !allowManual;

  const submit = async () => {
    setError(null);
    const dir = directoryUrl.trim();
    if (!dir.toLowerCase().startsWith("https://")) {
      setError("Directory URL must be an https:// URL.");
      setTab("account");
      return;
    }
    if (!domainList.length) {
      setError("Add at least one domain to request a certificate for.");
      setTab("domains");
      return;
    }
    if (blockedOnUnmanaged) {
      setError(
        "Some domains aren't in a zone SpatiumDDI can solve automatically — " +
          "enable manual DNS or remove them.",
      );
      setTab("domains");
      return;
    }
    try {
      // Upsert the account first (idempotent), then create the order.
      await saveAccount.mutateAsync({
        directory_url: dir,
        email: email.trim() || null,
        eab_kid: eabKid.trim() || null,
        eab_hmac_b64: eabHmac.trim() || null,
      });
      await issue.mutateAsync({
        domains: domainList,
        challenge_type: challengeType,
        // allow_manual only matters for dns-01; harmless to omit otherwise.
        allow_manual: challengeType === "dns-01" ? allowManual : undefined,
        // #3067 — activating takes over the Web UI certificate, which needs
        // `admin` on `appliance`; off an appliance nothing serves it. #6426 —
        // and only when the box says so.
        activate: canActivate && useForWebUi,
      });
    } catch {
      // onError handlers already surfaced the message.
    }
  };

  const busy = saveAccount.isPending || issue.isPending;

  return (
    <Modal title="Issue via Let's Encrypt" onClose={onClose} wide>
      <div className="space-y-4">
        <p className="rounded-md bg-muted/50 p-2.5 text-xs text-muted-foreground">
          SpatiumDDI requests a CA-trusted certificate from Let's Encrypt and
          proves domain control via DNS-01 (over SpatiumDDI-managed or
          cloud-hosted zones, with a manual-TXT fallback) or HTTP-01. When the
          order completes the issued cert is stored{" "}
          {canActivate && useForWebUi
            ? "and made this appliance's Web UI certificate. The Web UI certificate, and any a DNS group serves for DoT / DoH, auto-renew ~30 days before they expire."
            : canActivate
              ? "in the certificate store, ready to pick for DoT / DoH; the Web UI certificate stays as it is. The Web UI certificate, and any a DNS group serves for DoT / DoH, auto-renew ~30 days before they expire."
              : isApplianceHost
                ? "in the certificate store, ready to pick for DoT / DoH. It is not made the Web UI certificate: that needs admin permission on the appliance. A cert a DNS group serves auto-renews ~30 days before it expires."
                : "in the certificate store, ready to pick for DoT / DoH. A cert a DNS group serves auto-renews ~30 days before it expires."}
        </p>

        <ModalTabs
          tabs={[
            { key: "account", label: "Account" },
            { key: "challenge", label: "Challenge" },
            { key: "domains", label: "Domains" },
          ]}
          active={tab}
          onChange={setTab}
        />

        {tab === "account" && (
          <div className="space-y-3">
            <div>
              <label
                htmlFor="certificates-tab-acme-directory-url"
                className="block text-xs font-medium text-muted-foreground"
              >
                ACME directory URL
                <span className="text-destructive"> *</span>
              </label>
              <div className="mt-1 flex flex-wrap gap-1.5">
                {ACME_DIRECTORY_PRESETS.map((p) => (
                  <button
                    key={p.url}
                    type="button"
                    onClick={() => pickDirectory(p.url)}
                    className={`rounded-md border px-2 py-1 text-[11px] ${
                      directoryUrl === p.url
                        ? "border-primary bg-primary/10 text-primary"
                        : "bg-background hover:bg-accent"
                    }`}
                  >
                    {p.label}
                  </button>
                ))}
              </div>
              <input
                id="certificates-tab-acme-directory-url"
                type="text"
                value={directoryUrl}
                onChange={(e) => pickDirectory(e.target.value)}
                className="mt-1.5 w-full rounded-md border bg-background px-2 py-1.5 font-mono text-xs"
              />
              <p className="mt-0.5 text-[10px] text-muted-foreground">
                Use staging while testing — production has strict rate limits.
              </p>
            </div>

            <FieldText
              label="Contact email"
              value={email}
              onChange={setEmail}
              placeholder="ops@example.com"
              hint="Optional — the CA uses it for expiry notices. Not the cert subject."
            />

            <div className="rounded-md border border-dashed p-2.5">
              <p className="text-[11px] font-medium text-muted-foreground">
                External Account Binding (advanced)
              </p>
              <p className="mt-0.5 text-[10px] text-muted-foreground">
                Leave both blank for Let's Encrypt. Only CAs like ZeroSSL or a
                private CA require EAB. The HMAC is write-only — it's never
                returned.
                {directoryChanged &&
                  " Changing the directory drops the stored EAB values: enter the new CA's, or leave both blank."}
              </p>
              <div className="mt-2 grid grid-cols-1 gap-2 sm:grid-cols-2">
                <FieldText
                  label="EAB key ID"
                  value={eabKid}
                  onChange={setEabKid}
                  placeholder="kid"
                />
                <FieldText
                  label="EAB HMAC (base64url)"
                  value={eabHmac}
                  onChange={setEabHmac}
                  placeholder={
                    account?.eab_hmac_set && !directoryChanged
                      ? "•••••• (set — leave blank to keep)"
                      : ""
                  }
                />
              </div>
            </div>

            {accountConfigured && (
              <button
                type="button"
                onClick={() => setConfirmDeregister(true)}
                className="inline-flex items-center gap-1 rounded-md border border-destructive/40 px-2.5 py-1.5 text-xs text-destructive hover:bg-destructive/10"
              >
                <Trash2 className="h-3 w-3" />
                Deregister account
              </button>
            )}
          </div>
        )}

        {tab === "challenge" && (
          <div className="space-y-2">
            <span
              id="certificates-tab-challenge-type-label"
              className="block text-xs font-medium text-muted-foreground"
            >
              Challenge type
            </span>
            <div
              role="radiogroup"
              aria-labelledby="certificates-tab-challenge-type-label"
              className="space-y-1.5"
            >
              {ACME_CHALLENGE_OPTIONS.map((opt) => (
                <label
                  key={opt.value}
                  className={`flex items-start gap-2 rounded-md border px-2.5 py-2 text-sm ${
                    opt.disabled
                      ? "cursor-not-allowed opacity-60"
                      : challengeType === opt.value
                        ? "cursor-pointer border-primary bg-primary/5"
                        : "cursor-pointer bg-background hover:bg-accent"
                  }`}
                >
                  <input
                    type="radio"
                    name="acme-challenge"
                    value={opt.value}
                    checked={challengeType === opt.value}
                    disabled={opt.disabled}
                    onChange={() => setChallengeType(opt.value)}
                    className="mt-0.5"
                  />
                  <span className="min-w-0">
                    <span className="flex items-center gap-1.5">
                      {opt.disabled && <Lock className="h-3 w-3 shrink-0" />}
                      {opt.label}
                    </span>
                    {opt.hint && (
                      <span className="mt-0.5 block text-[10px] text-muted-foreground">
                        {opt.hint}
                      </span>
                    )}
                    {opt.disabledReason && (
                      <span className="mt-0.5 block text-[10px] text-amber-700 dark:text-amber-400">
                        {opt.disabledReason}
                      </span>
                    )}
                  </span>
                </label>
              ))}
            </div>
          </div>
        )}

        {tab === "domains" && (
          <div className="space-y-2">
            <FieldTextarea
              label="Domains (FQDNs)"
              value={domains}
              onChange={(v) => {
                setDomainsTouched(true);
                setDomains(v);
              }}
              rows={5}
              placeholder={
                "appliance.example.com\nddi.example.com\n*.lab.example.com"
              }
              hint="One per line (or comma-separated). Let's Encrypt signs FQDNs only — not bare IPs."
            />
            {systemQuery.data?.host_ips?.length ? (
              <p className="text-[10px] text-muted-foreground">
                This appliance's host IPs (
                {systemQuery.data.host_ips.join(", ")}) can't be put on a public
                cert — point an A/AAAA record at one and request that name
                instead.
              </p>
            ) : null}

            {challengeType === "http-01" && (
              <p className="rounded-md border border-sky-500/40 bg-sky-500/[0.06] p-2 text-[11px] text-sky-700 dark:text-sky-300">
                The CA will fetch{" "}
                <span className="font-mono">
                  http(s)://&lt;domain&gt;/.well-known/acme-challenge/…
                </span>{" "}
                {isApplianceHost
                  ? "— the appliance must be reachable on port 80/443 at that name."
                  : "— that name must reach this install's frontend on port 80/443. Behind your own reverse proxy or ingress, forward /.well-known/acme-challenge/ to it as well."}
              </p>
            )}

            {challengeType === "dns-01" && (
              <>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      setError(null);
                      previewMut.mutate(beginPreview());
                    }}
                    disabled={domainList.length === 0 || previewMut.isPending}
                    className="inline-flex items-center gap-1.5 rounded-md border bg-background px-2.5 py-1.5 text-xs hover:bg-accent disabled:opacity-50"
                  >
                    {previewMut.isPending ? (
                      <Loader2 className="h-3.5 w-3.5 animate-spin" />
                    ) : (
                      <Globe className="h-3.5 w-3.5" />
                    )}
                    Check which domains SpatiumDDI can solve
                  </button>
                  {preview && (
                    <span className="text-[10px] text-muted-foreground">
                      {preview.filter((r) => r.managed).length}/{preview.length}{" "}
                      solvable automatically
                    </span>
                  )}
                </div>

                {preview && preview.length > 0 && (
                  <div className="overflow-hidden rounded-md border">
                    <table className="w-full text-[11px]">
                      <thead className="bg-muted/50 text-[10px] uppercase tracking-wide text-muted-foreground/70">
                        <tr>
                          <th className="px-2 py-1 text-left font-medium">
                            Domain
                          </th>
                          <th className="px-2 py-1 text-left font-medium">
                            Resolution
                          </th>
                        </tr>
                      </thead>
                      <tbody>
                        {preview.map((r) => (
                          <tr key={r.domain} className="border-t">
                            <td className="px-2 py-1 font-mono">{r.domain}</td>
                            <td className="px-2 py-1">
                              {r.managed ? (
                                <span className="inline-flex items-center gap-1 text-emerald-600 dark:text-emerald-400">
                                  <CheckCircle2 className="h-3 w-3" />
                                  Auto
                                  {r.zone_name ? ` · zone ${r.zone_name}` : ""}
                                  {r.driver ? ` · ${r.driver}` : ""}
                                </span>
                              ) : (
                                <span className="inline-flex items-center gap-1 text-amber-700 dark:text-amber-400">
                                  <AlertCircle className="h-3 w-3" />
                                  Manual TXT required
                                </span>
                              )}
                              {r.note && (
                                <span className="mt-0.5 block text-[10px] text-muted-foreground">
                                  {r.note}
                                </span>
                              )}
                            </td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                )}

                <label className="flex items-start gap-2 text-xs">
                  <input
                    type="checkbox"
                    checked={allowManual}
                    onChange={(e) => setAllowManual(e.target.checked)}
                    className="mt-0.5 rounded border-input"
                  />
                  <span>
                    Allow manual DNS for unmanaged domains
                    <span className="mt-0.5 block text-[10px] text-muted-foreground">
                      The order pauses in "processing" and shows the TXT records
                      to add by hand; it converges once they're public.
                    </span>
                  </span>
                </label>

                {blockedOnUnmanaged && (
                  <p className="text-[10px] text-amber-700 dark:text-amber-400">
                    {unmanagedDomains.join(", ")} aren't in a zone SpatiumDDI
                    can solve automatically — enable manual DNS above (or remove
                    them) to continue.
                  </p>
                )}
              </>
            )}

            {domainList.length > 0 && (
              <div className="flex flex-wrap gap-1">
                {domainList.map((d) => (
                  <span
                    key={d}
                    className="inline-flex items-center rounded-full bg-muted px-2 py-0.5 font-mono text-[11px]"
                  >
                    {d}
                  </span>
                ))}
              </div>
            )}
          </div>
        )}

        {canActivate && (
          <WebUiCertificateChoice
            checked={useForWebUi}
            onChange={setUseForWebUi}
          />
        )}

        {error && <ErrorBanner message={error} />}

        <div className="flex justify-end gap-2 border-t pt-3">
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border bg-background px-3 py-1.5 text-sm hover:bg-accent"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={submit}
            disabled={busy || domainList.length === 0 || blockedOnUnmanaged}
            title={
              blockedOnUnmanaged
                ? "Some domains need manual DNS — enable it on the Domains tab or remove them."
                : undefined
            }
            className="inline-flex items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            <ShieldCheck className="h-3.5 w-3.5" />
            {busy ? "Requesting…" : "Request certificate"}
          </button>
        </div>
      </div>

      <ConfirmModal
        open={confirmDeregister}
        title="Deregister ACME account"
        message={
          <span>
            Delete the stored ACME account (directory{" "}
            <span className="font-mono text-foreground">{directoryUrl}</span>)?
            The account key is wiped and the order history is removed. The
            CA-side account isn't deleted — a future order re-registers a new
            local account.
          </span>
        }
        confirmLabel="Deregister"
        tone="destructive"
        loading={deregister.isPending}
        error={deregister.error ? extractError(deregister.error) : null}
        onClose={() => {
          setConfirmDeregister(false);
          deregister.reset();
        }}
        onConfirm={() => deregister.mutate()}
      />
    </Modal>
  );
}

// ── Small form primitives ───────────────────────────────────────────

/** Whether two ACME directory URLs name the same directory: host case, an
 *  explicit :443 and a trailing slash don't count, as on the server (#5303). */
function sameAcmeDirectory(a: string, b: string): boolean {
  const key = (url: string) => {
    try {
      const u = new URL(url.trim());
      return `${u.protocol}//${u.host}${u.pathname.replace(/\/+$/, "")}${u.search}`;
    } catch {
      return url.trim();
    }
  };
  return key(a) === key(b);
}

function FieldText({
  label,
  required,
  value,
  onChange,
  placeholder,
  hint,
}: {
  label: string;
  required?: boolean;
  value: string;
  onChange: (v: string) => void;
  placeholder?: string;
  hint?: string;
}) {
  const id = useId();
  return (
    <div>
      <label
        htmlFor={id}
        className="block text-xs font-medium text-muted-foreground"
      >
        {label}
        {required && <span className="text-destructive"> *</span>}
      </label>
      <input
        id={id}
        type="text"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        required={required}
        placeholder={placeholder}
        className="mt-1 w-full rounded-md border bg-background px-2 py-1.5 text-sm"
      />
      {hint && (
        <p className="mt-0.5 text-[10px] text-muted-foreground">{hint}</p>
      )}
    </div>
  );
}

function FieldTextarea({
  label,
  required,
  value,
  onChange,
  rows,
  placeholder,
  hint,
}: {
  label: string;
  required?: boolean;
  value: string;
  onChange: (v: string) => void;
  rows: number;
  placeholder?: string;
  hint?: string;
}) {
  const id = useId();
  return (
    <div>
      <label
        htmlFor={id}
        className="block text-xs font-medium text-muted-foreground"
      >
        {label}
        {required && <span className="text-destructive"> *</span>}
      </label>
      <textarea
        id={id}
        value={value}
        onChange={(e) => onChange(e.target.value)}
        required={required}
        placeholder={placeholder}
        rows={rows}
        className="mt-1 w-full rounded-md border bg-background px-2 py-1.5 font-mono text-xs"
      />
      {hint && (
        <p className="mt-0.5 text-[10px] text-muted-foreground">{hint}</p>
      )}
    </div>
  );
}

function FormActions({
  submitLabel,
  submitting,
  onCancel,
}: {
  submitLabel: React.ReactNode;
  submitting: boolean;
  onCancel: () => void;
}) {
  return (
    <div className="flex justify-end gap-2 pt-2">
      <button
        type="button"
        onClick={onCancel}
        className="rounded-md border bg-background px-3 py-1.5 text-sm hover:bg-accent"
      >
        Cancel
      </button>
      <button
        type="submit"
        disabled={submitting}
        className="inline-flex items-center gap-1 rounded-md bg-primary px-3 py-1.5 text-sm font-medium text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
      >
        {submitLabel}
      </button>
    </div>
  );
}

function ErrorBanner({ message }: { message: string }) {
  return (
    <div
      role="alert"
      className="flex items-start gap-2 rounded-md border border-destructive/50 bg-destructive/10 p-2 text-xs text-destructive"
    >
      <AlertCircle className="mt-0.5 h-3.5 w-3.5 shrink-0" />
      <span>{message}</span>
    </div>
  );
}

function extractError(err: unknown): string {
  return formatApiError(err, "request failed");
}

function fmtDate(s: string): string {
  const d = new Date(s);
  return d.toLocaleString(undefined, {
    year: "numeric",
    month: "short",
    day: "numeric",
  });
}
