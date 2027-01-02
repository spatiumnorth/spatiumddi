import { recordTypeServable } from "@/lib/recordTypeGates";
import { putBack } from "@/lib/putBack";
import { useSinglePress } from "@/hooks/useSinglePress";
import {
  armRemovalFocus,
  handOffFocusOnRemove,
} from "@/components/ui/focus-return";
import { useOwnershipModules } from "@/hooks/useOwnershipModules";
import { ServerDeleteAgentNote } from "@/pages/serverDeleteAgentNote";
import {
  useState,
  useEffect,
  useId,
  useMemo,
  useRef,
  type ReactNode,
} from "react";
import { useSharedSessionSet } from "./zoneTreeState";
import { useDebouncedValue } from "@/hooks/useDebouncedValue";
import { BlocklistCoverageWarning } from "@/components/dns/BlocklistCoverageWarning";
import { FormError } from "@/components/ui/form-error";
import { humanTime } from "../network/_shared";
import { primaryNsError } from "@/lib/primary-ns";
import { Link, useLocation, useSearchParams } from "react-router-dom";
import { useStickyLocation } from "@/lib/stickyLocation";
import { useAutoSelectOnly } from "@/lib/useAutoSelectOnly";
import { blocklistPayload, serverApiPortField } from "@/lib/formPayloads";
import {
  WINRM_FORM_DEFAULTS,
  winrmFormFrom,
  winrmSettingsPayload,
} from "@/lib/winrm";
import { useSessionState } from "@/lib/useSessionState";
import { useRowHighlight } from "@/lib/useRowHighlight";
import {
  useQueries,
  useQuery,
  useMutation,
  useQueryClient,
  type QueryClient,
} from "@tanstack/react-query";
import { NameTargetHint } from "./NameTargetHint";
import { ZoneSerialsLine } from "./ZoneSerialsLine";
import { servedApexWords, type ZoneServing } from "./servedApexWords";
import { RefusedChanges, ProviderWarning, ZoneWarning } from "./ZoneWarnings";
import { ListEmpty, ListReadError } from "@/components/ui/list-read-error";
import {
  Globe,
  Plus,
  Trash2,
  Pencil,
  ChevronDown,
  ChevronRight,
  Settings2,
  Shield,
  Eye,
  FileText,
  Layers,
  RefreshCw,
  X,
  Cpu,
  FolderOpen,
  Folder,
  Upload,
  Download,
  Ban,
  Lock,
  Info,
  Filter,
  Search,
  ListTree,
  Radar,
  Sparkles,
  Workflow,
  KeyRound,
  Copy,
  Pause,
  Play,
  Check,
  Clipboard,
  Cloud,
  ExternalLink,
  ArrowRightLeft,
  Database,
} from "lucide-react";
import { useNavigate } from "react-router-dom";
import { ConfigApplyChip } from "@/components/ConfigApplyChip";
import { DaemonStateChip } from "@/components/DaemonStateChip";
import { DuplicateAgentChip } from "@/components/DuplicateAgentChip";
import { AgentMemoryCell } from "@/components/AgentMemoryCell";
import { SpoolChip } from "@/components/SpoolChip";
import { TagFilterChips } from "@/components/TagFilterChips";
import { PropagationCheckModal } from "./PropagationCheckModal";
import { SimulateModal } from "./SimulateModal";
import { BlocklistCatalogModal } from "./BlocklistCatalogModal";
import { ContentFilterModal } from "./ContentFilterModal";
import { DnsMemoryBanner } from "./DnsMemoryBanner";
import { DelegationModal } from "./DelegationModal";
import { ScheduleChangeModal, ScheduledChangesPanel } from "./ScheduledChanges";
import { scheduleBlockedReason } from "./scheduledChangesForm";
import { DynamicUpdateAclModal } from "./DynamicUpdateAclModal";
import { ZoneTemplateModal } from "./ZoneTemplateModal";
import { ZoneSpreadsheetImportModal } from "./ZoneSpreadsheetImportModal";
import { ApplyTemplateModal } from "./ApplyTemplateModal";
import { ServerDetailModal } from "./ServerDetailModal";
import { AgentVersionCell } from "@/components/AgentVersionCell";
import { AgentVersionSkewList } from "@/components/AgentVersionSkewList";
import { VersionDiffersToggle } from "@/components/VersionDiffersToggle";
import { useVersionDiffersFilter } from "@/hooks/useVersionDiffersFilter";
import { versionDiffers } from "@/lib/agentVersionSkew";
import { PauseServerModal } from "@/components/ui/pause-server-modal";
import { PoolsView } from "./PoolsView";
import { cascadeList } from "@/lib/delete-cascade";
import { ConfirmDestroyModal } from "./ConfirmDestroyModal";
import { DeleteZoneDialog, BulkDeleteZonesDialog } from "./ZoneDeleteDialogs";
import { DriftView } from "./DriftView";
import { TransfersView } from "./TransfersView";
import { DelegationView } from "./DelegationView";
import {
  CertsCompactTable,
  TLSStatePill,
} from "@/pages/network/CertificatesPage";
import { useCredentialReask } from "@/hooks/useCredentialReask";
import { useFeatureModules } from "@/hooks/useFeatureModules";
import { useModuleOn } from "@/hooks/useModuleOn";
import {
  changedFields,
  listsMovedMessage,
  refetchRow,
  useFreshRow,
} from "@/hooks/useFreshRow";
import { FreshRowError } from "@/components/FreshRowError";
import {
  NEEDS_SUPERADMIN,
  disabledBecause,
  permissionGate,
  usePermissions,
} from "@/hooks/usePermissions";
import { Modal } from "@/components/ui/modal";
import { tabListProps, tabPanelProps, tabProps } from "@/components/ui/tabs";
import { DeleteChoiceModal } from "@/components/ui/delete-choice-modal";
import { Field } from "@/pages/dhcp/_shared";
import { IconCell } from "@/components/icons/IconCell";
import { IconField } from "@/components/icons/IconField";
import { SHOW_ICONS_KEY, useLocalBoolPref } from "@/lib/useLocalPref";
import { ConfirmModal } from "@/components/ui/confirm-modal";
import {
  acknowledgeAsk,
  GROUP_LEFT_WITHOUT_SERVER,
  VIEW_CLIENTS_REFUSED,
} from "@/lib/acknowledge-409";
import { HeaderButton } from "@/components/ui/header-button";
import { HeaderMenu } from "@/components/ui/header-menu";
import {
  ADD_DNS_RECORD,
  formatCombo,
  isTypingTarget,
  matchesShortcut,
} from "@/lib/shortcuts";
import { Pager } from "@/components/ui/pager";
import { AskAIButton } from "@/components/copilot/AskAIButton";
import { ServicesUsingButton } from "@/components/ServicesUsingButton";
import { ZoneScopeHint, ZoneScopePill } from "@/components/ZoneScopePill";
import {
  applianceTlsApi,
  dnsApi,
  settingsApi,
  dnsBlocklistApi,
  ipamApi,
  domainsApi,
  formatApiError,
  formatDialogError,
  tlsCertsApi,
  type DNSServerOptions,
  type DNSTrustAnchor,
  type DNSServerGroup,
  type DNSServer,
  type DNSZone,
  type ZoneNameScope,
  type ZoneServerState,
  type DNSView,
  type DNSAcl,
  type DNSRecord,
  type ServedApex,
  type DNSGroupRecord,
  type DNSImportPreview,
  type DNSRecordChange,
  type DNSBlockList,
  type DNSBlockListEntry,
  type DNSBlockListException,
  type DNSTSIGKey,
  type WindowsDNSCredentials,
  type DNSGroupSyncResult,
  type DNSServerSyncResult,
  type DNSSyncJob,
  isSyncJobFinished,
  syncJobToGroupResult,
  type ResolverPreset,
} from "@/lib/api";
import { DnstapCard } from "./DnstapOptions";
import { dnstapBody, dnstapForm, type DnstapForm } from "./dnstapForm";
import { type PreviewRequest, usePreviewResult } from "@/lib/previewResult";
import { WarningNotes } from "@/components/ui/warning-notes";
import { readWholeNumber } from "@/lib/wholeNumber";
import {
  allowListCaption,
  blockedDomainsCaption,
  feedSkippedTitle,
  feedSkippedTotal,
} from "@/lib/blocklistFeedSkipped";
import { ResizablePane, useFoldingPane } from "@/components/ui/resizable-pane";
import { isRefused } from "@/lib/refusal";
import { copyOrAlert, copyToClipboard } from "@/lib/clipboard";
import { useSecretCloseGuard } from "@/hooks/useSecretCloseGuard";
import {
  DNS_TTL_MAX,
  fqdnError,
  parseTtlInput,
  recordOwnerError,
  zoneKindForName,
  ancestorViewId,
} from "@/lib/dnsNames";
import { viewsUnsupportedReason } from "@/lib/dns-views";
import { useTableSort, SortableTh } from "@/lib/useTableSort";
import {
  ZONE_FORWARD_TRANSPORT_LABELS,
  type ZoneForwardTransport,
  zoneTransportError,
  zoneTransportOptions,
} from "@/lib/zone-forward-transport";
import { cn, swatchCls, zebraBodyCls } from "@/lib/utils";
import { FilterModePicker } from "@/components/ui/filter-mode-picker";
import { feedChip, FEED_CHIP_CLS } from "@/lib/blocklist-feed";
import { SwatchPicker } from "@/components/ui/swatch-picker";
import { CustomerChip, CustomerPicker } from "@/components/ownership/pickers";
import {
  ContextMenu,
  ContextMenuContent,
  ContextMenuItem,
  ContextMenuLabel,
  ContextMenuSeparator,
  ContextMenuTrigger,
} from "@/components/ui/context-menu";

// ── Shared primitives ─────────────────────────────────────────────────────────

// Record-type badge colours live in ``./recordTypeBadge.ts`` so
// fast-refresh stays happy (this file exports components + can't
// also export constants without tripping the lint rule).
import {
  RECORD_TYPE_BADGE,
  RECORD_TYPE_BADGE_FALLBACK,
} from "./recordTypeBadge";
import {
  APPROVAL_QUEUED_MESSAGE,
  CHANGE_REQUEST_QUERY_KEY,
  handleApprovalQueued,
} from "@/lib/approvalQueue";
import { countNoun } from "@/lib/count-noun";
import { useTestResult } from "@/lib/testResult";
import { incompleteBoxMessage } from "@/lib/incompleteBoxes";

// #1338 — a read-only user is offered no DNS write it would be refused.
// Each DNS route needs the HTTP method's action on the type it serves
// (dns/router.py ``_DNS_ROUTE_TYPES``, #3073): record writes ``dns_record``,
// zone writes ``dns_zone``, view and ACL writes ``dns_group`` (#1861), and
// blocklist entry / exception writes ``dns_blocklist`` (``delete`` for a
// delete). Server groups, servers, server options, TSIG keys, DNSSEC,
// dynamic-update ACLs, zone moves, blocklist subscriptions and pools stay
// superadmin-only. The controls ask the same.
const NEEDS_DNS_WRITE = "Requires write permission on DNS records";
const NEEDS_DNS_DELETE = "Requires delete permission on DNS records";
const NEEDS_RECORD_WRITE = NEEDS_DNS_WRITE;
const NEEDS_ZONE_WRITE = "Requires write permission on DNS zones";
const NEEDS_ZONE_DELETE = "Requires delete permission on DNS zones";
const NEEDS_GROUP_WRITE = "Requires write permission on DNS server groups";
const NEEDS_GROUP_DELETE = "Requires delete permission on DNS server groups";
const NEEDS_BLOCKLIST_WRITE = "Requires write permission on DNS blocklists";
const NEEDS_BLOCKLIST_DELETE = "Requires delete permission on DNS blocklists";

function useDnsGrants() {
  const perms = usePermissions();
  return {
    isSuperadmin: perms.isSuperadmin,
    can: perms.can,
    canWriteRecords: perms.can("write", "dns_record"),
    canDeleteRecords: perms.can("delete", "dns_record"),
  };
}

const inputCls =
  "w-full rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-ring";

type ApiError = { response?: { data?: { detail?: string } } };

function Btns({
  onClose,
  pending,
  label,
  disabled,
}: {
  onClose: () => void;
  pending: boolean;
  label?: string;
  disabled?: boolean;
}) {
  return (
    <div className="flex justify-end gap-2 pt-2">
      <button
        type="button"
        onClick={onClose}
        className="rounded-md border px-3 py-1.5 text-sm hover:bg-accent"
      >
        Cancel
      </button>
      <button
        type="submit"
        disabled={pending || disabled}
        className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
      >
        {pending ? "Saving…" : (label ?? "Save")}
      </button>
    </div>
  );
}

// ── CLI setup-guide copy block (mirrors ProxmoxPage / DHCP CreateServerModal) ──

function CopyablePre({ text, label }: { text: string; label: string }) {
  const [copied, setCopied] = useState(false);
  async function handle() {
    const ok = await copyToClipboard(text);
    if (ok) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1500);
    }
  }
  return (
    <div className="relative">
      <pre className="overflow-auto rounded bg-background p-2 pr-20 font-mono text-[11px] leading-tight whitespace-pre-wrap">
        {text}
      </pre>
      <button
        type="button"
        onClick={handle}
        className="absolute right-1.5 top-1.5 inline-flex items-center gap-1 rounded border bg-background px-2 py-0.5 text-[11px] text-muted-foreground hover:bg-accent hover:text-foreground"
        aria-label={`Copy ${label}`}
        title={`Copy ${label}`}
      >
        {copied ? (
          <>
            <Check className="h-3 w-3 text-emerald-600 dark:text-emerald-400" />
            Copied
          </>
        ) : (
          <>
            <Clipboard className="h-3 w-3" />
            Copy
          </>
        )}
      </button>
    </div>
  );
}

// ── Cloud DNS driver metadata (issue #37, Part B) ────────────────────────────
//
// The 4 cloud DNS drivers are agentless — record CRUD runs from the control
// plane against the provider API. The server modal hides the agent/host/api
// fields and renders a provider-specific credential form + setup guide.

const CLOUD_DNS_DRIVERS = [
  "cloudflare",
  "route53",
  "azure_dns",
  "google_dns",
  "digitalocean",
  "hetzner",
  "linode",
  "vultr",
] as const;
type CloudDNSDriver = (typeof CLOUD_DNS_DRIVERS)[number];

const CLOUD_DNS_LABELS: Record<CloudDNSDriver, string> = {
  cloudflare: "Cloudflare",
  route53: "AWS Route 53",
  azure_dns: "Azure DNS",
  google_dns: "Google Cloud DNS",
  digitalocean: "DigitalOcean",
  hetzner: "Hetzner DNS",
  linode: "Linode",
  vultr: "Vultr",
};

function isCloudDriver(d: string): d is CloudDNSDriver {
  return (CLOUD_DNS_DRIVERS as readonly string[]).includes(d);
}

// One credential field rendered in the provider form. ``textarea`` is used
// for the GCP service-account JSON blob; ``checkbox`` for technitium_api's
// verify_tls, which is the one credential field that is a real boolean.
interface CloudCredField {
  key: string;
  label: string;
  placeholder?: string;
  secret?: boolean;
  textarea?: boolean;
  checkbox?: boolean;
  // Only meaningful with ``checkbox``. Defaults on, matching the driver:
  // most self-hosted Technitium installs use a self-signed cert, so the
  // opt-out has to exist — but it has to be a deliberate one.
  checkboxDefault?: boolean;
  help?: string;
}

const CLOUD_DNS_FIELDS: Record<CloudDNSDriver, CloudCredField[]> = {
  cloudflare: [
    {
      key: "api_token",
      label: "API token",
      placeholder: "cloudflare scoped API token",
      secret: true,
    },
  ],
  route53: [
    {
      key: "access_key_id",
      label: "Access key ID",
      placeholder: "AKIA…",
    },
    {
      key: "secret_access_key",
      label: "Secret access key",
      placeholder: "secret access key",
      secret: true,
    },
  ],
  azure_dns: [
    { key: "tenant_id", label: "Tenant ID", placeholder: "00000000-0000-…" },
    { key: "client_id", label: "Client ID (app ID)", placeholder: "app id" },
    {
      key: "client_secret",
      label: "Client secret",
      placeholder: "client secret",
      secret: true,
    },
    {
      key: "subscription_id",
      label: "Subscription ID",
      placeholder: "subscription id",
    },
    {
      key: "resource_group",
      label: "Resource group",
      placeholder: "my-dns-rg",
    },
  ],
  google_dns: [
    {
      key: "service_account_json",
      label: "Service account key (JSON)",
      placeholder: "Paste the full service-account key JSON",
      secret: true,
      textarea: true,
    },
    { key: "project_id", label: "Project ID", placeholder: "my-gcp-project" },
  ],
  // Token-only providers (issue #327) — a single API token authenticates
  // both the DNS read + write surfaces.
  digitalocean: [
    {
      key: "api_token",
      label: "API token",
      placeholder: "DigitalOcean personal access token",
      secret: true,
    },
  ],
  hetzner: [
    {
      key: "api_token",
      label: "API token",
      placeholder: "Hetzner Cloud API token",
      secret: true,
    },
  ],
  linode: [
    {
      key: "api_token",
      label: "API token",
      placeholder: "Linode personal access token",
      secret: true,
    },
  ],
  vultr: [
    {
      key: "api_token",
      label: "API key",
      placeholder: "Vultr API key",
      secret: true,
    },
  ],
};

// ── Self-hosted agentless drivers (issue #810) ────────────────────────
//
// Same credential lifecycle as the cloud providers — a driver-specific dict
// Fernet-encrypted into the same column, sent over the same
// ``cloud_credentials`` field — but NOT cloud drivers: the operator hosts
// the server, so host/port stay meaningful and there is no provider setup
// guide or hosted-zone import to link to.

const SELF_HOSTED_CRED_FIELDS: Record<string, CloudCredField[]> = {
  technitium_api: [
    {
      key: "api_url",
      label: "Technitium API URL",
      placeholder: "https://dns.example.com:53443",
      help: "Web-service root, not the /api path. Technitium serves HTTP on 5380 and HTTPS on 53443 when TLS is enabled. A scheme is required.",
    },
    {
      key: "api_token",
      label: "API token",
      placeholder: "permanent API token",
      secret: true,
      help: "Administration → Sessions → Create Token. Requires Technitium 15.0 or later. Create it against a dedicated user that is a member of the DNS Administrators group (not the admin account) — the token inherits that user's permissions, and Zones: Modify alone cannot delete zones or see zones that already existed.",
    },
    {
      key: "verify_tls",
      label: "Verify the TLS certificate",
      checkbox: true,
      checkboxDefault: true,
      help: "Turn off only for a self-signed certificate you have no way to trust — the token is sent on every request.",
    },
  ],
};

// Every driver that takes a credential dict, cloud or self-hosted. Mirrors
// the backend's CREDENTIALED_DNS_DRIVERS.
const CRED_FIELDS_BY_DRIVER: Record<string, CloudCredField[]> = {
  ...CLOUD_DNS_FIELDS,
  ...SELF_HOSTED_CRED_FIELDS,
};

const CRED_DRIVER_LABELS: Record<string, string> = {
  ...CLOUD_DNS_LABELS,
  technitium_api: "Technitium (remote API, experimental)",
};

function CloudSetupGuide({ driver }: { driver: CloudDNSDriver }) {
  return (
    <details className="rounded border bg-background/40 text-xs">
      <summary className="cursor-pointer px-3 py-2 font-medium select-none">
        {CLOUD_DNS_LABELS[driver]} setup guide — click to expand
      </summary>
      <div className="space-y-3 border-t px-3 py-2.5 text-muted-foreground">
        {driver === "cloudflare" && (
          <div>
            <p>
              In the Cloudflare dashboard go to{" "}
              <span className="font-medium text-foreground">
                My Profile → API Tokens → Create Token
              </span>{" "}
              and use the{" "}
              <span className="font-medium text-foreground">Edit zone DNS</span>{" "}
              template (grants{" "}
              <code className="font-mono">Zone : DNS : Edit</code> +{" "}
              <code className="font-mono">Zone : Zone : Read</code>), optionally
              scoped to specific zones. Paste the generated token into the field
              above.
            </p>
          </div>
        )}
        {driver === "route53" && (
          <div>
            <p>
              Create an IAM user (or role) and attach{" "}
              <code className="font-mono">AmazonRoute53ReadOnlyAccess</code> for
              import (add <code className="font-mono">route53:GetDNSSEC</code>{" "}
              if your policy is your own, so that the import preview can name
              signed zones) plus{" "}
              <code className="font-mono">
                route53:ChangeResourceRecordSets
              </code>{" "}
              for record writes, and{" "}
              <code className="font-mono">route53:CreateHostedZone</code> +{" "}
              <code className="font-mono">route53:DeleteHostedZone</code> to add
              zones and delete them for good (a key without these two cannot).
              Then generate an access key and paste the key ID + secret above.
            </p>
          </div>
        )}
        {driver === "azure_dns" && (
          <div className="space-y-2">
            <p>
              Create a service principal scoped to the resource group holding
              your DNS zones with the{" "}
              <span className="font-medium text-foreground">
                DNS Zone Contributor
              </span>{" "}
              role:
            </p>
            <CopyablePre
              label="az service principal"
              text={
                'az ad sp create-for-rbac --role "DNS Zone Contributor" \\\n  --scopes /subscriptions/<sub>/resourceGroups/<rg>'
              }
            />
            <p>
              The command prints <code className="font-mono">appId</code>{" "}
              (client ID), <code className="font-mono">password</code> (client
              secret), and <code className="font-mono">tenant</code> (tenant
              ID).
            </p>
          </div>
        )}
        {driver === "google_dns" && (
          <div className="space-y-2">
            <p>
              Create a service account, grant it the{" "}
              <span className="font-medium text-foreground">DNS Admin</span>{" "}
              role, and download a JSON key:
            </p>
            <CopyablePre
              label="gcloud service account"
              text={
                "gcloud iam service-accounts create spatiumddi\n" +
                "gcloud projects add-iam-policy-binding <proj> \\\n" +
                "  --member serviceAccount:spatiumddi@<proj>.iam.gserviceaccount.com \\\n" +
                "  --role roles/dns.admin\n" +
                "gcloud iam service-accounts keys create key.json \\\n" +
                "  --iam-account spatiumddi@<proj>.iam.gserviceaccount.com"
              }
            />
            <p>
              Paste the contents of <code className="font-mono">key.json</code>{" "}
              into the field above.
            </p>
          </div>
        )}
        {driver === "digitalocean" && (
          <div>
            <p>
              In the DigitalOcean control panel go to{" "}
              <span className="font-medium text-foreground">
                API → Tokens → Generate New Token
              </span>
              , give it a name and{" "}
              <span className="font-medium text-foreground">Write</span> scope
              (the DNS API rides the same personal access token), then paste it
              above. Domains already under{" "}
              <span className="font-medium text-foreground">
                Networking → Domains
              </span>{" "}
              can be imported; Add Zone adds a new one there for you.
            </p>
          </div>
        )}
        {driver === "hetzner" && (
          <div>
            <p>
              In the{" "}
              <span className="font-medium text-foreground">
                Hetzner Console
              </span>
              , open the project that holds your DNS zones and go to{" "}
              <span className="font-medium text-foreground">
                Security → API tokens → Generate API token
              </span>{" "}
              with{" "}
              <span className="font-medium text-foreground">
                Read &amp; Write
              </span>{" "}
              permission (read-only is enough to list and import). Paste it
              above. Tokens from the retired DNS Console no longer work.
            </p>
          </div>
        )}
        {driver === "linode" && (
          <div>
            <p>
              In the Linode Cloud Manager go to{" "}
              <span className="font-medium text-foreground">
                Profile → API Tokens → Create a Personal Access Token
              </span>{" "}
              and grant{" "}
              <span className="font-medium text-foreground">Domains</span>{" "}
              read/write access. Paste the token above.
            </p>
          </div>
        )}
        {driver === "vultr" && (
          <div>
            <p>
              In the Vultr customer portal go to{" "}
              <span className="font-medium text-foreground">Account → API</span>
              , enable the API, and copy your{" "}
              <span className="font-medium text-foreground">API key</span>. Add
              your IP to the access-control allowlist if enabled, then paste the
              key above.
            </p>
          </div>
        )}
      </div>
    </details>
  );
}

/** Delete Server Group (#1399). The server refuses a group that still holds
 *  servers or live zones (409), so the dialog reads both first and, when the
 *  group holds either, says what it holds and offers no delete: the console
 *  never sends a delete it knows will be refused. The server's refusal stays
 *  the backstop and its reason shows in the dialog. What a delete still takes
 *  is the group's zones already in Trash, for good. */
export function DeleteDNSGroupModal({
  group,
  onConfirm,
  onClose,
  isPending,
  error,
  notice,
}: {
  group: DNSServerGroup;
  onConfirm: () => void;
  onClose: () => void;
  isPending?: boolean;
  error?: string | null;
  notice?: string | null;
}) {
  const serversQ = useQuery({
    queryKey: ["dns-servers", group.id],
    queryFn: () => dnsApi.listServers(group.id),
  });
  const zonesQ = useQuery({
    queryKey: ["dns-zones", group.id],
    queryFn: () => dnsApi.listZones(group.id),
  });
  // What else a delete destroys (#3112): the group's views, ACLs and TSIG keys
  // go with it by FK cascade and none of it goes to Trash. Counted from the
  // lists the group's tabs already read; one that fails to load is named
  // without a number.
  const configQs = [
    {
      one: "view",
      many: "views",
      q: useQuery({
        queryKey: ["dns-group-delete-count", "views", group.id],
        queryFn: () => dnsApi.listViews(group.id),
      }),
    },
    {
      one: "ACL",
      many: "ACLs",
      q: useQuery({
        queryKey: ["dns-group-delete-count", "acls", group.id],
        queryFn: () => dnsApi.listAcls(group.id),
      }),
    },
    {
      one: "TSIG key",
      many: "TSIG keys",
      q: useQuery({
        queryKey: ["dns-group-delete-count", "tsig-keys", group.id],
        queryFn: () => dnsApi.listTSIGKeys(group.id),
      }),
    },
  ];
  const title = "Delete Server Group";

  if (serversQ.isPending || zonesQ.isPending) {
    return (
      <Modal title={title} onClose={onClose}>
        <p className="text-sm text-muted-foreground">
          Checking what group "{group.name}" still holds…
        </p>
      </Modal>
    );
  }
  // A list that failed to load is read as empty: the server still refuses.
  const servers = serversQ.data?.length ?? 0;
  const zones = zonesQ.data?.length ?? 0;
  if (servers || zones) {
    const held = [
      servers ? `${servers} server${servers === 1 ? "" : "s"}` : "",
      zones ? `${zones} zone${zones === 1 ? "" : "s"}` : "",
    ]
      .filter(Boolean)
      .join(" and ");
    return (
      <Modal title={title} onClose={onClose}>
        <div className="space-y-4">
          <p className="text-sm text-muted-foreground">
            Group "{group.name}" still holds {held}, so it cannot be deleted.
            First move or delete {servers + zones === 1 ? "it" : "them"}.
            {zones > 0 &&
              ` A deleted zone goes to Trash; deleting the group then deletes its zones in Trash for good, with their ${cascadeList("dns_zone")}.`}
          </p>
          <div className="flex justify-end">
            <button
              onClick={onClose}
              className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
            >
              Close
            </button>
          </div>
        </div>
      </Modal>
    );
  }
  // Only the delete path needs the configuration counts.
  if (configQs.some(({ q }) => q.isPending)) {
    return (
      <Modal title={title} onClose={onClose}>
        <p className="text-sm text-muted-foreground">
          Checking what group "{group.name}" holds…
        </p>
      </Modal>
    );
  }
  const held = configQs
    .map(({ one, many, q }) => ({ one, many, count: q.data?.length ?? null }))
    .filter((k) => k.count === null || k.count > 0)
    .map((k) =>
      k.count === null
        ? `its ${k.many}`
        : `${k.count} ${k.count === 1 ? k.one : k.many}`,
    );
  const config =
    held.length > 0
      ? ` The group's own configuration is deleted with it, none of it into Trash: ${held.join(", ")}.`
      : "";
  return (
    <ConfirmDestroyModal
      title={title}
      description={`Permanently delete group "${group.name}"? Zones of this group already in Trash are deleted with it, with their ${cascadeList("dns_zone")}, and can no longer be restored. An external ACME client that uses one of those accounts has to register again.${config} Its server options go too. None of this can be restored.`}
      checkLabel={`I understand the group "${group.name}", its zones in Trash (with their ${cascadeList("dns_zone")}) and its views, ACLs, TSIG keys and options will be deleted for good.`}
      onConfirm={onConfirm}
      onClose={onClose}
      isPending={isPending}
      error={error}
      notice={notice}
    />
  );
}

/** Single-record delete (#4078, #4204): Move to Trash or Delete permanently.
 *  Shared by the zone view and the group-wide Records view so both offer the
 *  same choice and send the same call. `mutation` runs
 *  `{ permanent }`-parameterised; the caller owns it and the dialog state. */
function RecordDeleteModal({
  label,
  isSuperadmin,
  mutation,
  onDelete,
  onClose,
}: {
  label: React.ReactNode;
  isSuperadmin: boolean;
  mutation: {
    isPending: boolean;
    isError: boolean;
    error: unknown;
    variables?: { permanent: boolean };
  };
  onDelete: (permanent: boolean) => void;
  onClose: () => void;
}) {
  return (
    <DeleteChoiceModal
      title="Delete Record"
      intro={<>Delete {label}?</>}
      softHeading="Move to Trash (reversible)"
      softBody="The record leaves the zone and the DNS server retracts it (RFC 2136 update). A superadmin can restore it from Administration → Trash."
      softButtonLabel="Move to Trash"
      permanentBody="The record is removed immediately and retracted from the DNS server. There's no undo."
      allowPermanent={isSuperadmin}
      isSoftPending={mutation.isPending && !mutation.variables?.permanent}
      isPermanentPending={mutation.isPending && !!mutation.variables?.permanent}
      error={
        mutation.isError
          ? formatApiError(mutation.error, "Delete failed")
          : null
      }
      onSoft={() => onDelete(false)}
      onPermanent={() => onDelete(true)}
      onClose={onClose}
    />
  );
}

// ── Download helper ──────────────────────────────────────────────────────────

function downloadBlob(
  data: Blob | string,
  filename: string,
  mime = "text/plain",
) {
  const blob = data instanceof Blob ? data : new Blob([data], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  a.remove();
  URL.revokeObjectURL(url);
}

// UTC timestamp suffix used when the backend didn't send a Content-Disposition
// filename (rare — every export endpoint sets it). Matches the backend's
// "%Y%m%d-%H%M%S" format so fallback filenames sort alongside real ones.
function _utcTimestampSuffix(): string {
  return new Date()
    .toISOString()
    .slice(0, 19)
    .replace(/[-:]/g, "")
    .replace("T", "-");
}

// ── Import Zone Modal ────────────────────────────────────────────────────────

export function ImportZoneModal({
  groupId,
  zone,
  onClose,
}: {
  groupId: string;
  zone: DNSZone;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [zoneFile, setZoneFile] = useState("");
  const [strategy, setStrategy] = useState<"merge" | "replace" | "append">(
    "merge",
  );
  const [error, setError] = useState<string | null>(null);
  const [zoneWarning, setZoneWarning] = useState("");
  // #6491 — saved, but the group's DNS provider did not take it.
  const [providerWarning, setProviderWarning] = useState("");
  // #2167 — the import works on the shared records only (no view picker), so
  // a group with split-horizon views says so before anything is replaced.
  const { data: views } = useQuery({
    queryKey: ["dns-views", groupId],
    queryFn: () => dnsApi.listViews(groupId),
  });
  const hasViews = (views?.length ?? 0) > 0;

  // #6913 — the preview lasts only while the file text and the strategy stay
  // as they were.
  const settings = {
    zone_file: zoneFile,
    zone_name: zone.name,
    conflict_strategy: strategy,
  };
  const [previewed, beginPreview, dropPreview] = usePreviewResult<
    typeof settings,
    DNSImportPreview
  >(settings);
  const preview = previewed?.value ?? null;

  const previewMut = useMutation({
    mutationFn: (req: PreviewRequest<typeof settings, DNSImportPreview>) =>
      dnsApi.importZonePreview(groupId, zone.id, req.settings),
    onSuccess: (data, req) => {
      if (req.accept(data)) setError(null);
    },
    onError: (err: ApiError, req) => {
      if (req.current())
        setError(formatApiError(err, "Failed to parse zone file"));
    },
  });

  const commitMut = useMutation({
    mutationFn: () => {
      if (!previewed) throw new Error("Preview the file first");
      return dnsApi.importZoneCommit(groupId, zone.id, previewed.settings);
    },
    onSuccess: (res) => {
      qc.invalidateQueries({ queryKey: ["dns-records", zone.id] });
      qc.invalidateQueries({ queryKey: ["dns-zones", groupId] });
      if (res.zone_warning || res.provider_warning) {
        setZoneWarning(res.zone_warning ?? "");
        setProviderWarning(res.provider_warning ?? "");
        dropPreview();
        return;
      }
      onClose();
    },
    onError: (err: ApiError) => {
      setError(formatApiError(err, "Import failed"));
    },
  });

  const onFileChosen = async (e: React.ChangeEvent<HTMLInputElement>) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const text = await file.text();
    setZoneFile(text);
  };

  const renderChanges = (
    label: string,
    items: DNSRecordChange[],
    color: string,
  ) =>
    items.length > 0 && (
      <details className="rounded border" open={items.length <= 10}>
        <summary
          className={`cursor-pointer px-2 py-1 text-xs font-medium ${color}`}
        >
          {label} ({items.length})
        </summary>
        <div className="max-h-40 overflow-auto">
          <table className="w-full text-xs">
            <tbody>
              {items.map((c, i) => (
                <tr key={i} className="border-t">
                  <td className="px-2 py-0.5 font-mono">{c.name}</td>
                  <td className="px-2 py-0.5">{c.record_type}</td>
                  <td className="px-2 py-0.5 font-mono text-muted-foreground truncate max-w-xs">
                    {c.value}
                  </td>
                  <td className="px-2 py-0.5 text-muted-foreground">
                    {c.ttl ?? "—"}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </details>
    );

  return (
    <Modal title={`Import Zone File — ${zone.name}`} onClose={onClose} wide>
      <div className="space-y-3">
        <Field label="Zone file (RFC 1035 format)">
          <input
            type="file"
            accept=".zone,.db,.txt,text/plain,text/dns"
            onChange={onFileChosen}
            className="text-xs"
          />
        </Field>
        <Field label="…or paste contents">
          <textarea
            className={`${inputCls} font-mono text-xs`}
            rows={8}
            value={zoneFile}
            onChange={(e) => setZoneFile(e.target.value)}
            placeholder="$ORIGIN example.com.&#10;$TTL 3600&#10;@ IN SOA ns1 hostmaster ( 1 86400 7200 3600000 3600 )"
          />
        </Field>

        <Field label="Conflict strategy">
          <select
            className={inputCls}
            value={strategy}
            onChange={(e) =>
              setStrategy(e.target.value as "merge" | "replace" | "append")
            }
          >
            <option value="merge">
              Merge — add new, update changed, keep existing
            </option>
            <option value="replace">
              Replace — also delete records the file omits
            </option>
            <option value="append">
              Append — only add records that do not exist
            </option>
          </select>
        </Field>

        <p className="text-xs text-muted-foreground">
          Records owned by IPAM, a DNS pool, an integration, an ACME challenge
          or a dynamic-update client are never changed or deleted.
          {hasViews &&
            " This group has split-horizon views: the import works on the shared records (those with no view) only, and leaves every view's records alone."}
        </p>

        {zoneWarning && <ZoneWarning text={zoneWarning} />}
        {providerWarning && (
          <ProviderWarning
            saved="The records were saved."
            text={providerWarning}
          />
        )}
        {error && (
          <FormError className="rounded border border-destructive/40 bg-destructive/10 px-3 py-2">
            {error}
          </FormError>
        )}

        {preview && (
          <div className="space-y-2">
            <div className="text-xs text-muted-foreground">
              Parsed {preview.record_count} record
              {preview.record_count !== 1 ? "s" : ""}
              {preview.soa_detected &&
                " (SOA detected — zone SOA will not be changed)"}
            </div>
            {renderChanges("Create", preview.to_create, "text-emerald-600")}
            {renderChanges("Update", preview.to_update, "text-amber-600")}
            {renderChanges(
              "Delete (only with Replace)",
              preview.to_delete,
              "text-destructive",
            )}
            {renderChanges(
              "Unchanged",
              preview.unchanged,
              "text-muted-foreground",
            )}
            {preview.skipped.length > 0 && (
              <details className="rounded border" open>
                <summary className="cursor-pointer px-2 py-1 text-xs font-medium text-amber-600">
                  Left alone ({preview.skipped.length})
                </summary>
                <ul className="max-h-40 overflow-auto px-2 py-1 text-xs">
                  {preview.skipped.map((s, i) => (
                    <li key={i} className="break-all">
                      {s}
                    </li>
                  ))}
                </ul>
              </details>
            )}
          </div>
        )}

        <div className="flex justify-end gap-2 pt-2">
          <button
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-accent"
          >
            Cancel
          </button>
          <button
            onClick={() => previewMut.mutate(beginPreview())}
            disabled={!zoneFile || previewMut.isPending}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-accent disabled:opacity-50"
          >
            {previewMut.isPending ? "Parsing…" : "Preview"}
          </button>
          <button
            onClick={() => commitMut.mutate()}
            disabled={!preview || commitMut.isPending}
            className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            {commitMut.isPending ? "Importing…" : "Import"}
          </button>
        </div>
      </div>
    </Modal>
  );
}

// ── DNS zone tree builder (recursive: com → test.com → sub.test.com) ─────────

interface DnsTreeNode {
  domain: string; // full domain name at this level, e.g. "test.com"
  zone?: DNSZone; // set if this node corresponds to a registered zone
  // Further zones of the same name in other views of the group (split
  // horizon, uq_dns_zone_group_view_name). Each gets its own row (#4843).
  twins?: DNSZone[];
  children: DnsTreeNode[];
}

function buildDnsTree(zones: DNSZone[]): DnsTreeNode[] {
  const nodeMap = new Map<string, DnsTreeNode>();

  function getOrCreate(domain: string): DnsTreeNode {
    if (!nodeMap.has(domain)) nodeMap.set(domain, { domain, children: [] });
    return nodeMap.get(domain)!;
  }

  const tldSet = new Set<string>();

  for (const z of zones) {
    const name = z.name.replace(/\.$/, ""); // strip trailing dot
    const parts = name.split("."); // ["sub", "test", "com"]

    tldSet.add(parts[parts.length - 1]);

    // Build ancestor chain from TLD down to zone
    for (let level = 0; level < parts.length; level++) {
      const startIdx = parts.length - 1 - level;
      const domain = parts.slice(startIdx).join(".");
      getOrCreate(domain);

      if (level > 0) {
        const parentDomain = parts.slice(startIdx + 1).join(".");
        const parent = getOrCreate(parentDomain);
        const child = getOrCreate(domain);
        if (!parent.children.find((c) => c.domain === domain)) {
          parent.children.push(child);
        }
      }
    }

    const node = getOrCreate(name);
    if (node.zone) (node.twins ??= []).push(z);
    else node.zone = z;
  }

  function sortNode(n: DnsTreeNode) {
    n.children.sort((a, b) => a.domain.localeCompare(b.domain));
    n.children.forEach(sortNode);
  }

  const roots = [...tldSet]
    .sort()
    .map((tld) => nodeMap.get(tld)!)
    .filter(Boolean);
  roots.forEach(sortNode);
  return roots;
}

// ── Reverse-zone folders for the sidebar tree (#4203) ────────────────────────

// Reserved expand-state keys. A colon cannot appear in a zone name, so these
// can never collide with a `DnsTreeNode.domain` in the same session set.
const REVERSE_V4_KEY = "reverse:ipv4";
const REVERSE_V6_KEY = "reverse:ipv6";

interface ReverseFolder {
  key: string;
  label: string;
  count: number;
  children: DnsTreeNode[];
}

function isReverseV4(z: DNSZone): boolean {
  return /(^|\.)in-addr\.arpa$/i.test(z.name.replace(/\.$/, ""));
}
function isReverseV6(z: DNSZone): boolean {
  return /(^|\.)ip6\.arpa$/i.test(z.name.replace(/\.$/, ""));
}

/**
 * Split `zones` into forward tree roots (as `buildDnsTree` builds them) and
 * up to two reverse folders, IPv4 then IPv6. A folder is present only when
 * the group has a zone of that family; its children are the family's zones
 * nested as before, minus the empty `arpa` / `in-addr` / `ip6` scaffolding.
 * `buildDnsTree` itself is unchanged for its other caller.
 */
function buildZoneTreeWithReverseFolders(zones: DNSZone[]): {
  forward: DnsTreeNode[];
  folders: ReverseFolder[];
} {
  const forwardZones = zones.filter((z) => !isReverseV4(z) && !isReverseV6(z));
  const folders: ReverseFolder[] = [];
  const mk = (
    key: string,
    label: string,
    fam: DNSZone[],
    suffix: string,
  ): void => {
    if (fam.length === 0) return;
    const root = buildDnsTree(fam)[0]; // the "arpa" root
    const apex = root?.children.find((c) => c.domain === suffix);
    const children = !apex ? [] : apex.zone ? [apex] : apex.children;
    folders.push({ key, label, count: fam.length, children });
  };
  mk(
    REVERSE_V4_KEY,
    "Reverse zones (IPv4)",
    zones.filter(isReverseV4),
    "in-addr.arpa",
  );
  mk(
    REVERSE_V6_KEY,
    "Reverse zones (IPv6)",
    zones.filter(isReverseV6),
    "ip6.arpa",
  );
  return { forward: buildDnsTree(forwardZones), folders };
}

// ── Cached-list write-back after an edit (#2830) ─────────────────────────────

/**
 * Put a saved row into every cached list under `queryKey` (prefix match, so a
 * list keyed with extra params is covered too), replacing the one row by id.
 *
 * The edit dialogs seed their form once, from the row the page holds, which
 * comes from a cached list. `invalidateQueries` only starts a refetch; a
 * dialog reopened before it resolves would show the pre-save row, and an
 * untouched Save would write that back (#2462 / #2830). Writing the PUT's
 * response first closes that gap; the invalidate still runs afterwards.
 */
function patchCachedRow(
  qc: QueryClient,
  queryKey: readonly unknown[],
  saved: unknown,
) {
  const row = saved as { id?: string } | null | undefined;
  if (!row || typeof row !== "object" || !row.id) return;
  qc.setQueriesData({ queryKey }, (old: unknown) =>
    Array.isArray(old)
      ? old.map((r) =>
          r && (r as { id?: string }).id === row.id ? { ...r, ...row } : r,
        )
      : old,
  );
}

// ── Group Modal (create / edit) ───────────────────────────────────────────────

// Edit reads the group fresh on open and Save sends only what changed (#3365).
export function GroupModal(props: {
  group?: DNSServerGroup;
  onClose: () => void;
}) {
  const fresh = useFreshRow(props.group, () =>
    dnsApi.getGroup(props.group!.id),
  );
  if (fresh.error)
    return (
      <FreshRowError
        title="Edit Server Group"
        error={fresh.error}
        onRetry={fresh.retry}
        onClose={props.onClose}
      />
    );
  if (!fresh.ready) return null;
  return <GroupModalForm group={fresh.row} onClose={props.onClose} />;
}

function GroupModalForm({
  group,
  onClose,
}: {
  group?: DNSServerGroup;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [name, setName] = useState(group?.name ?? "");
  const [description, setDescription] = useState(group?.description ?? "");
  const [groupType, setGroupType] = useState(group?.group_type ?? "internal");
  // #3087 — a new group starts from Settings → DNS "Recursive by Default"
  // until the operator ticks the box; an existing group shows its own value.
  const { data: dnsDefaults } = useQuery({
    queryKey: ["settings"],
    queryFn: () => settingsApi.get(),
    enabled: !group,
    // Re-read on open: the starting value is derived from this, so a default
    // another client changed is shown as it is now (#4309).
    staleTime: 0,
    refetchOnMount: "always",
    retry: false,
  });
  const [pickedRecursive, setPickedRecursive] = useState<boolean | null>(
    group?.is_recursive ?? null,
  );
  const isRecursive =
    pickedRecursive ?? dnsDefaults?.dns_recursive_by_default ?? true;
  const setIsRecursive = (v: boolean) => setPickedRecursive(v);
  // BIND9 catalog zones (RFC 9432). Off by default. The group primary
  // publishes the catalog for secondaries outside the group (#3764).
  const [catalogZonesEnabled, setCatalogZonesEnabled] = useState(
    group?.catalog_zones_enabled ?? false,
  );
  const [catalogZoneName, setCatalogZoneName] = useState(
    group?.catalog_zone_name ?? "catalog.spatium.invalid.",
  );
  // Issue #25 — flag this group as exposed to the public internet.
  // The IPAM safety guard returns ``requires_confirmation`` when an
  // operator binds a private IP into a zone in this group.
  const [isPublicFacing, setIsPublicFacing] = useState(
    group?.is_public_facing ?? false,
  );
  // #4185 — BIND resolver cache ceiling per recursive view; blank = default.
  const [maxCacheSize, setMaxCacheSize] = useState(group?.max_cache_size ?? "");
  // #1932 — subnet reverse zones in a cloud DNS group are opt-in.
  const [autoReverseAtProvider, setAutoReverseAtProvider] = useState(
    group?.auto_reverse_zones_at_provider ?? false,
  );
  const [error, setError] = useState("");
  const [confirmRotate, setConfirmRotate] = useState(false);
  const [rotated, setRotated] = useState(false);

  const rotateMut = useMutation({
    mutationFn: (id: string) => dnsApi.rotateGroupTsigKey(id),
    onSuccess: () => {
      setConfirmRotate(false);
      setRotated(true);
      // A failed earlier attempt left its message under the form.
      setError("");
      qc.invalidateQueries({ queryKey: ["dns-groups"] });
    },
    // A refusal stays in the open confirm (announced there).
  });

  const mut = useMutation({
    mutationFn: (d: Partial<DNSServerGroup>) =>
      group ? dnsApi.updateGroup(group.id, d) : dnsApi.createGroup(d),
    onSuccess: (saved) => {
      if (group) patchCachedRow(qc, ["dns-groups"], saved);
      qc.invalidateQueries({ queryKey: ["dns-groups"] });
      onClose();
    },
    onError: (e: ApiError) => setError(formatApiError(e)),
  });

  return (
    <Modal
      title={group ? "Edit Server Group" : "New Server Group"}
      onClose={onClose}
    >
      <form
        onSubmit={(e) => {
          e.preventDefault();
          setError("");
          const body = {
            name,
            description,
            group_type: groupType,
            // An untouched new group leaves it out and the server fills it
            // from Settings as stored now (#4309).
            ...(group || pickedRecursive !== null || !dnsDefaults
              ? { is_recursive: isRecursive }
              : {}),
            catalog_zones_enabled: catalogZonesEnabled,
            catalog_zone_name: catalogZoneName.trim(),
            is_public_facing: isPublicFacing,
            auto_reverse_zones_at_provider: autoReverseAtProvider,
            max_cache_size: maxCacheSize.trim() || null,
          };
          if (!group) {
            mut.mutate(body);
            return;
          }
          // Edit sends only what the operator changed (#3365).
          const diff = changedFields(
            {
              name: group.name,
              description: group.description ?? "",
              group_type: group.group_type ?? "internal",
              is_recursive: group.is_recursive ?? true,
              catalog_zones_enabled: group.catalog_zones_enabled ?? false,
              catalog_zone_name:
                group.catalog_zone_name ?? "catalog.spatium.invalid.",
              is_public_facing: group.is_public_facing ?? false,
              auto_reverse_zones_at_provider:
                group.auto_reverse_zones_at_provider ?? false,
              max_cache_size: group.max_cache_size ?? null,
            },
            body,
          );
          if (Object.keys(diff).length === 0) {
            onClose();
            return;
          }
          mut.mutate(diff);
        }}
        className="space-y-3"
      >
        <Field label="Name">
          <input
            className={inputCls}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. internal-resolvers"
            required
            autoFocus
          />
        </Field>
        <Field label="Description">
          <input
            className={inputCls}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Optional"
          />
        </Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Type">
            <select
              className={inputCls}
              value={groupType}
              onChange={(e) => setGroupType(e.target.value)}
            >
              <option value="internal">Internal</option>
              <option value="external">External</option>
              <option value="dmz">DMZ</option>
              <option value="custom">Custom</option>
            </select>
          </Field>
          <Field label="Recursion">
            <label className="flex items-center gap-2 mt-2 cursor-pointer">
              <input
                type="checkbox"
                checked={isRecursive}
                disabled={group?.unapplied_fields?.is_recursive?.locked}
                onChange={(e) => setIsRecursive(e.target.checked)}
                className="h-4 w-4"
              />
              <span className="text-sm">Allow recursion</span>
            </label>
            {/* #4562: from the API's per-driver table. */}
            {group?.unapplied_fields?.is_recursive && (
              <p className="mt-1 text-xs text-muted-foreground">
                Not applied by{" "}
                {group.unapplied_fields.is_recursive.drivers.join(" / ")}:{" "}
                {group.unapplied_fields.is_recursive.note}.
              </p>
            )}
          </Field>
        </div>

        <label className="flex items-start gap-2 text-xs cursor-pointer select-none rounded border bg-amber-500/5 px-3 py-2">
          <input
            type="checkbox"
            className="mt-0.5 h-4 w-4"
            checked={isPublicFacing}
            onChange={(e) => setIsPublicFacing(e.target.checked)}
          />
          <span>
            <span className="font-medium">Public-facing</span>
            <span className="ml-1 text-muted-foreground">
              — flag this group as exposed to the public internet. Publishing a
              private IP (RFC 1918 / CGNAT / ULA) into a zone in this group will
              require typed-CIDR confirmation on the IPAM side.
            </span>
          </span>
        </label>

        <label className="flex items-start gap-2 text-xs cursor-pointer select-none rounded border bg-muted/20 px-3 py-2">
          <input
            type="checkbox"
            className="mt-0.5 h-4 w-4"
            checked={autoReverseAtProvider}
            onChange={(e) => setAutoReverseAtProvider(e.target.checked)}
          />
          <span>
            <span className="font-medium">
              Auto-create reverse zones at the provider
            </span>
            <span className="ml-1 text-muted-foreground">
              — cloud DNS groups only (Route 53, Azure, Google, Cloudflare, …).
              Each reverse zone is a hosted zone the provider bills for, one per
              /24 a subnet spans. Off: subnets here get no reverse zone and no
              PTRs.
            </span>
          </span>
        </label>

        {/* BIND9 catalog zones (RFC 9432). The group's is_primary server
            publishes the catalog; members of the group never consume it,
            because each already gets every zone pushed (#3764). It is for
            BIND secondaries outside the group. */}
        <div className="rounded border bg-muted/20 p-3">
          <label className="flex items-center gap-2 cursor-pointer">
            <input
              type="checkbox"
              checked={catalogZonesEnabled}
              onChange={(e) => setCatalogZonesEnabled(e.target.checked)}
              className="h-4 w-4"
            />
            <span className="text-sm font-medium">
              Publish a catalog zone (RFC 9432)
            </span>
          </label>
          <p className="mt-1 text-[11px] text-muted-foreground">
            The group primary publishes a catalog of this group&apos;s zones for
            BIND secondaries outside SpatiumDDI (BIND 9.18+). Servers in this
            group already get every zone and don&apos;t use it.
          </p>
          {group?.catalog_unsupported_warning && (
            <p className="mt-2 rounded border border-amber-500/40 bg-amber-500/10 p-2 text-[11px] text-amber-700 dark:text-amber-400">
              {group.catalog_unsupported_warning}
            </p>
          )}
          {group?.catalog_views_warning && (
            <p className="mt-2 rounded border border-amber-500/40 bg-amber-500/10 p-2 text-[11px] text-amber-700 dark:text-amber-400">
              {group.catalog_views_warning}
            </p>
          )}
          {catalogZonesEnabled && (
            <div className="mt-2">
              <label
                htmlFor="dnspage-catalog-zone-name"
                className="mb-0.5 block text-xs font-medium"
              >
                Catalog zone name
              </label>
              <input
                id="dnspage-catalog-zone-name"
                className={inputCls}
                value={catalogZoneName}
                onChange={(e) => setCatalogZoneName(e.target.value)}
                placeholder="catalog.spatium.invalid."
              />
              <p className="mt-0.5 text-[11px] text-muted-foreground">
                Synthetic FQDN — pick something inside an unroutable label (e.g.{" "}
                <code>.invalid.</code>) so it doesn't collide with a real zone.
              </p>
            </div>
          )}
        </div>

        <Field label="Resolver cache size per view (BIND9)">
          <input
            className={inputCls}
            value={maxCacheSize}
            onChange={(e) => setMaxCacheSize(e.target.value)}
            placeholder="default (a quarter of the container limit, split across views)"
            aria-label="Resolver cache size per view"
          />
          <p className="mt-0.5 text-[11px] text-muted-foreground">
            BIND <code>max-cache-size</code> for each recursive view, e.g.{" "}
            <code>64m</code>, <code>512m</code> or <code>1g</code>.{" "}
            <code>unlimited</code> and <code>0</code> are not accepted. A home
            or small office at about 10 queries/s is fine with 64–128m per view.
            Total cache memory = this value × the number of recursive views, on
            top of the zones and blocklists named loads.
          </p>
        </Field>

        {group && (
          <div className="rounded border bg-muted/20 p-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <span className="min-w-0 text-sm font-medium">
                Group TSIG key
              </span>
              <button
                type="button"
                onClick={() => setConfirmRotate(true)}
                className="shrink-0 rounded-md border px-2.5 py-1 text-xs hover:bg-muted"
              >
                Rotate…
              </button>
            </div>
            <p className="mt-1 text-[11px] text-muted-foreground">
              The key this group&apos;s agents sign dynamic updates with, and
              that its BIND9 servers allow zone transfers to. Rotate it if a
              database or backup copy may have been read.
            </p>
            {rotated && (
              <p className="mt-1 text-[11px] text-emerald-600 dark:text-emerald-400">
                Rotated. Agents pick up the new key on their next config sync.
              </p>
            )}
          </div>
        )}

        {error && <FormError className="text-sm">{error}</FormError>}
        <Btns
          onClose={onClose}
          pending={mut.isPending}
          label={group ? "Save" : "Create"}
        />
      </form>
      {group && confirmRotate && (
        <ConfirmModal
          open
          title="Rotate the group TSIG key?"
          confirmLabel="Rotate key"
          loading={rotateMut.isPending}
          error={rotateMut.error ? formatApiError(rotateMut.error) : null}
          onClose={() => {
            setConfirmRotate(false);
            rotateMut.reset();
          }}
          onConfirm={() => rotateMut.mutate(group.id)}
          message={
            <div className="space-y-2 text-sm">
              <p>
                A new secret replaces the current one, under the same key name.
                Every agent in the group re-renders its config with it on the
                next sync.
              </p>
              <p>
                A dynamic update signed with the old secret in that window is
                refused and retried. Nothing outside SpatiumDDI uses this key.
              </p>
            </div>
          }
        />
      )}
    </Modal>
  );
}

// ── Server Modal (add / edit) ─────────────────────────────────────────────────

type ServerModalProps = {
  groupId: string;
  server?: DNSServer;
  onClose: () => void;
};

// Edit reads the server fresh on open and Save sends only what changed
// (#3379): the clicked row comes from a list loaded earlier.
export function ServerModal(props: ServerModalProps) {
  const fresh = useFreshRow(props.server, () =>
    dnsApi
      .listServers(props.groupId)
      .then((rows) => rows.find((s) => s.id === props.server!.id)),
  );
  if (fresh.error)
    return (
      <FreshRowError
        title="Edit Server"
        error={fresh.error}
        onRetry={fresh.retry}
        onClose={props.onClose}
      />
    );
  if (!fresh.ready) return null;
  return <ServerModalForm {...props} server={fresh.row} />;
}

function ServerModalForm({ groupId, server, onClose }: ServerModalProps) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const editing = !!server;
  const [name, setName] = useState(server?.name ?? "");
  const [driver, setDriver] = useState(server?.driver ?? "bind9");
  const [host, setHost] = useState(server?.host ?? "");
  const [port, setPort] = useState(String(server?.port ?? 53));
  const [apiPort, setApiPort] = useState(String(server?.api_port ?? ""));
  const [roles, setRoles] = useState((server?.roles ?? []).join(", "));
  // #5336 — agent-managed (not an agentless driver) rows report their own roles.
  const rolesReadOnly = editing && !!server && !server.is_agentless;
  const [notes, setNotes] = useState(server?.notes ?? "");
  const [apiKey, setApiKey] = useState("");
  const [isEnabled, setIsEnabled] = useState(server?.is_enabled ?? true);
  // #934 — move this server to another group, and designate the group's
  // primary. Edit-only: on create the group is the one you are creating it
  // in, and the primary flag is auto-elected when the group has none.
  const [targetGroupId, setTargetGroupId] = useState(
    server?.group_id ?? groupId,
  );
  const [isPrimary, setIsPrimary] = useState(server?.is_primary ?? false);
  const [error, setError] = useState("");

  // Only needed for the move picker, so don't fetch it on the create path.
  const { data: allGroups = [] } = useQuery({
    queryKey: ["dns-groups"],
    queryFn: () => dnsApi.listGroups(),
    enabled: editing,
  });

  // Windows credential state — same contract as the DHCP modal:
  //   * On edit with creds: username/password blank to keep, type to replace.
  //   * The connection settings are seeded from what is stored, and only the
  //     ones the operator changes are sent (the backend merges a partial
  //     block over the stored one), so an untouched save keeps them.
  const [winSeed] = useState(() =>
    server?.driver === "windows_dns" && server.has_credentials
      ? winrmFormFrom(server.winrm_settings)
      : undefined,
  );
  const winInitial = winSeed ?? WINRM_FORM_DEFAULTS;
  const [winUsername, setWinUsername] = useState("");
  const [winPassword, setWinPassword] = useState("");
  const [winPort, setWinPort] = useState(winInitial.port);
  const [winTransport, setWinTransport] = useState<
    WindowsDNSCredentials["transport"]
  >(winInitial.transport);
  const [winUseTLS, setWinUseTLS] = useState(winInitial.useTls);
  const [winVerifyTLS, setWinVerifyTLS] = useState(winInitial.verifyTls);
  const [winClearCreds, setWinClearCreds] = useState(false);

  // Cloud DNS credential state (issue #37, Part B). Provider-specific dict
  // keyed by field. On edit, fields render blank ("leave blank to keep") and
  // we only send the cloud_credentials block when the operator types
  // something — or {} to clear.
  const [cloudCreds, setCloudCreds] = useState<Record<string, string>>({});
  const [cloudClearCreds, setCloudClearCreds] = useState(false);

  // A driver switch drops the stored credential, so the new driver has none.
  const hasExistingCreds =
    !!server?.has_credentials && server.driver === driver;
  // What the certificate checkbox shows until it is touched: the stored
  // setting where the API returns it (technitium_api), else verify.
  const storedVerifyTLS =
    server?.driver === driver ? (server?.verify_tls ?? true) : true;

  // The port WinRM will use: the typed one, else the default for TLS.
  const winEffectivePort = (port: string, useTls: boolean) =>
    parseInt(port, 10) || (useTls ? 5986 : 5985);
  // #4135 — a moved host / port needs the stored WinRM password or API token
  // entered again (or cleared).
  const reask = useCredentialReask(
    {
      host,
      port,
      ...(winSeed && driver === "windows_dns"
        ? { winrmPort: winEffectivePort(winPort, winUseTLS) }
        : {}),
    },
    server && {
      host: server.host,
      port: server.port,
      ...(winSeed && driver === "windows_dns"
        ? { winrmPort: winEffectivePort(winSeed.port, winSeed.useTls) }
        : {}),
    },
    () => {
      setWinUsername("");
      setWinPassword("");
      setCloudCreds((c) => {
        const { api_token: _drop, ...rest } = c;
        return rest;
      });
    },
    driver === "windows_dns"
      ? winSeed && {
          stored: winSeed,
          useTls: winUseTLS,
          verifyTls: winVerifyTLS,
          transport: winTransport,
        }
      : {
          stored: { verifyTls: storedVerifyTLS },
          verifyTls:
            cloudCreds.verify_tls === undefined
              ? storedVerifyTLS
              : cloudCreds.verify_tls === "true",
        },
  );
  // The API returns neither half of the WinRM login, so both are asked.
  const mustEnterWinUsername =
    driver === "windows_dns" &&
    reask.asks(hasExistingCreds) &&
    !winClearCreds &&
    !winUsername;
  const mustEnterWinPassword =
    driver === "windows_dns" &&
    reask.asks(hasExistingCreds) &&
    !winClearCreds &&
    !winPassword;

  const cloudDriver = isCloudDriver(driver) ? driver : null;
  // Any driver that takes a credential dict — the cloud providers plus
  // self-hosted technitium_api (#810). ``cloudDriver`` stays the narrower
  // test for the bits that are genuinely cloud-only: the hosted-provider
  // setup guide, the "no host/port" layout, and the hosted-zone import link.
  const credFields = CRED_FIELDS_BY_DRIVER[driver] ?? null;
  const mustEnterApiToken =
    !!credFields?.some((f) => f.key === "api_token") &&
    reask.asks(hasExistingCreds) &&
    !cloudClearCreds &&
    !(cloudCreds.api_token ?? "").trim();

  // What either Test Connection is about; the answer is shown only while these
  // hold. The stored-credential test too: beside a changed field it would read
  // as an answer for what the dialog now shows.
  const [testResult, setTestResult, startTest] = useTestResult<{
    ok: boolean;
    message: string;
  }>({
    driver,
    host,
    port,
    winUsername,
    winPassword,
    winPort,
    winTransport,
    winUseTLS,
    winVerifyTLS,
    winClearCreds,
    cloudCreds,
    cloudClearCreds,
  });

  const testMut = useMutation({
    mutationFn: () => {
      // The settings as the dialog shows them. A blank user name or password
      // is left out, so the API fills it from the stored credential (and asks
      // for the password where that may not be sent to this address, #6300).
      const creds: Partial<WindowsDNSCredentials> = winrmSettingsPayload({
        port: winPort,
        transport: winTransport ?? "ntlm",
        useTls: winUseTLS,
        verifyTls: winVerifyTLS,
      });
      if (winUsername) creds.username = winUsername;
      if (winPassword) creds.password = winPassword;
      return dnsApi.testWindowsCredentials({
        host,
        credentials: creds,
        ...(editing && hasExistingCreds ? { server_id: server!.id } : {}),
      });
    },
    onMutate: startTest,
    onSuccess: (result) => setTestResult(result),
    onError: (e: ApiError) =>
      setTestResult({ ok: false, message: formatApiError(e, "Test failed") }),
  });

  // Probe a saved credentialed agentless server with its STORED credentials
  // (#810). Separate from testMut, which is the Windows/WinRM pre-save probe:
  // this endpoint has no plaintext mode, so it needs a saved row — which is
  // why the button only appears when editing.
  const credTestMut = useMutation({
    mutationFn: () => dnsApi.testServerConnection(groupId, server!.id),
    onMutate: startTest,
    onSuccess: (result) => setTestResult(result),
    onError: (e: ApiError) =>
      setTestResult({ ok: false, message: formatApiError(e, "Test failed") }),
  });

  // #7379 — the refused Save that would leave the group without a server,
  // kept so that confirming sends it again with the acknowledgement.
  const [serviceLoss, setServiceLoss] = useState<{
    message: string;
    payload: Record<string, unknown>;
  } | null>(null);

  const mut = useMutation({
    mutationFn: (d: Record<string, unknown>) =>
      server
        ? dnsApi.updateServer(groupId, server.id, d)
        : dnsApi.createServer(groupId, d),
    onSuccess: (saved) => {
      if (server) patchCachedRow(qc, ["dns-servers", groupId], saved);
      // Prefix-invalidate EVERY group's server list, not just this one.
      // A #934 move writes rows in two groups (the server leaves one and
      // joins the other) and primary re-election touches a sibling in each,
      // so scoping this to `groupId` left the target group's cached list
      // wrong for the full 30 s `staleTime` — the moved server invisible in
      // both places if the operator navigated straight there.
      qc.invalidateQueries({ queryKey: ["dns-servers"] });
      // Also the group list: since #934 a group row carries `server_drivers`,
      // which a move changes on BOTH sides — and that field is what decides
      // which groups this picker offers, so a stale one would keep offering
      // a group the move now refuses (or hide one it would now accept).
      qc.invalidateQueries({ queryKey: ["dns-groups"] });
      onClose();
    },
    onError: (e: ApiError, payload) => {
      const message = acknowledgeAsk(e, GROUP_LEFT_WITHOUT_SERVER);
      if (message) setServiceLoss({ message, payload });
      else {
        setServiceLoss(null);
        setError(formatApiError(e));
      }
    },
  });

  function submit(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    const roleList = roles
      .split(/[,\s]+/)
      .map((r) => r.trim())
      .filter(Boolean);

    const cloud = isCloudDriver(driver);

    // #6434 — a port that is no number is refused here, not sent as blank.
    let dnsPort: number | null = 443;
    let apiPortField: { api_port?: number | null };
    try {
      if (!cloud) dnsPort = readWholeNumber("DNS port", port, 1, 65535);
      apiPortField = serverApiPortField({ driver, cloud, apiPort }, editing);
    } catch (err) {
      setError((err as Error).message);
      return;
    }

    const payload: Record<string, unknown> = {
      name,
      driver,
      // Cloud drivers are agentless — there's no host/port/api_port to reach.
      // Send a stable sentinel host so the row is valid; the provider API is
      // addressed via the stored cloud credentials, not host:port.
      host: cloud ? driver : host,
      port: dnsPort,
      // Hidden for cloud + technitium_api: omitted on edit so the stored
      // value survives (#1596 reads an explicit null as "clear").
      ...apiPortField,
      // #5336 — an agent-managed server's roles are reported by its agent and
      // the API refuses an edit; only new rows and agentless drivers send them.
      ...(rolesReadOnly ? {} : { roles: roleList }),
      notes,
      is_enabled: isEnabled,
      ...(apiKey && !cloud && driver !== "windows_dns"
        ? { api_key: apiKey }
        : {}),
      // #934 — only on edit, and only when actually changed. Sending an
      // unchanged group_id is a server-side no-op, but sending is_primary
      // unchanged would still take the demotion path on every save.
      ...(editing && targetGroupId !== server!.group_id
        ? { group_id: targetGroupId }
        : {}),
      ...(editing && isPrimary !== server!.is_primary
        ? { is_primary: isPrimary }
        : {}),
    };

    if (credFields) {
      const label = CRED_DRIVER_LABELS[driver] ?? driver;
      if (cloudClearCreds) {
        payload.cloud_credentials = {};
      } else {
        // Text fields and checkboxes are collected separately because
        // "did the operator change this?" means different things for each.
        // A text field is changed when it's non-empty; a checkbox always has
        // a value, so it counts as changed only when it has been TOUCHED —
        // `cloudCreds[key]` is undefined until the onChange fires. Treating
        // an untouched checkbox as a change would submit a credential blob
        // on every save; ignoring a touched one would make unticking
        // "Verify the TLS certificate" a silent no-op.
        const typed = credFields.filter((f) => !f.checkbox);
        const boxes = credFields.filter((f) => f.checkbox);
        const entered: Record<string, string | boolean> = {};
        for (const f of typed) {
          const v = (cloudCreds[f.key] ?? "").trim();
          if (v) entered[f.key] = v;
        }
        const touchedBoxes = boxes.filter(
          (f) => cloudCreds[f.key] !== undefined,
        );
        const anyTyped = Object.keys(entered).length > 0;

        if (anyTyped || touchedBoxes.length > 0) {
          // First-time create requires every typed field — a partial
          // credential set can't authenticate. On edit, the server merges the
          // submitted keys over the stored blob, so a partial set is fine and
          // untouched fields keep their stored values.
          const missing = typed.filter((f) => !entered[f.key]);
          if (!editing && missing.length > 0) {
            setError(
              `${label} requires all credential fields: ${typed
                .map((f) => f.label)
                .join(", ")}.`,
            );
            return;
          }
          // On create every checkbox is sent (its rendered state is what the
          // operator saw and accepted); on edit only the touched ones, so the
          // rest keep whatever is stored.
          for (const f of editing ? touchedBoxes : boxes) {
            const raw = cloudCreds[f.key];
            entered[f.key] =
              raw === undefined ? (f.checkboxDefault ?? true) : raw === "true";
          }
          payload.cloud_credentials = entered;
        } else if (!editing) {
          setError(`Enter ${label} credentials to enable this server.`);
          return;
        }
        // editing + nothing entered or touched → omit cloud_credentials
        // entirely (None = leave stored creds alone).
      }
    }

    if (driver === "windows_dns") {
      if (winClearCreds) {
        payload.windows_credentials = {};
      } else if (winUsername || winPassword || editing) {
        // Path B is opt-in: only send a creds block if the user entered
        // something, or if we're editing a server that may already have
        // creds (lets them flip transport / port without re-typing).
        // With stored credentials only the changed settings are sent, so an
        // untouched setting keeps its stored value.
        const creds: Partial<WindowsDNSCredentials> = winrmSettingsPayload(
          {
            port: winPort,
            transport: winTransport ?? "ntlm",
            useTls: winUseTLS,
            verifyTls: winVerifyTLS,
          },
          winSeed,
        );
        if (winUsername) creds.username = winUsername;
        if (winPassword) creds.password = winPassword;
        // First-time set requires both. Edit path is merge — backend
        // checks "have stored creds" before accepting partials.
        if (
          !editing &&
          (winUsername || winPassword) &&
          (!winUsername || !winPassword)
        ) {
          setError(
            "Windows DNS Path B requires both username and password to enable WinRM. Leave both blank for Path A only (RFC 2136).",
          );
          return;
        }
        if (
          (winUsername || winPassword || (editing && hasExistingCreds)) &&
          Object.keys(creds).length > 0
        ) {
          payload.windows_credentials = creds;
        }
      }
    }

    if (server) {
      // Edit sends only what the operator changed (#3379); credentials,
      // api_key, group move and primary flag are already conditional above.
      const baseKeys = [
        "name",
        "driver",
        "host",
        "port",
        "api_port",
        "roles",
        "notes",
        "is_enabled",
      ];
      const base = Object.fromEntries(
        baseKeys.filter((k) => k in payload).map((k) => [k, payload[k]]),
      );
      const rest = Object.fromEntries(
        Object.entries(payload).filter(([k]) => !baseKeys.includes(k)),
      );
      const serverWas = (s: DNSServer) => ({
        name: s.name,
        driver: s.driver,
        host: s.host,
        port: s.port,
        api_port: s.api_port ?? null,
        roles: s.roles ?? [],
        notes: s.notes ?? "",
        is_enabled: s.is_enabled,
      });
      const out = {
        ...changedFields(serverWas(server), base),
        ...rest,
      };
      if (Object.keys(out).length === 0) {
        onClose();
        return;
      }
      // roles goes whole: refuse when another client changed it (#5179).
      void listsMovedMessage(
        serverWas(server),
        out,
        () =>
          dnsApi.listServers(groupId).then((rows) => {
            const r = rows.find((x) => x.id === server.id);
            return r && serverWas(r);
          }),
        { roles: "Roles" },
      ).then((msg) => (msg ? setError(msg) : mut.mutate(out)));
      return;
    }
    mut.mutate(payload);
  }

  return (
    <Modal
      title={server ? `Edit ${server.name}` : "Add Server"}
      onClose={onClose}
    >
      <form onSubmit={submit} className="space-y-3">
        <div className="grid grid-cols-2 gap-3">
          <Field label="Name">
            <input
              className={inputCls}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="ns1"
              required
              autoFocus
            />
          </Field>
          <Field label="Driver">
            <select
              className={inputCls}
              value={driver}
              onChange={(e) => setDriver(e.target.value)}
              // Provider/driver is immutable on edit — changing it would
              // strand the stored credentials + rendered config.
              disabled={editing}
            >
              <option value="bind9">BIND9 (agent-managed)</option>
              <option value="powerdns">PowerDNS (agent-managed)</option>
              <option value="technitium">Technitium (agent-managed)</option>
              <option value="technitium_api">
                Technitium (agentless, remote API) — Experimental
              </option>
              <option value="windows_dns">
                Windows DNS (agentless, RFC 2136 + optional WinRM)
              </option>
              <optgroup label="Cloud DNS (agentless)">
                {CLOUD_DNS_DRIVERS.map((d) => (
                  <option key={d} value={d}>
                    {CLOUD_DNS_LABELS[d]}
                  </option>
                ))}
              </optgroup>
            </select>
          </Field>
        </div>
        {driver === "windows_dns" && (
          <div className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-300">
            <strong>Windows DNS:</strong>{" "}
            <span className="font-medium">Path A</span> (no credentials):
            records are written via RFC 2136 — zones must exist in Windows DNS
            Manager with <em>Nonsecure and secure</em> dynamic updates enabled.{" "}
            <span className="font-medium">Path B</span> (credentials below):
            records are written with PowerShell over WinRM, secure-only zones
            included, primary zones can be created and existing zones imported.
            DNSSEC signing is done in DNS Manager. No agent container required
            either way.
          </div>
        )}
        {driver === "powerdns" && (
          <div className="rounded-md border border-violet-500/30 bg-violet-500/10 px-3 py-2 text-xs text-violet-800 dark:text-violet-300">
            <strong>PowerDNS:</strong> agent-managed. Run the{" "}
            <code className="rounded bg-violet-500/20 px-1">
              ghcr.io/spatiumnorth/dns-powerdns
            </code>{" "}
            container alongside this server (it keeps zones in embedded LMDB
            storage; no external DB needed). Records apply via the local
            PowerDNS REST API on port 8081 (loopback only). The agent generates
            and rotates the API key automatically — leave the field below blank.
          </div>
        )}
        {driver === "technitium" && (
          <div className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-800 dark:text-emerald-300">
            <strong>Technitium:</strong> agent-managed. Run the{" "}
            <code className="rounded bg-emerald-500/20 px-1">
              ghcr.io/spatiumnorth/dns-technitium
            </code>{" "}
            container alongside this server. Serves primary, secondary, stub and
            forward zones, and native DoT, DoH and DoQ listeners (set from the
            group&apos;s Options). DNSSEC signing is BIND9 and PowerDNS only.
            The agent provisions and rotates its own API token automatically —
            leave the field below blank.
          </div>
        )}
        {driver === "technitium_api" && (
          <div className="rounded-md border border-emerald-500/30 bg-emerald-500/10 px-3 py-2 text-xs text-emerald-800 dark:text-emerald-300">
            <strong>Technitium (remote API) — Experimental in 1.0:</strong> one
            server per group, zones SpatiumDDI creates, no DNS pools and no
            group options or zone transfer / notify / query ACLs (the API
            refuses them). Agentless. For a Technitium server{" "}
            <em>you already run</em> — nothing is deployed, and record CRUD runs
            from the SpatiumDDI control plane against its HTTP API. Enter the
            API URL and a permanent token below; they're stored Fernet-encrypted
            and never returned by the API. Use the agent-managed{" "}
            <code>technitium</code> driver instead if you want SpatiumDDI to run
            the daemon. DNSSEC, forwarders and the native blocklists are
            agent-managed only for now.
          </div>
        )}
        {cloudDriver && (
          <div className="rounded-md border border-sky-500/30 bg-sky-500/10 px-3 py-2 text-xs text-sky-800 dark:text-sky-300">
            <strong>{CLOUD_DNS_LABELS[cloudDriver]}:</strong> agentless. Record
            CRUD runs from the SpatiumDDI control plane against the provider API
            — no agent container, host, or port to configure. Provide the
            provider credentials below; they're stored Fernet-encrypted and
            never returned by the API. Once registered you can pull existing
            hosted zones in via{" "}
            <span className="font-medium">DNS Import → Cloud</span>.
          </div>
        )}
        {!cloudDriver && (
          <>
            <div className="grid grid-cols-2 gap-3">
              <Field label="Host / IP">
                <input
                  className={inputCls}
                  value={host}
                  onChange={(e) => setHost(e.target.value)}
                  placeholder="10.0.0.53"
                  required
                />
              </Field>
              <Field label="DNS Port">
                <input
                  className={inputCls}
                  value={port}
                  onChange={(e) => setPort(e.target.value)}
                  placeholder="53"
                />
              </Field>
            </div>
            {/* technitium_api addresses the daemon's HTTP API through the
                credential block's api_url, not through api_port/api_key —
                those two exist for the agent-managed drivers. Host + DNS
                port above stay meaningful: they're the DNS service address
                shown in the UI and used by health checks. */}
            {driver !== "technitium_api" && driver !== "windows_dns" && (
              <div className="grid grid-cols-2 gap-3">
                <Field label="API Port (rndc / REST)">
                  <input
                    className={inputCls}
                    value={apiPort}
                    onChange={(e) => setApiPort(e.target.value)}
                    placeholder={
                      driver === "powerdns"
                        ? "8081 (PowerDNS REST, loopback)"
                        : driver === "technitium"
                          ? "5380 (Technitium API, loopback)"
                          : driver === "bind9"
                            ? "953 (rndc)"
                            : "953 / 8081"
                    }
                  />
                </Field>
                {driver === "powerdns" || driver === "technitium" ? (
                  <Field label="API Key">
                    <input
                      className={`${inputCls} bg-muted/50 cursor-not-allowed`}
                      value="(generated by agent on first boot)"
                      disabled
                      readOnly
                    />
                  </Field>
                ) : (
                  <Field
                    label={
                      server ? "New API Key (leave blank to keep)" : "API Key"
                    }
                  >
                    <input
                      autoComplete="new-password"
                      type="password"
                      className={inputCls}
                      value={apiKey}
                      onChange={(e) => setApiKey(e.target.value)}
                      placeholder={server ? "unchanged" : "optional"}
                    />
                  </Field>
                )}
              </div>
            )}
          </>
        )}
        {rolesReadOnly ? (
          <Field label="Roles">
            <div className="text-sm">
              {(server?.roles ?? []).length === 0
                ? "—"
                : (server?.roles ?? []).join(", ")}
            </div>
            <p className="mt-1 text-xs text-muted-foreground">
              Reported by the server&apos;s agent; set AGENT_ROLES on the agent
              to change them. Recursion is set on the server group and its
              options.
            </p>
          </Field>
        ) : (
          <Field label="Roles (comma-separated)">
            <input
              className={inputCls}
              value={roles}
              onChange={(e) => setRoles(e.target.value)}
              placeholder="authoritative, recursive"
            />
          </Field>
        )}
        <Field label="Notes">
          <input
            className={inputCls}
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            placeholder="Optional notes"
          />
        </Field>
        {!editing && (
          <BlocklistCoverageWarning groupId={groupId} driver={driver} />
        )}
        {editing && (
          <>
            <Field label="Server group">
              <select
                className={inputCls}
                value={targetGroupId}
                onChange={(e) => setTargetGroupId(e.target.value)}
              >
                {allGroups.map((g) => {
                  // A group is single-driver, so the server can only move to
                  // one that is empty or already runs its driver. Incompatible
                  // groups are shown DISABLED with the reason rather than
                  // hidden: an operator looking for a group they can see in
                  // the sidebar should find out why it isn't available here,
                  // not conclude it has vanished. The server's current group
                  // always stays selectable, whatever it contains — otherwise
                  // an already-mixed group could not render its own value.
                  const drivers = g.server_drivers ?? [];
                  const foreign = drivers.filter((d) => d !== driver);
                  const isCurrent = g.id === server!.group_id;
                  const blocked = !isCurrent && foreign.length > 0;
                  return (
                    <option key={g.id} value={g.id} disabled={blocked}>
                      {g.name}
                      {blocked ? ` — runs ${foreign.join(", ")}` : ""}
                    </option>
                  );
                })}
              </select>
              {targetGroupId !== server!.group_id && (
                <p className="mt-1 text-xs text-amber-600 dark:text-amber-400">
                  Moving this server re-renders both groups&rsquo; config. Its
                  per-zone sync state and any queued record updates for the old
                  group&rsquo;s zones are discarded, and the agent picks up the
                  new group&rsquo;s config on its next poll.
                </p>
              )}
              {(targetGroupId !== server!.group_id ||
                driver !== server!.driver) && (
                <BlocklistCoverageWarning
                  groupId={targetGroupId}
                  driver={driver}
                />
              )}
            </Field>
            <label className="flex items-start gap-2 text-sm">
              <input
                type="checkbox"
                className="mt-0.5"
                checked={isPrimary}
                onChange={(e) => setIsPrimary(e.target.checked)}
              />
              <span>
                <span className="font-medium">Primary for this group</span>
                <span className="block text-xs text-muted-foreground">
                  The server DDNS and record writes are applied at. Exactly one
                  per group &mdash; ticking this demotes whichever server holds
                  it now. A group left without one has a primary re-elected
                  automatically, so the flag can only be moved, not cleared.
                </span>
              </span>
            </label>
          </>
        )}
        <label className="flex items-start gap-2 text-sm">
          <input
            type="checkbox"
            className="mt-0.5"
            checked={isEnabled}
            onChange={(e) => setIsEnabled(e.target.checked)}
          />
          <span>
            <span className="font-medium">Enabled</span>
            <span className="block text-xs text-muted-foreground">
              Uncheck to turn this server off — SpatiumDDI will skip it in the
              health probe, the bi-directional sync task, and record-op writes.
              Useful during Windows DNS / DC maintenance. A server without an
              agent is sent what changed meanwhile once it is enabled again.
              Status will read <code>disabled</code> until then.
            </span>
          </span>
        </label>

        {driver === "windows_dns" && (
          <div className="rounded-md border border-sky-500/40 bg-sky-500/5 p-3 space-y-3">
            <div className="text-xs">
              <div className="font-medium text-sky-600 dark:text-sky-400">
                Path B — WinRM / PowerShell (optional)
              </div>
              <p className="mt-1 text-muted-foreground">
                With credentials, SpatiumDDI writes records with PowerShell over
                WinRM, creates primary zones and imports existing ones.
                Credentials are stored Fernet-encrypted and never returned by
                the API. Leave blank to stay on Path A only (records via RFC
                2136).
              </p>
            </div>

            <details className="rounded border bg-background/40 text-xs">
              <summary className="cursor-pointer px-3 py-2 font-medium select-none">
                Windows setup checklist — click to expand
              </summary>
              <div className="space-y-3 border-t px-3 py-2.5 text-muted-foreground">
                <div>
                  <div className="font-medium text-foreground">
                    1. Enable WinRM on the DNS server
                  </div>
                  <pre className="mt-1 rounded bg-muted p-2 font-mono text-[11px] whitespace-pre-wrap">
                    Enable-PSRemoting -Force
                  </pre>
                </div>
                <div>
                  <div className="font-medium text-foreground">
                    2. Grant the service account access
                  </div>
                  <p>
                    Add the account to{" "}
                    <code className="font-mono">Remote Management Users</code>{" "}
                    (transport) and to{" "}
                    <code className="font-mono">DnsAdmins</code> for record and
                    zone writes (read-only needs only the first). DCs have the
                    same domain group quirks as Windows DHCP — see the DHCP
                    server checklist if you hit <code>0x80080005</code>.
                  </p>
                </div>
                <div>
                  <div className="font-medium text-foreground">
                    3. Verify from another host
                  </div>
                  <pre className="mt-1 rounded bg-muted p-2 font-mono text-[11px] whitespace-pre-wrap">
                    {
                      "Invoke-Command <host> { Get-DnsServerZone } -Credential (Get-Credential)"
                    }
                  </pre>
                </div>
              </div>
            </details>

            {hasExistingCreds && !winClearCreds && (
              <div className="flex items-center justify-between rounded border bg-background/50 px-3 py-2 text-xs">
                <span>
                  <span className="font-medium">Credentials set.</span> Leave
                  fields blank to keep them, or enter new values to replace.
                </span>
                <button
                  type="button"
                  onClick={() => setWinClearCreds(true)}
                  className="rounded border px-2 py-0.5 text-[11px] hover:bg-muted"
                >
                  Clear
                </button>
              </div>
            )}
            {winClearCreds && (
              <div className="flex items-center justify-between rounded border border-destructive/40 bg-destructive/5 px-3 py-2 text-xs">
                <span className="text-destructive">
                  Credentials will be removed on save (Path A only afterward).
                </span>
                <button
                  type="button"
                  onClick={() => setWinClearCreds(false)}
                  className="rounded border px-2 py-0.5 text-[11px] hover:bg-muted"
                >
                  Undo
                </button>
              </div>
            )}

            <div
              className={`grid grid-cols-2 gap-3 ${winClearCreds ? "opacity-40 pointer-events-none" : ""}`}
            >
              <Field
                label="Username"
                hint={mustEnterWinUsername ? reask.hint : undefined}
              >
                <input
                  className={inputCls}
                  value={winUsername}
                  onChange={(e) => setWinUsername(e.target.value)}
                  required={mustEnterWinUsername}
                  placeholder={
                    mustEnterWinUsername ? reask.placeholder : "CORP\\dnsreader"
                  }
                  autoComplete="off"
                />
              </Field>
              <Field
                label="Password"
                hint={mustEnterWinPassword ? reask.hint : undefined}
              >
                <input
                  type="password"
                  className={inputCls}
                  value={winPassword}
                  onChange={(e) => setWinPassword(e.target.value)}
                  required={mustEnterWinPassword}
                  placeholder={
                    mustEnterWinPassword
                      ? reask.placeholder
                      : hasExistingCreds
                        ? "(unchanged)"
                        : "optional"
                  }
                  autoComplete="new-password"
                />
              </Field>
              <Field label="WinRM Port">
                <input
                  type="number"
                  className={inputCls}
                  value={winPort}
                  onChange={(e) => setWinPort(e.target.value)}
                />
              </Field>
              <Field label="Auth Transport">
                <select
                  className={inputCls}
                  value={winTransport}
                  onChange={(e) =>
                    setWinTransport(
                      e.target.value as WindowsDNSCredentials["transport"],
                    )
                  }
                >
                  <option value="ntlm">NTLM</option>
                  <option value="basic">Basic</option>
                  <option value="credssp">CredSSP</option>
                </select>
              </Field>
              <Field label="Use HTTPS (port 5986)">
                <input
                  type="checkbox"
                  checked={winUseTLS}
                  onChange={(e) => {
                    setWinUseTLS(e.target.checked);
                    if (e.target.checked && winPort === "5985")
                      setWinPort("5986");
                    if (!e.target.checked && winPort === "5986")
                      setWinPort("5985");
                  }}
                />
              </Field>
              <Field label="Verify TLS certificate">
                <input
                  type="checkbox"
                  checked={winVerifyTLS}
                  disabled={!winUseTLS}
                  onChange={(e) => setWinVerifyTLS(e.target.checked)}
                />
              </Field>
            </div>

            <div
              className={`flex items-center gap-3 ${winClearCreds ? "opacity-40 pointer-events-none" : ""}`}
            >
              <button
                type="button"
                onClick={() => testMut.mutate()}
                disabled={
                  testMut.isPending ||
                  !host ||
                  mustEnterWinPassword ||
                  mustEnterWinUsername ||
                  (!winUsername && !(editing && hasExistingCreds))
                }
                className="rounded-md border px-3 py-1.5 text-xs hover:bg-accent disabled:opacity-50"
              >
                {testMut.isPending ? "Testing…" : "Test Connection"}
              </button>
              {editing &&
                hasExistingCreds &&
                !mustEnterWinPassword &&
                !mustEnterWinUsername &&
                !(winUsername && winPassword) && (
                  <span className="text-[11px] text-muted-foreground">
                    {winUsername
                      ? "will use the stored password"
                      : winPassword
                        ? "will use the stored user name"
                        : "will use stored credentials"}
                  </span>
                )}
              {testResult && (
                <span
                  role={testResult.ok ? "status" : "alert"}
                  className={`text-xs ${testResult.ok ? "text-emerald-600 dark:text-emerald-400" : "text-destructive"}`}
                >
                  {testResult.ok ? "✓ " : "✗ "}
                  {testResult.message}
                </span>
              )}
            </div>
          </div>
        )}

        {credFields && (
          <div className="rounded-md border border-sky-500/40 bg-sky-500/5 p-3 space-y-3">
            <div className="text-xs">
              <div className="font-medium text-sky-600 dark:text-sky-400">
                {CRED_DRIVER_LABELS[driver] ?? driver} credentials
              </div>
              <p className="mt-1 text-muted-foreground">
                Stored Fernet-encrypted and never returned by the API.
                {editing && hasExistingCreds
                  ? " Leave fields blank to keep the stored credentials, or enter new values to replace them."
                  : ""}
              </p>
            </div>

            {cloudDriver && <CloudSetupGuide driver={cloudDriver} />}

            {editing && hasExistingCreds && !cloudClearCreds && (
              <div className="flex items-center justify-between rounded border bg-background/50 px-3 py-2 text-xs">
                <span>
                  <span className="font-medium">Credentials set.</span> Leave
                  fields blank to keep them, or enter new values to replace.
                </span>
                <button
                  type="button"
                  onClick={() => setCloudClearCreds(true)}
                  className="rounded border px-2 py-0.5 text-[11px] hover:bg-muted"
                >
                  Clear
                </button>
              </div>
            )}
            {cloudClearCreds && (
              <div className="flex items-center justify-between rounded border border-destructive/40 bg-destructive/5 px-3 py-2 text-xs">
                <span className="text-destructive">
                  Credentials will be removed on save — this server won't be
                  able to reach its API until new credentials are set.
                </span>
                <button
                  type="button"
                  onClick={() => setCloudClearCreds(false)}
                  className="rounded border px-2 py-0.5 text-[11px] hover:bg-muted"
                >
                  Undo
                </button>
              </div>
            )}

            <div
              className={`space-y-3 ${cloudClearCreds ? "opacity-40 pointer-events-none" : ""}`}
            >
              {credFields.map((f) =>
                f.checkbox ? (
                  <label
                    key={f.key}
                    className="flex items-start gap-2 text-xs cursor-pointer"
                  >
                    <input
                      type="checkbox"
                      className="mt-0.5"
                      checked={
                        (cloudCreds[f.key] ??
                          String(
                            f.key === "verify_tls"
                              ? storedVerifyTLS
                              : (f.checkboxDefault ?? true),
                          )) === "true"
                      }
                      onChange={(e) =>
                        setCloudCreds((c) => ({
                          ...c,
                          [f.key]: String(e.target.checked),
                        }))
                      }
                    />
                    <span>
                      <span className="font-medium">{f.label}</span>
                      {f.help && (
                        <span className="block text-muted-foreground">
                          {f.help}
                        </span>
                      )}
                    </span>
                  </label>
                ) : (
                  <Field
                    key={f.key}
                    label={f.label}
                    hint={
                      f.key === "api_token" && mustEnterApiToken
                        ? reask.hint
                        : undefined
                    }
                  >
                    {f.textarea ? (
                      <textarea
                        className={`${inputCls} font-mono text-xs`}
                        rows={6}
                        value={cloudCreds[f.key] ?? ""}
                        onChange={(e) =>
                          setCloudCreds((c) => ({
                            ...c,
                            [f.key]: e.target.value,
                          }))
                        }
                        placeholder={
                          editing && hasExistingCreds
                            ? "(unchanged)"
                            : (f.placeholder ?? "")
                        }
                        autoComplete="off"
                      />
                    ) : (
                      <input
                        type={f.secret ? "password" : "text"}
                        className={inputCls}
                        value={cloudCreds[f.key] ?? ""}
                        onChange={(e) =>
                          setCloudCreds((c) => ({
                            ...c,
                            [f.key]: e.target.value,
                          }))
                        }
                        required={f.key === "api_token" && mustEnterApiToken}
                        placeholder={
                          f.key === "api_token" && mustEnterApiToken
                            ? reask.placeholder
                            : editing && hasExistingCreds
                              ? "(unchanged)"
                              : (f.placeholder ?? "")
                        }
                        autoComplete="new-password"
                      />
                    )}
                    {f.help && (
                      <p className="mt-1 text-[11px] text-muted-foreground">
                        {f.help}
                      </p>
                    )}
                  </Field>
                ),
              )}
            </div>

            {cloudDriver && editing && server && (
              <button
                type="button"
                onClick={() =>
                  navigate("/admin/dns-import", {
                    state: { cloudServerId: server.id },
                  })
                }
                className="inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs hover:bg-accent"
              >
                <ExternalLink className="h-3.5 w-3.5" />
                Sync from provider (DNS Import → Cloud)
              </button>
            )}

            {editing && server && hasExistingCreds && (
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => credTestMut.mutate()}
                  disabled={credTestMut.isPending}
                  className="inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-xs hover:bg-accent disabled:opacity-50"
                >
                  {credTestMut.isPending ? "Testing…" : "Test Connection"}
                </button>
                <span className="text-[11px] text-muted-foreground">
                  Uses the stored credentials — save any changes first.
                </span>
              </div>
            )}
            {testResult && (
              <p
                role={testResult.ok ? "status" : "alert"}
                className={`text-xs ${testResult.ok ? "text-emerald-600 dark:text-emerald-400" : "text-destructive"}`}
              >
                {testResult.ok ? "✓ " : "✗ "}
                {testResult.message}
              </p>
            )}
          </div>
        )}

        {server && !cloudDriver && (
          <p className="text-xs text-muted-foreground">
            Servers can also be auto-registered by the DNS agent container — see{" "}
            <code>DNS_AGENT_KEY</code> in deployment docs.
          </p>
        )}
        {error && <FormError className="text-sm">{error}</FormError>}
        <Btns
          onClose={onClose}
          pending={mut.isPending}
          label={server ? "Save" : "Add Server"}
          disabled={
            mustEnterWinPassword || mustEnterWinUsername || mustEnterApiToken
          }
        />
      </form>
      <ConfirmModal
        open={serviceLoss !== null}
        title="Leave a server group without a server?"
        message={serviceLoss?.message}
        confirmLabel="Save anyway"
        tone="destructive"
        loading={mut.isPending}
        // A refused re-send closes this and is the form's error.
        error={null}
        onConfirm={() =>
          mut.mutate({
            ...serviceLoss!.payload,
            acknowledge_service_loss: true,
          })
        }
        onClose={() => setServiceLoss(null)}
      />
    </Modal>
  );
}

// ── DNSSEC card (Phase 3c.fe) ────────────────────────────────────────────

/**
 * Operator-facing DNSSEC management for a single zone. Renders the
 * current state (signed / unsigned + last sync timestamp), the
 * Sign / Unsign action buttons, and the DS rrset list with one-click
 * copy so operators can paste into their parent registrar.
 *
 * Driver gating happens server-side — clicking "Sign" against a
 * non-PowerDNS group returns 422 with a clear error which we surface
 * via the mutation's onError. Operators get the message inline rather
 * than the button being mysteriously absent.
 */
// #7391 — the order that keeps a zone answering. SpatiumDDI does not look at
// the parent zone, so every text that says "unsign" says this instead.
const UNSIGN_ORDER =
  "Before unsigning, remove the DS record at the parent (registrar) and wait for its TTL to run out: with a DS and no signatures, validating resolvers answer SERVFAIL for every name in the zone.";

function DnssecCard({
  groupId,
  zoneId,
  zoneName,
  initiallyEnabled,
  canSign,
}: {
  groupId: string;
  zoneId: string;
  zoneName: string;
  initiallyEnabled: boolean;
  /** #6159 — the group's ``dnssec_signing_supported``. */
  canSign: boolean;
}) {
  const qc = useQueryClient();
  const [error, setError] = useState<string | null>(null);
  const [copiedIdx, setCopiedIdx] = useState<number | null>(null);
  const [policyId, setPolicyId] = useState<string>("");
  // Picked here and not applied (#6919). A policy the zone has stored fills
  // the picker too, and must not hold back a Save.
  const [policyPicked, setPolicyPicked] = useState(false);
  const [confirmUnsign, setConfirmUnsign] = useState(false);
  // #1861 — the zone is editable by a DNS Editor, but DNSSEC signing and key
  // management stay superadmin-only (the sign / unsign / rollover routes).
  const { isSuperadmin } = usePermissions();

  const info = useQuery({
    queryKey: ["dns-zone-dnssec-info", groupId, zoneId],
    queryFn: () => dnsApi.getZoneDnssecInfo(groupId, zoneId),
    refetchOnWindowFocus: true,
    refetchInterval: initiallyEnabled ? 10_000 : false,
  });
  // DNSSEC policies (issue #49) — operator picks one when signing a BIND9
  // zone; null/empty ⇒ BIND built-in "default".
  const policies = useQuery({
    queryKey: ["dns-dnssec-policies"],
    queryFn: () => dnsApi.listDnssecPolicies(),
  });
  // Seed the picker from the zone's stored policy so it reflects what's
  // actually applied (rather than always showing "default policy").
  useEffect(() => {
    if (info.data?.dnssec_policy_id) setPolicyId(info.data.dnssec_policy_id);
  }, [info.data?.dnssec_policy_id]);

  const invalidate = () => {
    qc.invalidateQueries({
      queryKey: ["dns-zone-dnssec-info", groupId, zoneId],
    });
    qc.invalidateQueries({ queryKey: ["dns-zones", groupId] });
  };

  // policy: a UUID / null sets-or-resets the policy (fresh sign);
  // ``undefined`` omits it so a re-sign keeps the zone's current policy.
  const signMut = useMutation({
    mutationFn: (policy: string | null | undefined) =>
      dnsApi.signZoneDnssec(groupId, zoneId, policy),
    onSuccess: () => {
      setError(null);
      setPolicyPicked(false);
      invalidate();
    },
    onError: (e: ApiError) => setError(formatApiError(e, "Sign failed")),
  });
  const unsignMut = useMutation({
    mutationFn: () => dnsApi.unsignZoneDnssec(groupId, zoneId),
    onSuccess: () => {
      setError(null);
      setConfirmUnsign(false);
      invalidate();
    },
    onError: (e: ApiError) => setError(formatApiError(e, "Unsign failed")),
  });
  const ackDsMut = useMutation({
    mutationFn: () => dnsApi.ackZoneDnssecDsChange(groupId, zoneId),
    onSuccess: () => {
      setError(null);
      invalidate();
    },
    onError: (e: ApiError) => setError(formatApiError(e, "Acknowledge failed")),
  });
  const removedDsMut = useMutation({
    mutationFn: (records: string[]) =>
      dnsApi.ackZoneDnssecDsRemoved(groupId, zoneId, records),
    onSuccess: () => {
      setError(null);
      invalidate();
    },
    onError: (e: ApiError) => setError(formatApiError(e, "Acknowledge failed")),
  });
  const rolloverMut = useMutation({
    mutationFn: (keyTag: number) =>
      dnsApi.rolloverZoneDnssecKey(groupId, zoneId, keyTag),
    onSuccess: () => {
      setError(null);
      invalidate();
    },
    onError: (e: ApiError) => setError(formatApiError(e, "Rollover failed")),
  });

  const enabled = info.data?.dnssec_enabled ?? initiallyEnabled;
  const dsRecords = info.data?.dnssec_ds_records ?? [];
  const unsignedDs = info.data?.unsigned_ds_records ?? [];
  const earlierDs = info.data?.earlier_ds_records ?? [];
  const syncedAt = info.data?.dnssec_synced_at ?? null;
  const dsChangedAt = info.data?.dnssec_ds_changed_at ?? null;
  const keys = info.data?.keys ?? [];
  const multiSigner = info.data?.dnssec_multi_signer ?? false;
  const signingServers = info.data?.signing_servers ?? 0;
  const signingUnmanaged = info.data?.signing_unmanaged ?? false;
  const unmanagedNote =
    "DNSSEC is not supported on the agentless Technitium API driver: there is no agent to keep the zone signed on a new server, a re-created zone or a lost volume. Use an agent-managed Technitium, BIND9 or PowerDNS group for signed zones.";
  // The agentless Technitium API driver keeps its own disabled button and
  // explanation; any other group without signing shows no Sign button.
  const cannotSign = !canSign && !signingUnmanaged;
  const busy =
    signMut.isPending || unsignMut.isPending || rolloverMut.isPending;

  function copyDs(idx: number, value: string) {
    void copyToClipboard(value).then((ok) => {
      if (!ok) {
        setError("Copy to clipboard failed");
        return;
      }
      setCopiedIdx(idx);
      setTimeout(() => setCopiedIdx((c) => (c === idx ? null : c)), 1500);
    });
  }

  return (
    <div className="rounded-md border bg-muted/30 p-3 space-y-3">
      {multiSigner && (
        <div
          role="alert"
          className="rounded border border-destructive/40 bg-destructive/10 p-2 text-xs text-destructive"
        >
          <span className="font-medium">
            Signed by {countNoun(signingServers, "server")}.
          </span>{" "}
          Every server in this group signs the zone with its own keys, so the DS
          below matches at most one of them and validating resolvers get
          SERVFAIL from the others. Keep a single DNS server in the group
          (delete or move the others — disabling a server does not stop it
          serving the zone), or unsign the zone. {UNSIGN_ORDER} Re-signing is
          refused until then.
        </div>
      )}
      {info.data?.unapplied_warning && (
        <div
          role="alert"
          className="rounded border border-amber-500/40 bg-amber-500/10 p-2 text-xs text-amber-700 dark:text-amber-300"
        >
          {info.data.unapplied_warning}
        </div>
      )}
      {signingUnmanaged && (
        <div className="rounded border border-amber-500/40 bg-amber-500/10 p-2 text-xs text-amber-700 dark:text-amber-300">
          {enabled
            ? "DNSSEC not managed. This zone was signed through the Technitium API driver and keeps serving signed, but SpatiumDDI does not keep it signed: it is not re-signed on a new server, a re-created zone or a lost volume. You can still unsign it."
            : unmanagedNote}
        </div>
      )}
      <div
        data-testid="dnssec-card-header"
        className="flex flex-wrap items-center justify-between gap-3"
      >
        <div className="min-w-0 flex-1 basis-48">
          <div className="text-sm font-medium">DNSSEC</div>
          <div className="text-xs text-muted-foreground">
            {enabled ? (
              <>
                Zone is{" "}
                <span className="font-medium text-emerald-600">signed</span>
                {syncedAt ? (
                  <>
                    {" — last sync "}
                    <time
                      className="font-mono"
                      title={new Date(syncedAt).toLocaleString()}
                    >
                      {new Date(syncedAt).toLocaleString()}
                    </time>
                  </>
                ) : (
                  " — agent has not yet reported DS records"
                )}
              </>
            ) : (
              <>
                Zone is <span className="font-medium">unsigned</span>.{" "}
                {cannotSign
                  ? "Signing is not available here: a server in this group cannot sign zones."
                  : "Sign to generate the signing keys (a single CSK on BIND’s default policy, a KSK + ZSK pair on a custom one) and publish DS records to the parent registrar. BIND9 (inline-signing) + PowerDNS."}
              </>
            )}
          </div>
        </div>
        <div
          data-testid="dnssec-card-actions"
          className="flex min-w-0 max-w-full flex-wrap items-center gap-2 [&>button]:shrink-0 [&>button]:whitespace-nowrap"
        >
          {enabled ? (
            <>
              {!cannotSign && (
                <button
                  type="button"
                  disabled={busy || signingUnmanaged}
                  onClick={() => signMut.mutate(undefined)}
                  className="rounded border px-2 py-1 text-xs hover:bg-accent disabled:opacity-50"
                  title={
                    signingUnmanaged
                      ? unmanagedNote
                      : "Re-run sign (keeps the current policy)"
                  }
                  {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
                >
                  {signMut.isPending ? "Re-signing…" : "Re-sign"}
                </button>
              )}
              <button
                type="button"
                disabled={busy || info.isLoading}
                onClick={() => {
                  setError(null);
                  setConfirmUnsign(true);
                }}
                className="rounded border border-destructive/40 bg-destructive/10 px-2 py-1 text-xs text-destructive hover:bg-destructive/20 disabled:opacity-50"
                {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
              >
                {unsignMut.isPending ? "Unsigning…" : "Unsign"}
              </button>
            </>
          ) : cannotSign ? null : (
            <>
              <select
                value={policyId}
                onChange={(e) => {
                  setPolicyId(e.target.value);
                  setPolicyPicked(e.target.value !== "");
                }}
                className="min-w-0 max-w-full rounded border bg-background px-2 py-1 text-xs"
                aria-label="DNSSEC signing policy"
                data-unadded={
                  policyPicked
                    ? "The DNSSEC signing policy is picked and the zone is not signed. Press Sign zone, or set the picker back to the default policy."
                    : undefined
                }
                title="DNSSEC signing policy (applied by BIND9 and Technitium; PowerDNS ignores it)"
                {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
              >
                <option value="">default policy</option>
                {(policies.data ?? [])
                  .filter((p) => p.name !== "default")
                  .map((p) => (
                    <option key={p.id} value={p.id}>
                      {p.name} ({p.algorithm}
                      {p.nsec3 ? ", NSEC3" : ""})
                    </option>
                  ))}
              </select>
              <button
                type="button"
                disabled={busy || signingUnmanaged}
                title={signingUnmanaged ? unmanagedNote : undefined}
                onClick={() => signMut.mutate(policyId || null)}
                className="rounded bg-emerald-600 px-3 py-1 text-xs font-medium text-white hover:bg-emerald-700 disabled:opacity-50"
                {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
              >
                {signMut.isPending ? "Signing…" : "Sign zone"}
              </button>
            </>
          )}
        </div>
      </div>

      {error && !confirmUnsign && (
        <FormError className="rounded border border-destructive/40 bg-destructive/10 px-2 py-1.5">
          {error}
        </FormError>
      )}

      <ConfirmModal
        open={confirmUnsign}
        title={`Unsign ${zoneName.replace(/\.$/, "")}`}
        tone="destructive"
        autoFocusCancel
        confirmLabel="Unsign"
        loading={unsignMut.isPending}
        error={error}
        requireCheckboxLabel="The parent zone holds no DS record for this zone, or I removed it and its TTL has run out."
        onConfirm={() => unsignMut.mutate()}
        onClose={() => {
          setError(null);
          setConfirmUnsign(false);
        }}
        message={
          <div className="space-y-2">
            <p>{UNSIGN_ORDER}</p>
            <p>SpatiumDDI does not look at the parent zone.</p>
            {dsRecords.length > 0 ? (
              <>
                <p>The DS records of this zone&apos;s keys:</p>
                <ul className="space-y-1">
                  {dsRecords.map((ds, idx) => (
                    <li key={idx}>
                      <code className="break-all font-mono text-[11px]">
                        {ds}
                      </code>
                    </li>
                  ))}
                </ul>
              </>
            ) : (
              <p>
                No DS records are reported for this zone here. A DS published
                earlier, or for a zone signed elsewhere, can still be at the
                parent.
              </p>
            )}
          </div>
        }
      />

      {unsignedDs.length > 0 && (
        <div>
          <div className="mb-1 text-xs text-muted-foreground">
            {enabled
              ? "DS records handed out before, for keys that are being replaced or are gone. Remove any that is still at the parent."
              : "DS records the zone had when it was unsigned. None of them may stay at the parent: remove any that is still there."}
          </div>
          <ul className="space-y-1">
            {unsignedDs.map((ds, idx) => (
              <li
                key={idx}
                className="flex items-center gap-2 rounded border bg-background px-2 py-1.5"
              >
                <code className="flex-1 break-all font-mono text-[11px]">
                  {ds}
                  {!enabled && earlierDs.includes(ds) && (
                    <span className="block font-sans text-muted-foreground">
                      from an earlier signing
                    </span>
                  )}
                </code>
                <button
                  type="button"
                  // Its own numbers: the signed zone's list below counts
                  // from 0 too.
                  onClick={() => copyDs(-1 - idx, ds)}
                  className="shrink-0 rounded border px-2 py-0.5 text-[10px] hover:bg-accent"
                >
                  {copiedIdx === -1 - idx ? "Copied" : "Copy"}
                </button>
              </li>
            ))}
          </ul>
          <button
            type="button"
            className="mt-1 text-xs underline disabled:opacity-50"
            disabled={removedDsMut.isPending}
            onClick={() => removedDsMut.mutate(unsignedDs)}
            {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
          >
            {unsignedDs.length === 1
              ? "It is gone from the parent"
              : "All of these are gone from the parent"}
          </button>
        </div>
      )}

      {enabled && keys.length > 0 && (
        <div>
          <div className="mb-1 text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
            Keys
          </div>
          <table className="w-full text-[11px]">
            <thead className="text-left text-muted-foreground">
              <tr>
                <th className="py-0.5 pr-2">Tag</th>
                <th className="py-0.5 pr-2">Type</th>
                <th className="py-0.5 pr-2">Algo</th>
                <th className="py-0.5 pr-2">State</th>
                <th className="py-0.5" />
              </tr>
            </thead>
            <tbody>
              {keys.map((k) => (
                <tr key={`${k.key_type}-${k.key_tag}`} className="border-t">
                  <td className="py-0.5 pr-2 font-mono">{k.key_tag}</td>
                  <td className="py-0.5 pr-2 uppercase">{k.key_type}</td>
                  <td className="py-0.5 pr-2">
                    {k.algorithm_name
                      ? `${k.algorithm_name} (${k.algorithm})`
                      : k.algorithm}
                  </td>
                  <td className="py-0.5 pr-2">{k.state}</td>
                  <td className="py-0.5 text-right">
                    <button
                      type="button"
                      disabled={busy}
                      onClick={() => rolloverMut.mutate(k.key_tag)}
                      className="rounded border px-1.5 py-0.5 text-[10px] hover:bg-accent disabled:opacity-50"
                      title="Force a key rollover (BIND9 rndc dnssec -rollover, Technitium rolloverDnsKey)"
                      {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
                    >
                      Roll
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      {enabled && (
        <div>
          <div className="mb-1 text-[11px] font-medium uppercase tracking-wide text-muted-foreground">
            DS records — paste these at the parent registrar for{" "}
            <code className="font-mono">{zoneName.replace(/\.$/, "")}</code>
          </div>
          {/* #3154: PowerDNS's sign op returns the DS at once. The BIND9
              agent reports a key's DS only once BIND would publish it as CDS
              (DSState rumoured or omnipresent, agent drivers/bind9.py
              _DS_SUBMITTABLE_STATES): about a day after signing on the
              default policy. */}
          {dsRecords.length === 0 ? (
            <div className="rounded border border-amber-500/30 bg-amber-500/10 px-2 py-1.5 text-xs text-amber-700 dark:text-amber-300">
              No DS records yet. PowerDNS reports them right after it signs the
              zone. BIND9 offers a new key&apos;s DS only once the signed zone
              has propagated, about a day after signing under the default
              policy.
            </div>
          ) : (
            <ul className="space-y-1">
              {/* #4566: the server generated new keys (a zone re-created
                  after a lost volume or on a replaced node is signed again)
                  or rolled them, so the parent holds a DS that is going
                  stale. */}
              {dsChangedAt && (
                <li
                  role="alert"
                  className="rounded border border-amber-500/30 bg-amber-500/10 px-2 py-1.5 text-xs text-amber-700 dark:text-amber-300"
                >
                  <span className="font-medium">
                    DS records changed{" "}
                    <time dateTime={dsChangedAt}>
                      {new Date(dsChangedAt).toLocaleString()}
                    </time>
                    .
                  </span>{" "}
                  The server&apos;s keys were regenerated or rolled. Publish the
                  records below at the parent zone: validating resolvers fail
                  the zone while the parent holds only the earlier DS.{" "}
                  <button
                    type="button"
                    className="underline"
                    disabled={ackDsMut.isPending}
                    onClick={() => ackDsMut.mutate()}
                    {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
                  >
                    I have published it
                  </button>
                </li>
              )}
              {dsRecords.map((ds, idx) => (
                <li
                  key={idx}
                  className="flex items-center gap-2 rounded border bg-background px-2 py-1.5"
                >
                  <code className="flex-1 break-all font-mono text-[11px]">
                    {ds}
                  </code>
                  <button
                    type="button"
                    onClick={() => copyDs(idx, ds)}
                    className="shrink-0 rounded border px-2 py-0.5 text-[10px] hover:bg-accent"
                  >
                    {copiedIdx === idx ? "Copied" : "Copy"}
                  </button>
                </li>
              ))}
            </ul>
          )}
          <div className="mt-2 text-[11px] text-muted-foreground">
            Multiple algorithms are normal — publish them all. BIND9 and
            Technitium roll keys per the policy; PowerDNS never rolls them. This
            list refreshes after each rollover.
          </div>
        </div>
      )}
    </div>
  );
}

// ── Zone Modal (add / edit) ───────────────────────────────────────────────────

type ZoneModalProps = {
  groupId: string;
  views: DNSView[];
  zone?: DNSZone;
  initialName?: string;
  // The view a new zone opens on. Sub-zone and the tree's "Create zone here"
  // pass the parent's, so a child of a view-pinned zone stays in that view
  // unless the operator picks otherwise; "No view" serves a zone in EVERY view.
  initialViewId?: string | null;
  onClose: () => void;
};

// Edit reads the zone fresh on open (#3269): the row the page holds comes
// from a cached zone list that may predate a change made elsewhere, and the
// form is seeded once from it. Save then sends only what the operator changed.
export function ZoneModal(props: ZoneModalProps) {
  const fresh = useFreshRow(props.zone, () =>
    dnsApi
      .listZones(props.groupId)
      .then((zones) => zones.find((z) => z.id === props.zone!.id)),
  );
  if (fresh.error)
    return (
      <FreshRowError
        title="Edit Zone"
        error={fresh.error}
        onRetry={fresh.retry}
        onClose={props.onClose}
      />
    );
  if (!fresh.ready) return null;
  return <ZoneModalForm {...props} zone={fresh.row} />;
}

function ZoneModalForm({
  groupId,
  views,
  zone,
  initialName,
  initialViewId,
  onClose,
}: ZoneModalProps) {
  const own = useOwnershipModules();
  const qc = useQueryClient();
  const [name, setName] = useState(
    zone?.name?.replace(/\.$/, "") ?? initialName ?? "",
  );
  // Sub-zone opens with ".<parent>" pre-filled so the operator types the
  // leading label first; a focused input puts the caret at the END of a
  // pre-fill, which made "xp" read ".parentxp" (#2464). Park it at the start.
  const nameRef = useRef<HTMLInputElement>(null);
  useEffect(() => {
    if (!zone && initialName?.startsWith(".")) {
      nameRef.current?.setSelectionRange(0, 0);
    }
    // Once, on open: later renders must not move a caret the operator placed.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);
  // #1784 — the experimental agentless Technitium driver writes only the
  // zone name + Primary type, and the API refuses a changed SOA / TTL or a
  // non-Primary type there. Shared ["dns-groups"] cache, so no new request
  // when the group list is already loaded.
  const { data: groupList } = useQuery({
    queryKey: ["dns-groups"],
    queryFn: () => dnsApi.listGroups(),
    staleTime: 30_000,
  });
  const group = groupList?.find((g) => g.id === groupId);
  const groupDrivers = group?.server_drivers ?? [];
  // #6159 — what the group's servers cannot do is not offered (the API
  // refuses it).
  const unsupportedTypes = group?.unsupported_zone_types ?? [];
  const canSign = group?.dnssec_signing_supported !== false;
  const technitiumApi = groupDrivers.includes("technitium_api");
  // PowerDNS serves primary and secondary zones only (#4570).
  const powerdns = groupDrivers.includes("powerdns");
  // #3087 — Type and TTL start from Settings → DNS (Default Zone Type /
  // Default Zone TTL) until the operator changes them. An existing zone
  // shows its own values. The settings read is best-effort: a role that
  // may not read Settings keeps the built-in "primary" / 3600.
  const { data: dnsDefaults } = useQuery({
    queryKey: ["settings"],
    queryFn: () => settingsApi.get(),
    enabled: !zone,
    // Re-read on open; Type and TTL derive from it until picked (#4309).
    staleTime: 0,
    refetchOnMount: "always",
    retry: false,
  });
  const [pickedZoneType, setPickedZoneType] = useState<string | null>(
    zone?.zone_type ?? null,
  );
  const [pickedTtl, setPickedTtl] = useState<string | null>(
    zone ? String(zone.ttl ?? 3600) : null,
  );
  // The agentless Technitium driver applies only a Primary zone, so a stored
  // default zone type it would refuse is not offered.
  const defaultType = dnsDefaults?.dns_default_zone_type ?? "primary";
  const zoneType =
    pickedZoneType ??
    (technitiumApi || powerdns || unsupportedTypes.includes(defaultType)
      ? "primary"
      : defaultType);
  // A stored type stays selectable, so an existing zone saves as it is.
  const offersType = (type: string) =>
    !unsupportedTypes.includes(type) || zone?.zone_type === type;
  const setZoneType = setPickedZoneType;
  const ttl = pickedTtl ?? String(dnsDefaults?.dns_default_ttl ?? 3600);
  const setTtl = setPickedTtl;
  // #1310 — on create, a primary zone's Kind follows its name until the
  // operator picks one. A name under in-addr.arpa / ip6.arpa is a
  // reverse-lookup zone, and IPAM publishes PTR records only into kind
  // "reverse" zones, so the old fixed "forward" default left such a zone
  // without a single PTR. Secondary, stub and forward zones keep that
  // default, as the API does: IPAM cannot write into them. An existing
  // zone shows the kind it is stored with.
  const [pickedKind, setPickedKind] = useState<string | null>(
    zone?.kind ?? null,
  );
  const kind =
    pickedKind ?? (zoneType === "primary" ? zoneKindForName(name) : "forward");
  const [viewId, setViewId] = useState(
    zone ? (zone.view_id ?? "") : (initialViewId ?? ""),
  );
  const [primaryNs, setPrimaryNs] = useState(zone?.primary_ns ?? "");
  const [adminEmail, setAdminEmail] = useState(zone?.admin_email ?? "");
  const [dnssec, setDnssec] = useState(zone?.dnssec_enabled ?? false);
  // #5974 — BIND9 per-zone counters. Offered only where a server keeps them.
  const [statistics, setStatistics] = useState(
    zone?.statistics_enabled ?? false,
  );
  // #1861 — DNSSEC at create is superadmin-only; the zone itself is not.
  const { isSuperadmin: zoneIsSuperadmin } = usePermissions();
  const [color, setColor] = useState<string | null>(zone?.color ?? null);
  // Client-side FQDN check (create only — the name is locked on edit).
  const nameErr = !zone && name.trim() ? fqdnError(name) : null;
  // #986 — TLD scope hint under the name field. Classified server-side so
  // there is exactly one implementation of the rules (a TypeScript copy
  // would drift from the one that decides the pill in the zone table); on
  // edit the name is locked, so the zone's own stored detail is used and
  // no request is made. 250 ms debounce, same as GlobalSearch.
  const [debouncedName, setDebouncedName] = useState("");
  useEffect(() => {
    const timer = setTimeout(() => setDebouncedName(name.trim()), 250);
    return () => clearTimeout(timer);
  }, [name]);
  const { data: liveScope } = useQuery({
    queryKey: ["dns-name-scope", debouncedName],
    queryFn: () => dnsApi.classifyZoneName(debouncedName),
    // Only while creating, only once the name has a dot — a bare label is
    // almost always mid-typing, and flashing "Undelegated" at someone who
    // has typed "exa" is noise, not a warning.
    enabled: !zone && debouncedName.includes(".") && !nameErr,
    staleTime: 5 * 60_000,
  });
  const scopeDetail = zone ? zone.name_scope_detail : liveScope;
  // Forward-zone config — only shown / submitted when zoneType === "forward".
  const [forwardersText, setForwardersText] = useState(
    (zone?.forwarders ?? []).join(", "),
  );
  const [forwardOnly, setForwardOnly] = useState(zone?.forward_only ?? true);
  // #2121 — the zone's OWN upstream transport, default plain DNS. The
  // group's forward transport applies to its resolver forwarders only.
  const [forwardTransport, setForwardTransport] =
    useState<ZoneForwardTransport>(zone?.forward_transport ?? "do53");
  const [forwardTlsHostname, setForwardTlsHostname] = useState(
    zone?.forward_tls_hostname ?? "",
  );
  // #3582 — BIND's per-zone check-names and max-records-per-type. Only a BIND9
  // server applies them, so the fields are offered (and sent) for an
  // all-BIND9 group; the API refuses them on any other driver.
  const bindZoneOptions =
    zoneType !== "forward" &&
    groupDrivers.every((d) => d === "bind9") &&
    !technitiumApi;
  const [checkNames, setCheckNames] = useState(zone?.check_names ?? "");
  const [maxRecords, setMaxRecords] = useState(
    zone?.max_records_per_type != null ? String(zone.max_records_per_type) : "",
  );
  const maxRecordsText = maxRecords.trim();
  const maxRecordsErr =
    maxRecordsText !== "" &&
    !(/^\d+$/.test(maxRecordsText) && Number(maxRecordsText) <= 1_000_000)
      ? "Enter a whole number from 0 to 1000000 (0 = no limit), or leave empty for BIND's default of 100."
      : null;
  const transportChoices = zoneTransportOptions(groupDrivers);
  // A stored transport this group can no longer offer stays visible.
  if (!transportChoices.includes(forwardTransport)) {
    transportChoices.push(forwardTransport);
  }
  const transportErr = zoneTransportError(
    forwardTransport,
    forwardTlsHostname,
    groupDrivers,
  );
  // The API holds an edit to the transport only when the transport or its
  // hostname changes, so a zone stored before the check stays editable; the
  // form shows the problem but blocks the save on the same terms.
  const transportChanged =
    !zone ||
    forwardTransport !== (zone.forward_transport ?? "do53") ||
    forwardTlsHostname.trim() !== (zone.forward_tls_hostname ?? "");
  // Secondary / stub primaries (issue #336) — the master IPs (ip or
  // ip@port) this zone transfers FROM. Only shown / submitted for
  // secondary + stub types.
  const [mastersText, setMastersText] = useState(
    (zone?.masters ?? []).join(", "),
  );
  // #3568 — per-primary TSIG key + TLS hostname, keyed by the master entry.
  const [masterOpts, setMasterOpts] = useState<
    Record<string, { tsig_key: string; tls_hostname: string }>
  >(() =>
    Object.fromEntries(
      Object.entries(zone?.master_options ?? {}).map(([m, o]) => [
        m,
        { tsig_key: o.tsig_key ?? "", tls_hostname: o.tls_hostname ?? "" },
      ]),
    ),
  );
  const { data: tsigKeys } = useQuery({
    queryKey: ["dns-tsig-keys", groupId],
    queryFn: () => dnsApi.listTSIGKeys(groupId),
    enabled: zoneType === "secondary" || zoneType === "stub",
  });
  const [domainId, setDomainId] = useState<string | null>(
    zone?.domain_id ?? null,
  );
  const [customerId, setCustomerId] = useState<string | null>(
    zone?.customer_id ?? null,
  );
  // The route takes read on 'manage_domains' and is mounted behind the
  // network.domains module (404 when off). A user without the grant, or an
  // install with the module off, is not asked (#2926): the select says the
  // list is not available. ``ready`` waits for the real module state, since
  // ``enabled`` answers true while it loads.
  const domainPerms = usePermissions();
  const canReadDomainPerm = domainPerms.can("read", "manage_domains");
  const { enabled: domainModuleEnabled, ready: domainModulesReady } =
    useFeatureModules();
  const domainsModuleOn =
    domainModulesReady && domainModuleEnabled("network.domains");
  const canReadDomains = canReadDomainPerm && domainsModuleOn;
  const { data: domainList } = useQuery({
    queryKey: ["domains-picker"],
    queryFn: () => domainsApi.list({ page_size: 500 }),
    staleTime: 60_000,
    enabled: canReadDomains,
  });
  const [error, setError] = useState("");
  const statisticsOffered =
    (zoneType === "primary" || zoneType === "secondary") &&
    groupDrivers.every((d) => d === "bind9");
  // #2075 — a Primary NS that is not a host name is refused, as the API does.
  // On edit only a changed value is held to it (the API's rule too): a zone
  // stored before the check re-sends its value on every save, and an edit to
  // its TTL must still go through. Such a value is flagged, not blocked.
  const primaryNsErr = primaryNsError(primaryNs);
  const primaryNsBlocks =
    primaryNsErr !== null && (!zone || primaryNs !== (zone.primary_ns ?? ""));

  const mut = useMutation({
    mutationFn: (d: Record<string, unknown>) =>
      zone
        ? dnsApi.updateZone(groupId, zone.id, d)
        : dnsApi.createZone(groupId, d),
    onSuccess: (saved) => {
      if (zone) patchCachedRow(qc, ["dns-zones", groupId], saved);
      qc.invalidateQueries({ queryKey: ["dns-zones", groupId] });
      onClose();
    },
    onError: (e: ApiError) => setError(formatApiError(e)),
  });

  function submit(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    // Both checks run, so a zone wrong in two ways names both reasons at
    // once instead of making the operator fix one to discover the other.
    const problems: string[] = [];
    // A signing policy picked and not applied would be dropped (#6919), also
    // when nothing else has changed.
    const unfinished = incompleteBoxMessage();
    if (unfinished) {
      setError(unfinished);
      return;
    }
    // #2075 — a Primary NS that is not a host name stops BIND loading the
    // zone; a stored legacy value saved unchanged is let through (flagged).
    if (primaryNsBlocks && primaryNsErr) problems.push(primaryNsErr);
    const zoneTtl = parseTtlInput(ttl);
    if (zoneTtl === null || typeof zoneTtl === "string") {
      problems.push(`Default TTL ${zoneTtl ?? "is required"}`);
    }
    if (problems.length > 0 || typeof zoneTtl !== "number") {
      setError(`${problems.join("; ")}.`);
      return;
    }
    const payload: Record<string, unknown> = {
      name,
      zone_type: zoneType,
      kind,
      view_id: viewId || null,
      primary_ns: primaryNs,
      admin_email: adminEmail,
      color,
      domain_id: domainId,
      customer_id: customerId,
    };
    // DNSSEC is chosen here only at create; an edit manages signing in the
    // DnssecCard. Sending the value the dialog opened with would re-send a
    // stale flag (unsigning a zone signed since), and for a non-superadmin
    // any change to it is refused (#1861).
    if (!zone) payload.dnssec_enabled = canSign && dnssec;
    // Sent only when changed, so saving an unrelated field on a zone whose
    // group no longer keeps counters is not refused.
    if (statistics !== (zone?.statistics_enabled ?? false))
      payload.statistics_enabled = statistics;
    // A new zone whose TTL the operator left alone sends none, and the server
    // takes it from Settings as stored now (#4309); the agentless Technitium
    // driver's fixed stock TTL is sent.
    // When Settings could not be read the dialog shows the built-in value,
    // so that is what is sent.
    if (zone || pickedTtl !== null || technitiumApi || !dnsDefaults)
      payload.ttl = zoneTtl;
    if (zoneType === "forward") {
      const fwds = forwardersText
        .split(/[,\s]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      if (fwds.length === 0) {
        setError("Forward zones need at least one forwarder IP");
        return;
      }
      if (transportErr && transportChanged) {
        setError(transportErr);
        return;
      }
      payload.forwarders = fwds;
      payload.forward_only = forwardOnly;
      payload.forward_transport = forwardTransport;
      // The hostname field is hidden on plain DNS; a value left in it from
      // an earlier choice is not the operator's intent for this save.
      payload.forward_tls_hostname =
        forwardTransport === "do53" ? null : forwardTlsHostname.trim() || null;
    }
    if (bindZoneOptions) {
      if (maxRecordsErr) {
        setError(maxRecordsErr);
        return;
      }
      payload.check_names = checkNames || null;
      payload.max_records_per_type =
        maxRecordsText === "" ? null : Number(maxRecordsText);
    }
    if (zoneType === "secondary" || zoneType === "stub") {
      const masters = mastersText
        .split(/[,\s]+/)
        .map((s) => s.trim())
        .filter(Boolean);
      if (masters.length === 0) {
        setError(
          `${zoneType === "stub" ? "Stub" : "Secondary"} zones need at least one master (primary server IP) to transfer from`,
        );
        return;
      }
      payload.masters = masters;
      // Only the primaries still listed, and only the ones carrying a key or
      // a hostname; always sent on edit so clearing a field clears it.
      const opts: NonNullable<DNSZone["master_options"]> = {};
      for (const m of masters) {
        const o = masterOpts[m];
        const key = o?.tsig_key.trim() ?? "";
        const host = o?.tls_hostname.trim() ?? "";
        if (key || host) {
          opts[m] = {
            ...(key ? { tsig_key: key } : {}),
            ...(host ? { tls_hostname: host } : {}),
          };
        }
      }
      if (zone || Object.keys(opts).length > 0) payload.master_options = opts;
    }
    if (!zone) {
      mut.mutate(payload);
      return;
    }
    // Edit sends only what the operator changed (#3269), so a dialog opened
    // on an out-of-date zone cannot write the old values back. The name is
    // locked on edit and never rides an update.
    const { name: _name, ...fields } = payload;
    const zoneWas = (z: DNSZone): Record<string, unknown> => ({
      zone_type: z.zone_type,
      kind: z.kind,
      view_id: z.view_id ?? null,
      primary_ns: z.primary_ns ?? "",
      admin_email: z.admin_email ?? "",
      ttl: z.ttl ?? 3600,
      color: z.color ?? null,
      domain_id: z.domain_id ?? null,
      customer_id: z.customer_id ?? null,
      forwarders: z.forwarders ?? [],
      forward_only: z.forward_only ?? true,
      forward_transport: z.forward_transport ?? "do53",
      forward_tls_hostname: z.forward_tls_hostname ?? null,
      masters: z.masters ?? [],
      check_names: z.check_names ?? null,
      max_records_per_type: z.max_records_per_type ?? null,
      master_options: z.master_options ?? {},
    });
    const was = zoneWas(zone);
    const diff = changedFields(was, fields);
    if (Object.keys(diff).length === 0) {
      onClose();
      return;
    }
    // forwarders and masters go whole: refuse when another client changed
    // them since this dialog opened (#5179).
    void listsMovedMessage(
      was,
      diff,
      () =>
        dnsApi.listZones(groupId).then((zones) => {
          const r = zones.find((x) => x.id === zone.id);
          return r && zoneWas(r);
        }),
      {
        forwarders: "Forwarders",
        masters: "Masters",
        master_options: "Primary TSIG keys and TLS hostnames",
      },
    ).then((msg) => (msg ? setError(msg) : mut.mutate(diff)));
  }

  return (
    <Modal title={zone ? `Edit ${zone.name}` : "Add Zone"} onClose={onClose}>
      <form onSubmit={submit} className="space-y-3">
        <Field label="Zone Name (FQDN)">
          <input
            className={inputCls}
            ref={nameRef}
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="example.com"
            required
            autoFocus
            disabled={!!zone}
          />
          {nameErr ? (
            <p role="alert" className="text-xs text-destructive mt-0.5">
              {nameErr}
            </p>
          ) : (
            !zone && (
              <p className="text-xs text-muted-foreground mt-0.5">
                Trailing dot added automatically.
              </p>
            )
          )}
          {!nameErr && (
            <ZoneScopeHint
              scope={scopeDetail?.scope}
              detail={scopeDetail ?? null}
            />
          )}
        </Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Type">
            <select
              className={inputCls}
              value={zoneType}
              onChange={(e) => setZoneType(e.target.value)}
              disabled={technitiumApi && zoneType === "primary"}
              title={
                technitiumApi
                  ? "technitium_api (experimental) supports Primary zones only."
                  : undefined
              }
            >
              <option value="primary">Primary</option>
              {(!technitiumApi || zoneType === "secondary") &&
                offersType("secondary") && (
                  <option value="secondary">Secondary</option>
                )}
              {(!technitiumApi || zoneType === "stub") &&
                (!powerdns || zone?.zone_type === "stub") &&
                offersType("stub") && <option value="stub">Stub</option>}
              {(!technitiumApi || zoneType === "forward") &&
                (!powerdns || zone?.zone_type === "forward") &&
                offersType("forward") && (
                  <option value="forward">Forward</option>
                )}
            </select>
          </Field>
          <Field label="Kind">
            <select
              className={inputCls}
              value={kind}
              onChange={(e) => setPickedKind(e.target.value)}
            >
              <option value="forward">Forward lookup</option>
              <option value="reverse">Reverse lookup</option>
            </select>
          </Field>
        </div>
        {zoneType === "forward" && (
          <div className="space-y-3 rounded border border-dashed bg-muted/20 p-3">
            <p className="text-[11px] text-muted-foreground">
              <strong>Conditional forwarder.</strong> Queries for{" "}
              <span className="font-mono">{name || "this zone"}</span> are
              relayed to the upstream resolvers below — typical use is "forward{" "}
              <code>corp.local</code> to the AD DNS at 10.0.0.5". Records on the
              zone are ignored when the type is forward.
            </p>
            <Field label="Forwarder IPs (comma- or space-separated)">
              <input
                className={inputCls}
                value={forwardersText}
                onChange={(e) => setForwardersText(e.target.value)}
                placeholder="10.0.0.5, 10.0.0.6"
              />
            </Field>
            <Field label="Fallback policy">
              <select
                className={inputCls}
                value={forwardOnly ? "only" : "first"}
                onChange={(e) => setForwardOnly(e.target.value === "only")}
              >
                <option value="only">
                  forward only — never fall back to recursion
                </option>
                <option value="first">
                  forward first — fall back if all forwarders fail
                </option>
              </select>
            </Field>
            <Field label="Upstream transport">
              <select
                className={inputCls}
                value={forwardTransport}
                onChange={(e) =>
                  setForwardTransport(e.target.value as ZoneForwardTransport)
                }
              >
                {transportChoices.map((t) => (
                  <option key={t} value={t}>
                    {ZONE_FORWARD_TRANSPORT_LABELS[t]}
                  </option>
                ))}
              </select>
            </Field>
            <p className="text-[11px] text-muted-foreground">
              This zone&apos;s own setting. It does not follow the group&apos;s
              forwarder transport: an internal resolver such as an AD domain
              controller or Tailscale&apos;s 100.100.100.100 answers plain DNS
              only. An entry with an explicit <code>@53</code> is always sent as
              plain DNS.
            </p>
            {forwardTransport !== "do53" && (
              <Field label="TLS hostname (the upstream certificate's name)">
                <input
                  className={inputCls}
                  value={forwardTlsHostname}
                  onChange={(e) => setForwardTlsHostname(e.target.value)}
                  placeholder="dns.quad9.net"
                />
              </Field>
            )}
            {transportErr && <FormError>{transportErr}</FormError>}
          </div>
        )}
        {(zoneType === "secondary" || zoneType === "stub") && (
          <div className="space-y-3 rounded border border-dashed bg-muted/20 p-3">
            <p className="text-[11px] text-muted-foreground">
              <strong>
                {zoneType === "stub" ? "Stub zone." : "Secondary zone."}
              </strong>{" "}
              This server transfers{" "}
              <span className="font-mono">{name || "this zone"}</span> from the
              primary (master) server(s) below via AXFR/IXFR — no records are
              edited here. At least one master is required.
            </p>
            <Field label="Master IPs (comma- or space-separated; ip or ip@port)">
              <input
                className={inputCls}
                value={mastersText}
                onChange={(e) => setMastersText(e.target.value)}
                placeholder="192.0.2.10, 192.0.2.11@5353"
              />
            </Field>
            {mastersText.trim() !== "" && (
              <div className="space-y-2">
                <p className="text-[11px] text-muted-foreground">
                  Per primary (optional): sign the transfer with one of this
                  group&apos;s TSIG keys, and/or transfer over TLS (XoT, port
                  853 unless the master pins another) — the hostname is the name
                  the primary&apos;s certificate must carry. BIND9 groups only.
                </p>
                {mastersText
                  .split(/[,\s]+/)
                  .map((s) => s.trim())
                  .filter(Boolean)
                  .map((m) => (
                    <div
                      key={m}
                      className="grid grid-cols-[8rem_1fr_1fr] items-center gap-2"
                    >
                      <span className="truncate font-mono text-xs">{m}</span>
                      <select
                        aria-label={`TSIG key for ${m}`}
                        className={inputCls}
                        value={masterOpts[m]?.tsig_key ?? ""}
                        onChange={(e) =>
                          setMasterOpts((p) => ({
                            ...p,
                            [m]: {
                              tls_hostname: p[m]?.tls_hostname ?? "",
                              tsig_key: e.target.value,
                            },
                          }))
                        }
                      >
                        <option value="">— no TSIG key —</option>
                        {(tsigKeys ?? []).map((k) => (
                          <option key={k.id} value={k.name}>
                            {k.name}
                          </option>
                        ))}
                      </select>
                      <input
                        aria-label={`TLS hostname for ${m}`}
                        className={inputCls}
                        value={masterOpts[m]?.tls_hostname ?? ""}
                        onChange={(e) =>
                          setMasterOpts((p) => ({
                            ...p,
                            [m]: {
                              tsig_key: p[m]?.tsig_key ?? "",
                              tls_hostname: e.target.value,
                            },
                          }))
                        }
                        placeholder="TLS hostname (plain TCP if empty)"
                      />
                    </div>
                  ))}
              </div>
            )}
          </div>
        )}
        {views.length > 0 && (
          <Field
            label="View (optional)"
            hint={
              viewId
                ? undefined
                : "No view: the zone is shared and served to the clients of every view."
            }
          >
            <select
              className={inputCls}
              value={viewId}
              onChange={(e) => setViewId(e.target.value)}
            >
              <option value="">— No view (served in every view) —</option>
              {views.map((v) => (
                <option key={v.id} value={v.id}>
                  {v.name}
                </option>
              ))}
            </select>
          </Field>
        )}
        <div className="grid grid-cols-2 gap-3">
          <Field label="Primary NS">
            <input
              className={inputCls}
              value={primaryNs}
              onChange={(e) => setPrimaryNs(e.target.value)}
              placeholder="ns1.example.com."
              aria-invalid={primaryNsBlocks || undefined}
            />
            {primaryNsErr &&
              (primaryNsBlocks ? (
                <p className="text-xs text-destructive mt-0.5">
                  {primaryNsErr}
                </p>
              ) : (
                <p className="text-xs text-amber-600 dark:text-amber-400 mt-0.5">
                  {primaryNsErr}. Stored before this was checked; a BIND9 server
                  serves the zone&apos;s first NS record (or ns1.&lt;zone&gt;)
                  in its place. Change it to a host name.
                </p>
              ))}
          </Field>
          <Field label="Admin Email">
            <input
              className={inputCls}
              value={adminEmail}
              onChange={(e) => setAdminEmail(e.target.value)}
              placeholder="hostmaster.example.com."
            />
          </Field>
        </div>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Default TTL (seconds)">
            <input
              type="number"
              min={0}
              max={DNS_TTL_MAX}
              step={1}
              className={inputCls}
              value={ttl}
              onChange={(e) => setTtl(e.target.value)}
              placeholder="3600"
            />
          </Field>
          <Field label="DNSSEC">
            {zone ? (
              <div className="mt-1 text-xs text-muted-foreground">
                Manage signing in the panel below.
              </div>
            ) : !canSign ? (
              <div className="mt-1 text-xs text-muted-foreground">
                Not available: a server in this group cannot sign zones.
              </div>
            ) : (
              <label className="flex items-center gap-2 mt-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={dnssec}
                  onChange={(e) => setDnssec(e.target.checked)}
                  className="h-4 w-4"
                  {...permissionGate(zoneIsSuperadmin, NEEDS_SUPERADMIN)}
                />
                <span className="text-sm">Enable DNSSEC after creation</span>
              </label>
            )}
          </Field>
        </div>
        {zone && (
          <DnssecCard
            groupId={groupId}
            zoneId={zone.id}
            zoneName={zone.name}
            initiallyEnabled={zone.dnssec_enabled}
            canSign={canSign}
          />
        )}
        {bindZoneOptions && (
          <div className="grid grid-cols-2 gap-3">
            <Field
              label="Check names"
              hint="How BIND treats host names that break RFC 952 / 1123 (an underscore in an A record, say). Default: fail. Going back to fail is refused while the zone holds such names."
            >
              <select
                className={inputCls}
                value={checkNames}
                onChange={(e) => setCheckNames(e.target.value)}
              >
                <option value="">Default (fail)</option>
                <option value="warn">warn — load, log a warning</option>
                <option value="ignore">ignore — load silently</option>
                <option value="fail">fail — refuse the zone</option>
              </select>
            </Field>
            <Field
              label="Max records per type"
              hint="Most records of one type at one name BIND will load. Empty = BIND's default (100); 0 = no limit. A write past it is refused, and so is a value below what a name already holds."
            >
              <input
                className={inputCls}
                inputMode="numeric"
                value={maxRecords}
                onChange={(e) => setMaxRecords(e.target.value)}
                placeholder="100"
                aria-invalid={maxRecordsErr ? true : undefined}
              />
              {maxRecordsErr && (
                <FormError className="text-xs mt-0.5">
                  {maxRecordsErr}
                </FormError>
              )}
            </Field>
          </div>
        )}
        {(statisticsOffered || statistics) && (
          <Field label="Statistics">
            <label className="flex cursor-pointer items-start gap-2">
              <input
                type="checkbox"
                className="mt-0.5 h-4 w-4"
                checked={statistics}
                onChange={(e) => setStatistics(e.target.checked)}
              />
              <span className="text-sm">
                Per-zone query statistics
                <span className="block text-xs text-muted-foreground">
                  Graphs this zone&apos;s queries in each server&apos;s Stats
                  tab (BIND9 zone-statistics, a few KB of counters per zone).
                  Forward and stub zones keep none, and blocklist zones only
                  count rewrites.
                </span>
              </span>
            </label>
          </Field>
        )}
        <Field label="Color">
          <SwatchPicker value={color} onChange={setColor} />
        </Field>
        <Field label="Linked Domain (optional)">
          <select
            className={inputCls}
            value={domainId ?? ""}
            onChange={(e) => setDomainId(e.target.value || null)}
            disabled={!canReadDomains}
          >
            <option value="">— Auto-match by zone name —</option>
            {/* A link the list does not carry (the list is not readable, or
                not loaded yet) is still the zone's link: show it as set and
                send it back unchanged, never as "auto-match" (#2926). */}
            {domainId &&
              !(domainList?.items ?? []).some((d) => d.id === domainId) && (
                <option value={domainId}>
                  {canReadDomains
                    ? "Linked domain (loading…)"
                    : "Linked to a domain (kept as is)"}
                </option>
              )}
            {(domainList?.items ?? []).map((d) => (
              <option key={d.id} value={d.id}>
                {d.name}
                {d.registrar ? ` — ${d.registrar}` : ""}
              </option>
            ))}
          </select>
          <p className="mt-1 text-[11px] text-muted-foreground">
            Pin to a tracked domain registration so the Domain detail page
            surfaces it under "Linked DNS Zones". Auto-matches by name when left
            blank.
            {!canReadDomainPerm && domainPerms.isError
              ? " Your permissions could not be read, so the domain list was not requested and the link cannot be changed here. Reload to try again."
              : !canReadDomainPerm && domainPerms.unanswered
                ? ` ${domainPerms.unanswered}`
                : !canReadDomainPerm
                  ? " The domain list is not available to your account (it needs read on domains), so the link cannot be changed here."
                  : domainModulesReady && !domainsModuleOn
                    ? " Domain tracking is turned off (Features & Integrations), so the domain list is not available."
                    : ""}
          </p>
        </Field>
        {own.customer && (
          <Field label="Customer (optional)">
            <CustomerPicker
              className={inputCls}
              value={customerId}
              onChange={setCustomerId}
            />
          </Field>
        )}
        {error && (
          <FormError className="break-words text-sm">{error}</FormError>
        )}
        <Btns
          onClose={onClose}
          pending={mut.isPending}
          label={zone ? "Save" : "Add Zone"}
          disabled={!!nameErr}
        />
      </form>
    </Modal>
  );
}

// ── Record Modal (add / edit) ─────────────────────────────────────────────────

const RECORD_TYPES = [
  "A",
  "AAAA",
  "ALIAS",
  "CNAME",
  "MX",
  "TXT",
  "NS",
  "PTR",
  "SRV",
  "CAA",
  "TLSA",
  "SSHFP",
  "NAPTR",
  "LOC",
  "LUA",
  "SVCB",
  "HTTPS",
  "DNAME",
];

// Per-type placeholder for the Value field. For MX / SRV the Value is the
// *target host* only — priority/weight/port are entered in their own
// fields and stitched into the wire format by the driver. The
// packed-value types (CAA / NAPTR / SSHFP / TLSA / LOC / SVCB / HTTPS)
// carry their whole RDATA in Value, so the hint shows the wire format so
// operators know what to type (#424 — sweep of every record type).
const RECORD_VALUE_PLACEHOLDER: Record<string, string> = {
  A: "10.0.0.1",
  AAAA: "2001:db8::1",
  CNAME: "other.example.com.",
  ALIAS: "lb.elsewhere.example.net.",
  PTR: "host.example.com.",
  NS: "ns1.example.com.",
  MX: "mail.example.com.  (target host — set Priority below)",
  SRV: "target host, e.g. sipserver.example.com.",
  TXT: '"v=spf1 include:_spf.example.com ~all"',
  CAA: '0 issue "letsencrypt.org"',
  NAPTR: '100 10 "U" "E2U+sip" "!^.*$!sip:info@ex.com!" .',
  SSHFP: "2 1 123456789abcdef67890...",
  TLSA: "3 1 1 0123456789abcdef...",
  LOC: "37 23 30.900 N 121 59 19.000 W 7m",
  SVCB: '1 . alpn="h2,h3"',
  HTTPS: '1 . alpn="h2,h3"',
  DNAME: "target.example.net.",
};

type RecordModalProps = {
  groupId: string;
  zoneId: string;
  zoneName?: string;
  record?: DNSRecord;
  onClose: () => void;
};

/** A record a DNS pool's health-check pipeline renders: the record API
 * refuses to edit or delete it (422), so no list offers either (#4391, #4798). */
function poolManagedReason(isSuperadmin: boolean): string {
  // Every pool write takes a superadmin (dns/pool_router.py), so only one
  // is told to edit the pool; anyone else is told who may (#5610).
  return isSuperadmin
    ? "Managed by a DNS pool — edit the pool or its members on the Pools tab"
    : "Managed by a DNS pool — a superadmin manages the pool on the Pools tab";
}
function isPoolManagedRecord(r: { pool_member_id?: string | null }): boolean {
  return !!r.pool_member_id;
}
function recordSource(r: {
  auto_generated: boolean;
  pool_member_id?: string | null;
}): "pool" | "auto" | "user" {
  return isPoolManagedRecord(r) ? "pool" : r.auto_generated ? "auto" : "user";
}

// Edit reads the record fresh on open (#3077): the row the page holds comes
// from a cached records page that may predate a Save made a moment ago. It is
// opened from the zone's records page or the group-wide records list, so both
// are refetched and the row is taken from whichever holds it.
export function RecordModal(props: RecordModalProps) {
  const qc = useQueryClient();
  const fresh = useFreshRow(props.record, () =>
    refetchRow<DNSRecord>(
      qc,
      [
        ["dns-records", props.zoneId],
        ["dns-group-records", props.groupId],
      ],
      props.record!.id,
    ),
  );
  if (fresh.error)
    return (
      <FreshRowError
        title="Edit Record"
        error={fresh.error}
        onRetry={fresh.retry}
        onClose={props.onClose}
      />
    );
  if (!fresh.ready) return null;
  return <RecordModalForm {...props} record={fresh.row} />;
}

function RecordModalForm({
  groupId,
  zoneId,
  zoneName,
  record,
  onClose,
}: RecordModalProps) {
  const qc = useQueryClient();
  const isReverseZone =
    !!zoneName && /\.(in-addr|ip6)\.arpa\.?$/i.test(zoneName);
  const [name, setName] = useState(record?.name ?? "");
  const [type, setType] = useState(
    record?.record_type ?? (isReverseZone ? "PTR" : "A"),
  );
  const [value, setValue] = useState(record?.value ?? "");
  const [ttl, setTtl] = useState(String(record?.ttl ?? ""));
  const [priority, setPriority] = useState(String(record?.priority ?? ""));
  const [weight, setWeight] = useState(String(record?.weight ?? ""));
  const [port, setPort] = useState(String(record?.port ?? ""));
  const [viewId, setViewId] = useState<string>(record?.view_id ?? "");
  // #5022 - the explicit icon; null = automatic (the linked IP's icon, if any).
  const [icon, setIcon] = useState<string | null>(record?.icon ?? null);
  const [error, setError] = useState("");
  // #6242 — saved, but BIND9 will not serve it until an address exists.
  const [zoneWarning, setZoneWarning] = useState("");
  // #6491 — saved, but the group's DNS provider did not take it.
  const [providerWarning, setProviderWarning] = useState("");
  // #3637 — a LUA snippet runs inside pdns_server, so writing one is
  // superadmin-only on the server (create and change of its value).
  const { isSuperadmin: canWriteLua } = usePermissions();
  const { data: groupListForTypes } = useQuery({
    queryKey: ["dns-groups"],
    queryFn: () => dnsApi.listGroups(),
    staleTime: 30_000,
  });
  const driversForTypes =
    groupListForTypes?.find((g) => g.id === groupId)?.server_drivers ?? [];
  // #1778 — don't offer a type the group's drivers can't serve (the API 422s
  // it); the record's own type stays so an existing row can still be edited.
  const recordTypes = (
    canWriteLua
      ? RECORD_TYPES
      : RECORD_TYPES.filter((t) => t !== "LUA" || type === "LUA")
  ).filter((t) => t === type || recordTypeServable(t, driversForTypes));
  // Owner-name check — permits `_`, a leftmost `*`, and empty/`@` (apex).
  const nameErr = recordOwnerError(name, type, zoneName);

  const { data: views = [] } = useQuery({
    queryKey: ["dns-views", groupId],
    queryFn: () => dnsApi.listViews(groupId),
  });
  // #3944 — a zone pinned to one view renders into that view alone, and the
  // record API refuses a record scoped to any other, so the field offers the
  // pin and the unscoped default only.
  const { data: groupZones = [] } = useQuery({
    queryKey: ["dns-zones", groupId],
    queryFn: () => dnsApi.listZones(groupId),
  });
  const pinViewId = groupZones.find((z) => z.id === zoneId)?.view_id ?? null;
  const viewChoices = pinViewId
    ? views.filter((v) => v.id === pinViewId || v.id === viewId)
    : views;

  // SRV carries priority + weight + port (RFC 2782); MX carries only a
  // priority (the preference). Everything else carries none. (#424)
  const isSrv = type === "SRV";
  const isAddress = type === "A" || type === "AAAA";
  const usesPriority = type === "MX" || isSrv;

  const mut = useMutation({
    mutationFn: (d: Record<string, unknown>) =>
      record
        ? dnsApi.updateRecord(groupId, zoneId, record.id, d)
        : dnsApi.createRecord(groupId, zoneId, d),
    onSuccess: (saved) => {
      qc.invalidateQueries({ queryKey: ["dns-records", zoneId] });
      qc.invalidateQueries({ queryKey: ["zone-server-state"] });
      // An apex NS change alters what Delegate would create (#4310).
      qc.invalidateQueries({ queryKey: ["dns-delegation-preview"] });
      if (saved.zone_warning || saved.provider_warning) {
        setZoneWarning(saved.zone_warning ?? "");
        setProviderWarning(saved.provider_warning ?? "");
      } else onClose();
    },
    onError: (e: ApiError) => setError(formatApiError(e)),
  });

  function submit(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    // Client-side guard mirroring the API's per-type rules so the operator
    // gets an inline message instead of a round-trip 422 (#424).
    if (isSrv && (priority === "" || weight === "" || port === "")) {
      setError("SRV records require priority, weight, and port.");
      return;
    }
    const recordTtl = parseTtlInput(ttl);
    if (typeof recordTtl === "string") {
      setError(`TTL ${recordTtl}.`);
      return;
    }
    const body = {
      name,
      record_type: type,
      value,
      ttl: recordTtl,
      // Only send the structured fields the type actually uses, so the API
      // never sees a stray weight/port on a non-SRV record.
      priority: usesPriority && priority !== "" ? parseInt(priority, 10) : null,
      weight: isSrv && weight !== "" ? parseInt(weight, 10) : null,
      port: isSrv && port !== "" ? parseInt(port, 10) : null,
      view_id: viewId || null,
      icon,
    };
    if (!record) {
      mut.mutate(body);
      return;
    }
    // Edit sends only what the operator changed (#3077), so a dialog opened
    // on an out-of-date row cannot write the old values back. The type is not
    // editable, so it never rides an update.
    const { record_type: _type, ...fields } = body;
    const was = {
      name: record.name,
      value: record.value,
      ttl: record.ttl ?? null,
      priority: record.priority ?? null,
      weight: record.weight ?? null,
      port: record.port ?? null,
      view_id: record.view_id ?? null,
      icon: record.icon ?? null,
    };
    const diff = changedFields(was, fields);
    if (Object.keys(diff).length === 0) {
      onClose();
      return;
    }
    mut.mutate(diff);
  }

  if (zoneWarning || providerWarning)
    return (
      <Modal title={record ? "Edit Record" : "Add Record"} onClose={onClose}>
        <div className="space-y-2">
          {providerWarning && (
            <ProviderWarning
              saved="The record is saved."
              text={providerWarning}
            />
          )}
          {zoneWarning && <ZoneWarning text={zoneWarning} />}
        </div>
        <div className="flex justify-end pt-3">
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-accent"
          >
            Close
          </button>
        </div>
      </Modal>
    );

  return (
    <Modal title={record ? "Edit Record" : "Add Record"} onClose={onClose}>
      <form onSubmit={submit} className="space-y-3">
        <div className="grid grid-cols-2 gap-3">
          <Field label="Name (relative to zone)">
            <input
              className={inputCls}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder='@ for apex, "www", "mail"'
              required
              autoFocus
              // A LUA record's name and view place a snippet this user may
              // not write, so they stay as stored (as the snippet does).
              readOnly={!!record && type === "LUA" && !canWriteLua}
            />
            {nameErr && <FormError>{nameErr}</FormError>}
          </Field>
          <Field label="Type">
            <select
              className={inputCls}
              value={type}
              onChange={(e) => setType(e.target.value)}
              // record_type is immutable on update (the API ignores it), so
              // lock it in edit mode rather than let the per-type fields
              // shift around a Type that won't actually change (#424).
              disabled={!!record}
            >
              {recordTypes.map((t) => (
                <option key={t} value={t}>
                  {t}
                </option>
              ))}
            </select>
          </Field>
        </div>
        <Field label="Value">
          {/* The label names the value box. The LUA snippet picker
              beside it keeps its own name (#3509). It is not drawn for a
              user who may not change the snippet (#3637). */}
          {type === "LUA" && canWriteLua && (
            <div className="flex items-center justify-between gap-2">
              <select
                className="rounded-md border bg-background px-2 py-1 text-xs"
                value=""
                onChange={(e) => {
                  if (e.target.value) {
                    setValue(e.target.value);
                    e.target.value = "";
                  }
                }}
                aria-label="Insert LUA snippet template"
              >
                <option value="">Insert snippet…</option>
                <option
                  value={`A "pickrandom({'10.0.0.1','10.0.0.2','10.0.0.3'})"`}
                >
                  pickrandom — round-robin A
                </option>
                <option value={`A "ifportup(443, {'10.0.0.1','10.0.0.2'})"`}>
                  ifportup — failover by TCP probe
                </option>
                <option
                  value={`A "ifurlup('https://example.com/health', {'10.0.0.1','10.0.0.2'})"`}
                >
                  ifurlup — failover by HTTP(S) probe
                </option>
                <option
                  value={`CNAME "createReverse('%5%.%4%.%3%.%2%.in-addr.arpa.')"`}
                >
                  createReverse — generated PTR
                </option>
                <option
                  value={`A "pickwhashed({{1, '10.0.0.1'}, {3, '10.0.0.2'}})"`}
                >
                  pickwhashed — sticky weighted
                </option>
                <option value={`A "pickclosest({'10.0.0.1','192.168.1.1'})"`}>
                  pickclosest — geo / latency
                </option>
              </select>
              <span className="text-[11px] text-muted-foreground">
                Templates are starting points — edit to fit your zone.
              </span>
            </div>
          )}
          {type === "LUA" ? (
            <textarea
              className={`${inputCls} font-mono text-xs`}
              value={value}
              onChange={(e) => setValue(e.target.value)}
              placeholder={`A 'pickrandom({"10.0.0.1","10.0.0.2"})'`}
              rows={4}
              required
              readOnly={!canWriteLua}
              title={
                canWriteLua
                  ? undefined
                  : "Only a superadmin can change a LUA snippet"
              }
            />
          ) : (
            <input
              className={inputCls}
              value={value}
              onChange={(e) => setValue(e.target.value)}
              placeholder={RECORD_VALUE_PLACEHOLDER[type] ?? "record value"}
              required
            />
          )}
          {type === "LUA" && (
            <p className="mt-1 text-[11px] text-muted-foreground">
              LUA records are answered by PowerDNS servers only. A non-PowerDNS
              secondary receives the record as an opaque type and cannot answer
              it.
            </p>
          )}
          <NameTargetHint
            recordType={type}
            value={value}
            zoneName={zoneName}
            onChange={setValue}
          />
          {isSrv && (
            <p className="mt-1 text-[11px] text-muted-foreground">
              Value is the <strong>target host</strong> only — set priority,
              weight, and port in the fields below.
            </p>
          )}
          {isAddress && (
            <p className="mt-1 text-[11px] text-muted-foreground">
              One IP per record. To point this name at several IPs, add{" "}
              <strong>one {type} record per address</strong> — they render as
              separate lines (RFC 1035 round-robin). For health-checked
              failover, use a <strong>DNS Pool</strong> (Pools tab) instead.
            </p>
          )}
        </Field>
        {type === "ALIAS" && (
          <div className="rounded-md border border-violet-500/30 bg-violet-500/10 px-3 py-2 text-xs text-violet-800 dark:text-violet-300">
            <strong>ALIAS:</strong> PowerDNS-only. The server resolves the
            target at query time and serves the resulting A / AAAA, so this is
            the canonical CNAME-at-apex (which RFC 1034 §3.6.2 forbids). The
            zone must live in a server group whose every server runs the
            PowerDNS driver; the API will return 422 otherwise.
          </div>
        )}
        {type === "LUA" && (
          <div className="rounded-md border border-violet-500/30 bg-violet-500/10 px-3 py-2 text-xs text-violet-800 dark:text-violet-300">
            <strong>LUA:</strong> PowerDNS-only computed-record snippet. Format
            is{" "}
            <code className="rounded bg-violet-500/20 px-1">
              RTYPE 'lua-snippet'
            </code>
            {" — e.g. "}
            <code className="rounded bg-violet-500/20 px-1">
              A 'pickrandom(...)'
            </code>
            ,{" "}
            <code className="rounded bg-violet-500/20 px-1">
              AAAA 'ifportup(443, {"{...}"})'
            </code>
            , or{" "}
            <code className="rounded bg-violet-500/20 px-1">
              CNAME 'createReverse(...)'
            </code>
            . The snippet executes inside <em>pdns_server</em> at query time (it
            can probe TCP ports and fetch URLs from the DNS server), so only a
            superadmin can create a LUA record or change its value; the API
            answers 403 to anyone else. The PowerDNS agent enables LUA records
            on every PowerDNS server (the{" "}
            <code className="rounded bg-violet-500/20 px-1">
              enable-lua-records
            </code>{" "}
            setting), not per zone. Zone must live in a powerdns-only group; API
            returns 422 otherwise.
          </div>
        )}
        <div className="grid grid-cols-2 gap-3">
          <Field label="TTL (leave blank for zone default)">
            <input
              type="number"
              min={0}
              max={DNS_TTL_MAX}
              step={1}
              className={inputCls}
              value={ttl}
              onChange={(e) => setTtl(e.target.value)}
              placeholder="zone default"
            />
          </Field>
          {type === "MX" && (
            <Field label="Priority">
              <input
                type="number"
                min={0}
                max={65535}
                className={inputCls}
                value={priority}
                onChange={(e) => setPriority(e.target.value)}
                placeholder="10"
              />
            </Field>
          )}
        </div>
        {isSrv && (
          <div className="grid grid-cols-3 gap-3">
            <Field label="Priority">
              <input
                type="number"
                min={0}
                max={65535}
                className={inputCls}
                value={priority}
                onChange={(e) => setPriority(e.target.value)}
                placeholder="0"
                required
              />
            </Field>
            <Field label="Weight">
              <input
                type="number"
                min={0}
                max={65535}
                className={inputCls}
                value={weight}
                onChange={(e) => setWeight(e.target.value)}
                placeholder="0"
                required
              />
            </Field>
            <Field label="Port">
              <input
                type="number"
                min={0}
                max={65535}
                className={inputCls}
                value={port}
                onChange={(e) => setPort(e.target.value)}
                placeholder="e.g. 5060"
                required
              />
            </Field>
          </div>
        )}
        <Field label="View (optional — scope record to a split-horizon view)">
          <select
            className={inputCls}
            value={viewId}
            onChange={(e) => setViewId(e.target.value)}
            disabled={!!record && type === "LUA" && !canWriteLua}
          >
            <option value="">No view (unscoped, default)</option>
            {viewChoices.map((v) => (
              <option key={v.id} value={v.id}>
                {v.name}
              </option>
            ))}
          </select>
          {pinViewId ? (
            <p className="mt-1 text-xs text-muted-foreground">
              This zone is pinned to one view, so its records can only be in
              that view.
            </p>
          ) : (
            <p
              className="mt-1 text-xs text-muted-foreground"
              data-testid="record-view-rule"
            >
              A zone with no view of its own is served in the views its records
              are scoped to. Scoping any record to a view limits the zone, with
              every unscoped record in it, to the views its records name; only
              while no record is scoped does the zone serve in every view.
            </p>
          )}
        </Field>
        <Field
          label="Icon"
          hint="Optional. Automatic uses the icon of the IP address this record points at, if any."
        >
          <IconField
            value={icon}
            onChange={setIcon}
            auto={{
              icon: record?.automatic_icon ?? null,
              source: record?.automatic_icon_source ?? "none",
            }}
          />
        </Field>
        {error && <FormError className="text-sm">{error}</FormError>}
        <Btns
          onClose={onClose}
          pending={mut.isPending}
          label={record ? "Save" : "Add Record"}
          disabled={!!nameErr}
        />
      </form>
    </Modal>
  );
}

// ── Zone Detail View (records panel) ─────────────────────────────────────────

/**
 * Per-server serial-drift pill (#2316: a non-active server is never counted
 * as in sync, a paused one is excluded and listed as "paused"; a disabled one
 * is excluded and listed as "disabled", #2927). Display states:
 *  - All servers on the target serial → emerald "N/N synced · serial X"
 *  - Some servers behind / ahead      → amber "1/3 drift · target X"
 *  - No server has reported yet       → muted "— not reported"
 *
 * Hover tooltip lists every server with its own serial for quick drift
 * diagnosis (e.g. "ns2: 41 (target 42, reported 3m ago)").
 */
/** A secondary / stub zone's serial is its primary's, so the target (our
 * own `last_serial`, 0 for it) means nothing there. */
function isTransferredZone(state: ZoneServerState): boolean {
  return state.zone_type === "secondary" || state.zone_type === "stub";
}

/** The serial to show for a zone: ours for a primary; for a secondary, the
 * one its servers serve, or null when none has reported or they differ. */
function shownSerial(state: ZoneServerState): number | null {
  if (!isTransferredZone(state)) return state.target_serial;
  const served = new Set(
    state.servers
      .filter((s) => s.counted && s.current_serial)
      .map((s) => s.current_serial),
  );
  return served.size === 1 ? [...served][0]! : null;
}

export function ZoneSyncPill({ state }: { state: ZoneServerState }) {
  if (state.servers.length === 0) return null;
  // #2316 — a paused (maintenance) server is shown separately and left out
  // of the count; a server that is not active is counted, but never as in
  // sync, whatever serial it reported before it went away.
  const paused = state.servers.filter((s) => s.freshness === "paused");
  const disabled = state.servers.filter((s) => s.freshness === "disabled");
  const notActive = paused.length + disabled.length;
  const notActiveText = [
    paused.length > 0 ? `${paused.length} paused` : "",
    disabled.length > 0 ? `${disabled.length} disabled` : "",
  ]
    .filter(Boolean)
    .join(" · ");
  const down = state.servers.filter((s) => s.freshness === "unreachable");
  const counted = state.servers.filter(
    (s) => s.freshness !== "paused" && s.freshness !== "disabled",
  );
  const total = counted.length;
  const reported = counted.filter((s) => s.current_serial !== null);
  // #2042 — a server with an unacknowledged op for the zone is not in sync,
  // even when the serial it reported matches.
  // The API's per-server verdict decides (#3940): a secondary's serial is its
  // primary's and never equals the target. Without one, compare serials.
  const serverInSync = (s: ZoneServerState["servers"][number]) =>
    s.in_sync ?? s.current_serial === state.target_serial;
  const inSync = counted.filter(
    (s) => s.counted && serverInSync(s) && !s.pending_ops,
  );
  const serial = shownSerial(state);
  const tooltip = state.servers
    .map((s) =>
      s.freshness === "disabled"
        ? `${s.server_name}: disabled, not counted`
        : s.freshness === "paused"
          ? `${s.server_name}: paused (maintenance), not counted`
          : s.freshness === "unreachable"
            ? `${s.server_name}: ${s.server_status}, not counted as in sync`
            : s.current_serial === null
              ? `${s.server_name}: not reported`
              : `${s.server_name}: serial ${s.current_serial}` +
                (!serverInSync(s) ? " (drift)" : "") +
                (s.pending_ops
                  ? ` (${s.pending_ops} change${s.pending_ops === 1 ? "" : "s"} not yet applied)`
                  : ""),
    )
    .join("\n");

  let cls = "bg-muted/40 text-muted-foreground";
  let label = "not reported";
  if (total === 0) {
    label = notActiveText;
  } else if (reported.length === 0 && down.length === 0) {
    // noop — keep muted
  } else if (state.in_sync) {
    cls =
      "bg-emerald-500/15 text-emerald-600 dark:bg-emerald-500/20 dark:text-emerald-400";
    label = `${inSync.length}/${total} synced`;
    if (serial !== null) label += ` · serial ${serial}`;
  } else {
    cls =
      "bg-amber-500/15 text-amber-700 dark:bg-amber-500/20 dark:text-amber-400";
    label = `${total - inSync.length}/${total} drift`;
    if (!isTransferredZone(state)) label += ` · target ${state.target_serial}`;
    if (down.length > 0) label += ` · ${down.length} unreachable`;
  }
  if (total > 0 && notActive > 0) label += ` · ${notActiveText}`;
  return (
    <span
      className={cn(
        "ml-2 inline-flex items-center rounded px-1.5 py-0.5 text-[10px] font-medium",
        cls,
      )}
      title={tooltip}
    >
      {label}
    </span>
  );
}

// ── Move a zone to another server group (#935) ─────────────────────────────
//
// Preview → commit rather than a one-click action, because none of the
// consequences are visible from the zone page: which view scoping survives,
// which dynamic-update grants do, and that a signed zone changes groups by
// rolling its keys. Each consequence is its own checkbox — a single "I
// understand" would let the DNSSEC warning be accepted by someone who only
// read the view one.

const ACK_LABELS: Record<string, string> = {
  view_widening:
    "I understand these records will answer in EVERY view in the target group, not just the one they are scoped to today.",
  dnssec_rollover:
    "I understand this zone will be re-signed with new keys, and DNSSEC validation fails until I publish the new DS record at the registrar.",
  lost_update_grants:
    "I understand the listed grants to TSIG keys are lost: a dynamic-update grant is deleted, a key the target's ACL does not name is refused, and the clients using them are turned away.",
  tsig_key_differs:
    "I understand the listed TSIG keys have another secret or algorithm in the target group, and whatever holds the current one is refused after the move.",
};

/** A group's own generated key (the server's reserved ``spatium-`` prefix). */
const isGeneratedTsigKey = (name: string) =>
  name.trim().toLowerCase().startsWith("spatium-");

export function MoveZoneModal({
  zone,
  onClose,
  onMoved,
}: {
  zone: DNSZone;
  onClose: () => void;
  onMoved: (targetGroupId: string) => void;
}) {
  const [targetGroupId, setTargetGroupId] = useState("");
  const [acks, setAcks] = useState<Record<string, boolean>>({});
  const [copyKeys, setCopyKeys] = useState(false);
  const [confirmName, setConfirmName] = useState("");
  const [error, setError] = useState("");

  const { data: groups = [] } = useQuery({
    queryKey: ["dns-groups"],
    queryFn: () => dnsApi.listGroups(),
  });

  // Preview is a pure read, so it re-runs freely as the target changes.
  const {
    data: preview,
    isFetching: previewing,
    isPlaceholderData,
  } = useQuery({
    queryKey: ["zone-move-preview", zone.id, targetGroupId, copyKeys],
    queryFn: () =>
      dnsApi.previewZoneMove(zone.group_id, zone.id, targetGroupId, copyKeys),
    enabled: !!targetGroupId,
    // Ticking "copy the keys" keeps the plan on screen while it is re-read;
    // another target group starts from nothing.
    placeholderData: (previous, query) =>
      query?.queryKey[2] === targetGroupId ? previous : undefined,
  });

  // Clear stale acknowledgements when the target changes — a box ticked
  // for one group's consequences must not carry over to another's.
  useEffect(() => {
    setAcks({});
    setCopyKeys(false);
  }, [targetGroupId]);

  const mut = useMutation({
    mutationFn: () =>
      dnsApi.commitZoneMove(zone.group_id, zone.id, {
        target_group_id: targetGroupId,
        confirmation_zone_name: confirmName,
        acknowledgements: Object.keys(acks).filter((k) => acks[k]),
        ...(copyKeys && { copy_tsig_keys: true }),
      }),
    onSuccess: () => onMoved(targetGroupId),
    onError: (e: ApiError) => setError(formatApiError(e)),
  });

  const required = preview?.required_acknowledgements ?? [];
  const allAcked = required.every((k) => acks[k]);
  const nameOk =
    confirmName.trim().replace(/\.$/, "") === zone.name.replace(/\.$/, "");
  const blocked =
    !!preview &&
    (preview.name_collision ||
      preview.dnssec_unsupported_drivers.length > 0 ||
      preview.acl_names_lost.length > 0 ||
      preview.key_names_lost.length > 0 ||
      !!preview.technitium_api_refusal ||
      !!preview.tsig_algorithm_refusal ||
      !!preview.forward_transport_refusal ||
      !!preview.technitium_acl_refusal ||
      !!preview.classless_refusal ||
      !!preview.powerdns_refusal ||
      !!preview.dnssec_policy_refusal ||
      !!preview.views_refusal ||
      !!preview.record_type_refusal ||
      !!preview.bound_subnets_refusal);
  const canSubmit =
    !!targetGroupId &&
    !!preview &&
    !isPlaceholderData &&
    !blocked &&
    allAcked &&
    nameOk &&
    !mut.isPending;

  return (
    <Modal title={`Move ${zone.name}`} onClose={onClose} wide>
      <div className="space-y-4">
        <Field label="Destination server group">
          <select
            className={inputCls}
            value={targetGroupId}
            onChange={(e) => setTargetGroupId(e.target.value)}
          >
            <option value="">Select a group…</option>
            {groups
              .filter((g) => g.id !== zone.group_id)
              .map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
          </select>
        </Field>

        {previewing && (
          <p className="text-sm text-muted-foreground">
            Checking what this move would do…
          </p>
        )}

        {preview && (
          <>
            {preview.name_collision && (
              <div
                role="alert"
                className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-700 dark:text-rose-300"
              >
                <strong>{preview.target_group_name}</strong> already has a zone
                named <code>{preview.zone_name}</code> in the view this one
                would land in. Rename or delete it first.
              </div>
            )}
            {/* Blockers no acknowledgement can waive — none leaves a state
                the operator could inspect and fix afterwards. */}
            {preview.dnssec_unsupported_drivers.length > 0 && (
              <div
                role="alert"
                className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-700 dark:text-rose-300"
              >
                This zone is DNSSEC-signed and{" "}
                <strong>{preview.target_group_name}</strong> runs{" "}
                <code>{preview.dnssec_unsupported_drivers.join(", ")}</code>,
                which cannot sign. It would keep reporting as signed while being
                served unsigned. Unsign it first, or pick a BIND9 / PowerDNS
                group. {UNSIGN_ORDER}
              </div>
            )}
            {preview.technitium_api_refusal && (
              <div
                role="alert"
                className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-700 dark:text-rose-300"
              >
                {preview.technitium_api_refusal}
              </div>
            )}
            {preview.tsig_algorithm_refusal && (
              <div
                role="alert"
                className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-700 dark:text-rose-300"
              >
                {preview.tsig_algorithm_refusal}
              </div>
            )}
            {preview.forward_transport_refusal && (
              <div
                role="alert"
                className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-700 dark:text-rose-300"
              >
                {preview.forward_transport_refusal}
              </div>
            )}
            {preview.technitium_acl_refusal && (
              <div
                role="alert"
                className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-700 dark:text-rose-300"
              >
                {preview.technitium_acl_refusal}
              </div>
            )}
            {preview.classless_refusal && (
              <div
                role="alert"
                className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-700 dark:text-rose-300"
              >
                {preview.classless_refusal}
              </div>
            )}
            {preview.powerdns_refusal && (
              <div
                role="alert"
                className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-700 dark:text-rose-300"
              >
                {preview.powerdns_refusal}
              </div>
            )}
            {preview.dnssec_policy_refusal && (
              <div
                role="alert"
                className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-700 dark:text-rose-300"
              >
                {preview.dnssec_policy_refusal}
              </div>
            )}
            {preview.views_refusal && (
              <div
                role="alert"
                className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-700 dark:text-rose-300"
              >
                {preview.views_refusal}
              </div>
            )}
            {preview.record_type_refusal && (
              <div
                role="alert"
                className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-700 dark:text-rose-300"
              >
                {preview.record_type_refusal}
              </div>
            )}
            {preview.bound_subnets_refusal && (
              <div
                role="alert"
                className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-700 dark:text-rose-300"
              >
                {preview.bound_subnets_refusal}
              </div>
            )}
            {preview.acl_names_lost.length > 0 && (
              <div
                role="alert"
                className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-700 dark:text-rose-300"
              >
                This zone names ACL(s){" "}
                <code>{preview.acl_names_lost.join(", ")}</code> that{" "}
                <strong>{preview.target_group_name}</strong> does not define.
                Moving it would leave an undefined symbol in that group&rsquo;s{" "}
                <code>named.conf</code>, which BIND rejects whole &mdash; the
                entire target group would stop converging, not just this zone.
                Create ACLs with those names there first.
              </div>
            )}
            {preview.key_names_lost.length > 0 && (
              <div
                role="alert"
                className="rounded-md border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-sm text-rose-700 dark:text-rose-300"
              >
                This zone names TSIG key(s){" "}
                <code>{preview.key_names_lost.join(", ")}</code> that{" "}
                <strong>{preview.target_group_name}</strong> does not define.
                Moving it would leave an undefined symbol in that group&rsquo;s{" "}
                <code>named.conf</code>, which BIND rejects whole &mdash; the
                entire target group would stop converging, not just this zone.
                {preview.key_names_lost.some((n) => !isGeneratedTsigKey(n)) &&
                  "Copy the keys with this move, or create keys there first with the same name, algorithm and secret. "}
                {preview.key_names_lost.some(isGeneratedTsigKey) && (
                  <>
                    <code>
                      {preview.key_names_lost
                        .filter(isGeneratedTsigKey)
                        .join(", ")}
                    </code>{" "}
                    is this group&rsquo;s own generated key, which cannot be
                    copied or created: take it out of the zone&rsquo;s
                    address-match lists first, through the API.
                  </>
                )}
              </div>
            )}

            <div className="rounded-md border bg-muted/30 px-3 py-2 text-xs">
              <div className="grid grid-cols-2 gap-x-4 gap-y-1">
                <span className="text-muted-foreground">Records moving</span>
                <span>{preview.records_total}</span>
                {preview.records_trashed > 0 && (
                  <>
                    <span className="text-muted-foreground">In the Trash</span>
                    <span>
                      {preview.records_trashed} more move with the zone (not
                      counted above or in the view figures)
                    </span>
                  </>
                )}
                {preview.records_remapped > 0 && (
                  <>
                    <span className="text-muted-foreground">
                      View scoping preserved
                    </span>
                    <span>
                      {preview.records_remapped} record(s) remapped by view name
                    </span>
                  </>
                )}
                {preview.acl_rows_remapped > 0 && (
                  <>
                    <span className="text-muted-foreground">
                      Update grants preserved
                    </span>
                    <span>
                      {preview.acl_rows_remapped} remapped by key name
                    </span>
                  </>
                )}
                {preview.pools_repointed > 0 && (
                  <>
                    <span className="text-muted-foreground">
                      Pools following
                    </span>
                    <span>{preview.pools_repointed}</span>
                  </>
                )}
                {preview.pending_ops > 0 && (
                  <>
                    <span className="text-muted-foreground">
                      Queued updates discarded
                    </span>
                    <span>{preview.pending_ops}</span>
                  </>
                )}
              </div>
            </div>

            {(preview.keys_copyable?.length ?? 0) > 0 && (
              <label className="flex items-start gap-2 text-xs">
                <input
                  type="checkbox"
                  className="mt-0.5"
                  checked={copyKeys}
                  onChange={(e) => setCopyKeys(e.target.checked)}
                />
                <span>
                  Copy TSIG key(s){" "}
                  <code>{preview.keys_copyable?.join(", ")}</code>, with their
                  secret and algorithm, into{" "}
                  <strong>{preview.target_group_name}</strong>.
                </span>
              </label>
            )}

            {preview.warnings.length > 0 && (
              <ul className="space-y-1.5 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-300">
                {preview.warnings.map((w, i) => (
                  <li key={i}>• {w}</li>
                ))}
              </ul>
            )}

            {required.length > 0 && (
              <div className="space-y-2">
                {required.map((key) => (
                  <label key={key} className="flex items-start gap-2 text-xs">
                    <input
                      type="checkbox"
                      className="mt-0.5"
                      checked={!!acks[key]}
                      onChange={(e) =>
                        setAcks((prev) => ({
                          ...prev,
                          [key]: e.target.checked,
                        }))
                      }
                    />
                    <span>{ACK_LABELS[key] ?? key}</span>
                  </label>
                ))}
              </div>
            )}

            <Field label={`Type the zone name to confirm (${zone.name})`}>
              <input
                className={inputCls}
                value={confirmName}
                onChange={(e) => setConfirmName(e.target.value)}
                placeholder={zone.name}
              />
            </Field>
          </>
        )}

        <FormError className="text-sm text-rose-600 dark:text-rose-400">
          {error}
        </FormError>

        <div className="flex justify-end gap-2 pt-1">
          <HeaderButton onClick={onClose}>Cancel</HeaderButton>
          <HeaderButton
            variant="destructive"
            disabled={!canSubmit}
            onClick={() => {
              setError("");
              mut.mutate();
            }}
          >
            {mut.isPending ? "Moving…" : "Move zone"}
          </HeaderButton>
        </div>
      </div>
    </Modal>
  );
}

// Sub-tabs on the zone detail surface. Mirrored in the ``subtab`` URL param
// (``records`` is the default and is left out of the URL entirely).
type ZoneSubtab =
  | "records"
  | "pools"
  | "certs"
  | "drift"
  | "delegation"
  | "scheduled"
  | "transfers";

// Matches BULK_DELETE_RECORDS_MAX server-side. A selection larger than this
// is split, and each call is its own trash batch — the confirm copy says so.
const BULK_DELETE_CHUNK = 2000;

export function ZoneDetailView({
  group,
  zone,
  highlightRecordId,
  onDeleted,
}: {
  group: DNSServerGroup;
  zone: DNSZone;
  highlightRecordId?: string | null;
  onDeleted: () => void;
}) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const [showAddRecord, setShowAddRecord] = useState(false);
  // #4830 — a record change held until a set time: null = closed, {record:null} = activate.
  const [scheduleFor, setScheduleFor] = useState<{
    record: DNSRecord | null;
  } | null>(null);
  const [editRecord, setEditRecord] = useState<DNSRecord | null>(null);
  const [propagationRecord, setPropagationRecord] = useState<DNSRecord | null>(
    null,
  );
  const [showEditZone, setShowEditZone] = useState(false);
  const [showAddSubzone, setShowAddSubzone] = useState(false);
  const [showDelegate, setShowDelegate] = useState(false);
  const [showUpdateAcl, setShowUpdateAcl] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState(false);
  const [showMoveZone, setShowMoveZone] = useState(false);
  const [deleteNotice, setDeleteNotice] = useState<string | null>(null);
  const [showImport, setShowImport] = useState(false);
  const [showSheetImport, setShowSheetImport] = useState(false);
  const [showApplyTemplate, setShowApplyTemplate] = useState(false);
  const [showRecFilters, setShowRecFilters] = useState(false);
  const [recFilter, setRecFilter] = useState({ name: "", type: "", value: "" });
  // Server-side pagination + search (#455): a large zone (20k+ records) no
  // longer ships its whole record set per poll. `recordSearch` matches
  // name / fqdn / value / type on the server; the per-column recFilter below
  // stays a client-side refinement over the current page.
  const [recordSearch, setRecordSearch] = useState("");
  // #5022 - per-user toggle for the icon column (remembered by the browser).
  const [showIcons, setShowIcons] = useLocalBoolPref(SHOW_ICONS_KEY, true);
  // The box edits `recordSearch` at once; the query follows 300 ms later (#4077).
  const debouncedRecordSearch = useDebouncedValue(recordSearch);
  const [recordPage, setRecordPage] = useState(1);
  const recordPageSize = 100;
  // Search-landing highlight — ``highlightRecordId`` is passed down
  // by DNSPage, which captured it from ``location.state`` before
  // ``setSelection`` fired its ``setSearchParams(..., { replace: true })``
  // that drops state.
  const { register: registerHighlightRow, isActive: isHighlightedRow } =
    useRowHighlight(highlightRecordId ?? null);

  const handleExport = async () => {
    const { data, filename } = await dnsApi.exportZone(group.id, zone.id);
    const name =
      filename ??
      `${zone.name.replace(/\.$/, "")}-${_utcTimestampSuffix()}.zone`;
    downloadBlob(data, name, "text/dns");
  };

  // #2139 — the records as a spreadsheet, and a blank template.
  const handleSheetExport = async (format: "csv" | "xlsx") => {
    const { data, filename } = await dnsApi.exportZoneRecords(
      group.id,
      zone.id,
      format,
    );
    downloadBlob(
      data,
      filename ??
        `dns-zone-${zone.name.replace(/\.$/, "")}-${_utcTimestampSuffix()}.${format}`,
    );
  };
  const handleSheetTemplate = async () => {
    const { data, filename } = await dnsApi.zoneImportTemplate(
      group.id,
      zone.id,
      "csv",
    );
    downloadBlob(
      data,
      filename ??
        `dns-zone-template-${zone.name.replace(/\.$/, "")}-${_utcTimestampSuffix()}.csv`,
    );
  };

  // Per-server zone-serial drift pill — agents POST their loaded serial
  // to /dns/agents/zone-state after each structural apply; this endpoint
  // joins those reports with the group's server list.
  const { data: serverState } = useQuery({
    queryKey: ["zone-server-state", group.id, zone.id],
    queryFn: () => dnsApi.getZoneServerState(group.id, zone.id),
    refetchInterval: 30_000,
  });

  // Delegation wizard surface only appears when this zone has an eligible
  // parent zone in the same group — preview the parent up front so the
  // header button can hide cleanly otherwise.
  const { data: delegationPreview } = useQuery({
    queryKey: ["dns-delegation-preview", group.id, zone.id],
    queryFn: () => dnsApi.getDelegationPreview(group.id, zone.id),
    // Forward zones don't host records, so no delegation work to do.
    enabled: zone.zone_type !== "forward" && !zone.tailscale_tenant_id,
  });
  // #4388 — a row that would sit beside a CNAME in the parent is refused, so
  // the item is shown disabled with the reason instead of inviting the press.
  const delegateCnameConflict =
    delegationPreview?.has_parent === true
      ? (delegationPreview.cname_conflicts ?? []).join(" ")
      : "";
  const showDelegateButton =
    delegationPreview?.has_parent === true &&
    !delegateCnameConflict &&
    (delegationPreview.ns_records_to_create.length > 0 ||
      delegationPreview.glue_records_to_create.length > 0);
  // #4258 — the nearest parent is a secondary / stub: it cannot take the NS +
  // glue records, so the item is shown disabled with the server's reason.
  const delegateRefusal =
    delegationPreview?.has_parent === false
      ? (delegationPreview.reason ?? null)
      : delegateCnameConflict || null;

  // "Sync with server" — bi-directional additive sync against the zone's
  // primary authoritative server (any driver that can pull a zone). AXFR imports missing
  // records into our DB, then every DB record not already on the wire is
  // pushed back via RFC 2136. Never deletes. Result shown in <SyncResultModal/>.
  const [syncResult, setSyncResult] = useState<SyncResultPayload | null>(null);
  const syncMut = useMutation({
    mutationFn: () => dnsApi.syncZoneWithServer(group.id, zone.id, true),
    onSuccess: (res) => {
      qc.invalidateQueries({ queryKey: ["dns-records", zone.id] });
      // The zone carries its create warning, which the sync can settle (#7266).
      qc.invalidateQueries({ queryKey: ["dns-zones", group.id] });
      setSyncResult({ ok: true, ...res });
    },
    onError: (err) => {
      setSyncResult({
        ok: false,
        error: formatApiError(err, "Sync with server failed"),
      });
    },
  });

  const { data: views = [] } = useQuery({
    queryKey: ["dns-views", group.id],
    queryFn: () => dnsApi.listViews(group.id),
  });
  const recordParams = useMemo(() => {
    const p: { page: number; page_size: number; search?: string } = {
      page: recordPage,
      page_size: recordPageSize,
    };
    if (debouncedRecordSearch.trim()) p.search = debouncedRecordSearch.trim();
    return p;
  }, [recordPage, debouncedRecordSearch]);
  const {
    data: recordsPage,
    isFetching,
    error: recordsError,
  } = useQuery({
    queryKey: ["dns-records", zone.id, recordParams],
    queryFn: () => dnsApi.listRecords(group.id, zone.id, recordParams),
    // Keep this zone's previous page on screen while the next search loads.
    placeholderData: (prev, prevQuery) =>
      prevQuery?.queryKey[1] === zone.id ? prev : undefined,
  });
  const records = recordsPage?.items ?? [];
  const recordsTotal = recordsPage?.total ?? 0;

  // TLS cert targets linked to this zone (#118). Powers the Certs
  // sub-tab + the per-record state pill on A/AAAA rows. Gated on the
  // feature module so disabling it stops the extra query entirely.
  const { enabled: moduleEnabled, ready: modulesReady } = useFeatureModules();
  const tlsCertsOn = moduleEnabled("security.tls_certs");
  // The route takes read on 'tls_cert': a user without it is not asked, and
  // the tab says so instead of "Certificates (0)" (#2704).
  const certPerms = usePermissions();
  const canReadCerts = certPerms.can("read", "tls_cert");
  const {
    data: tlsCerts,
    isLoading: tlsCertsLoading,
    error: tlsCertsError,
  } = useQuery({
    queryKey: ["tls-certs", "dns-zone", zone.id],
    queryFn: () => tlsCertsApi.list({ dns_zone_id: zone.id, limit: 200 }),
    enabled: modulesReady && tlsCertsOn && canReadCerts,
  });
  // #118 — toggle auto-discovery of cert probe targets for this zone's
  // A/AAAA records. The discovery reconciler picks the change up on its
  // next sweep (~5 min).
  const autoTlsProbeMutation = useMutation({
    mutationFn: (next: boolean) =>
      dnsApi.updateZone(group.id, zone.id, { auto_tls_probe: next }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["dns-zones", group.id] });
      qc.invalidateQueries({ queryKey: ["tls-certs", "dns-zone", zone.id] });
    },
  });
  const certStateByRecord = new Map(
    (tlsCerts?.items ?? [])
      .filter((t) => t.dns_record_id)
      .map((t) => [t.dns_record_id as string, t.state]),
  );

  const deleteZone = useMutation({
    mutationFn: () => dnsApi.deleteZone(group.id, zone.id),
    onSuccess: (resp) => {
      // Two-person approval (#62): a covered delete returns 202 with a
      // queued change-request instead of deleting. Surface the message,
      // refresh the approval queue, and leave the zone in place.
      if (handleApprovalQueued(resp)) {
        setDeleteNotice(APPROVAL_QUEUED_MESSAGE);
        qc.invalidateQueries({ queryKey: CHANGE_REQUEST_QUERY_KEY });
        return;
      }
      qc.invalidateQueries({ queryKey: ["dns-zones", group.id] });
      onDeleted();
    },
  });

  const deleteRecord = useMutation({
    mutationFn: ({ rec, permanent }: { rec: DNSRecord; permanent: boolean }) =>
      dnsApi.deleteRecord(group.id, zone.id, rec.id, { permanent }),
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["dns-records", zone.id] }),
  });
  const [confirmDeleteRecord, setConfirmDeleteRecord] =
    useState<DNSRecord | null>(null);
  const [selectedRecords, setSelectedRecords] = useState<Set<string>>(
    new Set(),
  );
  const [confirmBulkDelete, setConfirmBulkDelete] = useState(false);
  // Superadmin-only permanent bulk delete (#963): the default moves the
  // selection to the trash under one batch id; before #963 the grid could
  // only hard-delete, so the option stays reachable for the one role that
  // may use it.
  const { isSuperadmin, can, canWriteRecords, canDeleteRecords } =
    useDnsGrants();
  // Outcome of the last bulk delete when some rows were skipped — the
  // selection persists across pages, so the count in the modal can differ
  // from what the server did (pool-managed or synthesised rows, wire
  // failures). Shown above the records table until dismissed.
  const [bulkDeleteNotice, setBulkDeleteNotice] = useState<string | null>(null);
  // #5264 — a skipped record or a provider that still serves the records is
  // an alert; a clean "moved to the trash across N batches" is a status.
  const [bulkDeleteNoticeIsAlert, setBulkDeleteNoticeIsAlert] = useState(false);
  const bulkDeleteRecords = useMutation({
    // #5264 — drop the last outcome while a new delete runs so a repeat
    // outcome is a fresh live region and is announced again.
    onMutate: () => {
      setBulkDeleteNotice(null);
    },
    // Server-side bulk endpoint: one WinRM round trip for agentless
    // drivers + a single zone-serial bump instead of N. Replaces the
    // old Promise.allSettled fan-out. The server caps a call at
    // BULK_DELETE_CHUNK ids and the selection can exceed that across
    // pages, so chunk — and each chunk is its own trash batch, which the
    // confirm copy says rather than promising one restore.
    mutationFn: async ({
      ids,
      permanent,
    }: {
      ids: string[];
      permanent: boolean;
    }) => {
      let deleted = 0;
      const skipped: { record_id: string; reason: string }[] = [];
      const batches: string[] = [];
      const providerWarnings: string[] = [];
      let zoneWarning = "";
      for (let i = 0; i < ids.length; i += BULK_DELETE_CHUNK) {
        const res = await dnsApi.bulkDeleteRecords(
          group.id,
          zone.id,
          ids.slice(i, i + BULK_DELETE_CHUNK),
          { permanent },
        );
        deleted += res.deleted;
        skipped.push(...res.skipped);
        if (res.deletion_batch_id) batches.push(res.deletion_batch_id);
        if (res.provider_warning) providerWarnings.push(res.provider_warning);
        // The last chunk's answer describes the zone as it was left.
        zoneWarning = res.zone_warning ?? "";
      }
      return { deleted, skipped, batches, providerWarnings, zoneWarning };
    },
    onSuccess: (
      { deleted, skipped, batches, providerWarnings, zoneWarning },
      { permanent: bulkPermanent },
    ) => {
      qc.invalidateQueries({ queryKey: ["dns-records", zone.id] });
      setSelectedRecords(new Set());
      setConfirmBulkDelete(false);
      const spread =
        batches.length > 1
          ? ` across ${batches.length} trash batches, each restored separately`
          : "";
      // #1539 — the DNS provider is called after the delete commits; a
      // refusal is retried in the background, and until it lands the
      // provider keeps serving the records. Say so rather than read clean.
      const provider =
        providerWarnings.length > 0
          ? ` The DNS provider has not removed them yet and will be retried: ${providerWarnings[0]}`
          : "";
      const zoneNote = zoneWarning ? ` ${zoneWarning}` : "";
      setBulkDeleteNoticeIsAlert(
        skipped.length > 0 || provider !== "" || zoneNote !== "",
      );
      if (skipped.length > 0) {
        const reasons = Array.from(new Set(skipped.map((s) => s.reason)));
        setBulkDeleteNotice(
          `${deleted} record${deleted === 1 ? "" : "s"} ${bulkPermanent ? "deleted" : "moved to the trash"}${spread}; ${skipped.length} skipped — ${reasons.join("; ")}.${provider}${zoneNote}`,
        );
      } else if (spread || provider || zoneNote) {
        setBulkDeleteNotice(
          `${deleted} record${deleted === 1 ? "" : "s"} ${bulkPermanent ? "deleted" : "moved to the trash"}${spread}.${provider}${zoneNote}`,
        );
      } else {
        setBulkDeleteNotice(null);
      }
    },
  });

  // Forward zones have no records — they just hand queries off to the
  // listed forwarders. The detail surface below swaps the records table
  // for a forwarders/policy panel and hides the record-management buttons.
  const isForward = zone.zone_type === "forward";
  // #3841 — a stub zone holds no zone data, so Sync with server does not apply
  // (the API answers 400); it is not offered rather than shown as a failure.
  const isStub = zone.zone_type === "stub";

  // #3838 — only a primary zone is one SpatiumDDI authors. A secondary's or
  // stub's data is its masters', so the server refuses a record written into
  // it (422); the record entry points say so instead of failing on submit.
  const unauthoredReason =
    !isForward && zone.zone_type !== "primary" && zone.zone_type !== "master"
      ? `This is a ${zone.zone_type} zone: its records come from its masters, so none can be added here.`
      : undefined;

  // #996 — the Add Record keycap, rendered from lib/shortcuts.ts rather
  // than typed here, so retuning the binding moves the handler below,
  // this tooltip and the ``?`` overlay together.
  const addRecordHint = formatCombo(ADD_DNS_RECORD.combos[0]);

  // …and the handler it describes. Stands down inside form fields (the
  // same ``isTypingTarget`` guard ``?`` uses — a bare letter would
  // otherwise fire while the operator types a hostname), on a forward
  // zone (no records to add), on a Tailscale-owned zone (the reconciler
  // owns them), and while any modifier is held so browser bindings are
  // untouched. Also stands down while a dialog is open, or ``n`` on a
  // modal's own button would stack a second Add Record behind the first.
  //
  // ``[role="dialog"]`` is the signal because every modal in the app sets
  // it: the shared ``Modal`` primitive, and since #1156 every custom shape
  // through ``useModalDialog`` (the standing rule is that pages never
  // reintroduce a local one). The explicit ``showAddRecord`` check still
  // covers the case that actually matters whatever it is built on.
  useEffect(() => {
    // #2529 — the keyboard path must honour the same grant as the button.
    // The ? sheet lists the key under ADD_DNS_RECORD.requires, which must
    // name this same grant (#3167).
    if (
      isForward ||
      unauthoredReason ||
      zone.tailscale_tenant_id ||
      !canWriteRecords
    )
      return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.metaKey || e.ctrlKey || e.altKey) return;
      if (isTypingTarget(e.target)) return;
      if (!matchesShortcut(e, ADD_DNS_RECORD)) return;
      if (showAddRecord || document.querySelector('[role="dialog"]')) return;
      e.preventDefault();
      setShowAddRecord(true);
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [
    isForward,
    unauthoredReason,
    zone.tailscale_tenant_id,
    showAddRecord,
    canWriteRecords,
  ]);

  // Records / Pools sub-tab toggle. Pools live under the same zone but
  // need their own management surface — health-check config, member
  // states, manual enable toggles. Forward zones don't host records,
  // so the tab strip is hidden there. ``subtab=pools`` in the URL
  // (set by the global DNS Pools page when an operator clicks a row)
  // pre-selects the Pools tab so the deep-link lands on the right
  // surface; otherwise default to Records.
  const [zoneSearchParams, setZoneSearchParams] = useSearchParams();
  const subtabParam = zoneSearchParams.get("subtab");
  const initialSubtab: ZoneSubtab =
    subtabParam === "pools"
      ? "pools"
      : subtabParam === "certs"
        ? "certs"
        : subtabParam === "drift"
          ? "drift"
          : subtabParam === "delegation"
            ? "delegation"
            : subtabParam === "scheduled"
              ? "scheduled"
              : subtabParam === "transfers"
                ? "transfers"
                : "records";
  const [zoneView, _setZoneView] = useState<ZoneSubtab>(initialSubtab);
  const zoneTabsId = useId();
  const setZoneView = (v: ZoneSubtab) => {
    _setZoneView(v);
    // Keep the URL in sync so a refresh / back-navigation lands on
    // the same tab. ``subtab=records`` is the default state — drop
    // the param entirely rather than ship every URL with it.
    setZoneSearchParams(
      (prev: URLSearchParams) => {
        const next = new URLSearchParams(prev);
        if (v === "records") next.delete("subtab");
        else next.set("subtab", v);
        return next;
      },
      { replace: true },
    );
  };
  // The Pools tab's count waits for its read: pools take `manage_dns_pools`,
  // a grant apart from `dns_zone`, so a reader of the zone can be refused
  // them, and a refused, failed or unanswered read has no count (#3426).
  const { data: poolsForCount } = useQuery({
    queryKey: ["dns-pools", group.id, zone.id],
    queryFn: () => dnsApi.listPools(group.id, zone.id),
    enabled: !isForward && !zone.tailscale_tenant_id,
  });

  // #5954 — the Scheduled tab's pending count. Same query key and fetch as the
  // panel's own, so the two share one cache entry and one request.
  const { data: scheduledForCount } = useQuery({
    queryKey: ["dns-scheduled-changes", zone.id],
    queryFn: () =>
      dnsApi.listScheduledChanges(group.id, zone.id, { page_size: 100 }),
    refetchInterval: 30_000,
  });
  const scheduledPending =
    scheduledForCount?.items.filter((c) => c.state === "pending").length ?? 0;
  // Forward and Tailscale zones have no tab strip, so the panel stays inline.
  const hasZoneTabs = !isForward && !zone.tailscale_tenant_id;

  const recordTypes = [...new Set(records.map((r) => r.record_type))].sort();
  const hasRecFilter = Object.values(recFilter).some(Boolean);
  // #3518 — the SOA and apex NS the zone serves from its settings. They are
  // read-only rows on the first, unfiltered page: a filter or a later page is
  // looking for stored records, and these are not.
  const servedApex = recordsPage?.served_apex ?? null;
  const showServedApex =
    !!servedApex &&
    servedApex.driver_applies &&
    recordPage === 1 &&
    !recordSearch.trim() &&
    !hasRecFilter;
  const filtered = records.filter((r) => {
    if (
      recFilter.name &&
      !r.name.toLowerCase().includes(recFilter.name.toLowerCase())
    )
      return false;
    if (recFilter.type && r.record_type !== recFilter.type) return false;
    if (
      recFilter.value &&
      !r.value.toLowerCase().includes(recFilter.value.toLowerCase())
    )
      return false;
    return true;
  });

  // Reuse the shared module-level RECORD_TYPE_BADGE map so the
  // server-group records view and this zone-level view colour
  // record types identically.

  return (
    <div className="flex flex-col h-full">
      {/* Zone header — #996: wraps rather than clips. ``flex-wrap`` on the
          row plus ``min-w-0 flex-1`` here and ``shrink-0`` on the action
          block is the Wave D admin-page rule; without it a narrow window
          squeezes the title line and pushes the primary action off the
          right edge instead of moving the actions to a second line. */}
      <div className="flex flex-wrap items-center justify-between gap-2 border-b px-5 py-3">
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center gap-2">
            {swatchCls(zone.color) ? (
              <span
                className={cn(
                  "h-3 w-3 rounded-full flex-shrink-0",
                  swatchCls(zone.color)!,
                )}
                title={`color: ${zone.color}`}
              />
            ) : (
              <FileText className="h-4 w-4 text-muted-foreground" />
            )}
            <h2 className="font-semibold text-base font-mono">
              {zone.name.replace(/\.$/, "")}
            </h2>
            <ZoneScopePill
              scope={zone.name_scope}
              detail={zone.name_scope_detail}
            />
            <span className="inline-flex items-center rounded border px-1.5 py-0.5 text-xs">
              {zone.zone_type}
            </span>
            <span className="text-xs text-muted-foreground">{zone.kind}</span>
            {zone.dnssec_enabled && (
              <span className="inline-flex items-center rounded px-1.5 py-0.5 text-xs bg-emerald-500/15 text-emerald-600">
                DNSSEC
              </span>
            )}
            {zone.dnssec_multi_signer && (
              <span
                className="inline-flex items-center rounded px-1.5 py-0.5 text-xs bg-destructive/15 text-destructive"
                title={`This zone is DNSSEC-signed on a group with more than one DNS server. Each server signs it with its own keys, so the DS published at the parent matches at most one of them and validating resolvers get SERVFAIL from the others. Keep one server in the group (disabling a server does not stop it serving the zone), or unsign the zone. ${UNSIGN_ORDER}`}
              >
                DNSSEC: multiple signers
              </span>
            )}
            {zone.dnssec_unmanaged_warning && (
              <span
                className="inline-flex items-center rounded px-1.5 py-0.5 text-xs bg-amber-500/15 text-amber-700 dark:text-amber-300"
                title="This zone was signed through the Technitium API driver. It keeps serving signed, but SpatiumDDI does not keep it signed: it is not re-signed on a new server, a re-created zone or a lost volume."
              >
                DNSSEC not managed
              </span>
            )}
            {zone.dynamic_update_enabled && (
              <span
                className="inline-flex items-center rounded px-1.5 py-0.5 text-xs bg-sky-500/15 text-sky-600 dark:text-sky-300"
                title="This zone accepts external RFC 2136 dynamic updates from an operator-configured ACL."
              >
                Dynamic updates
              </span>
            )}
            {zone.tailscale_tenant_id && (
              <span
                className="inline-flex items-center rounded px-1.5 py-0.5 text-xs bg-cyan-500/15 text-cyan-700 dark:text-cyan-300"
                title="Synthesised by the Tailscale integration. Records are derived from the device list on every sync; manual edits are blocked."
              >
                Tailscale (read-only)
              </span>
            )}
          </div>
          <p className="text-xs text-muted-foreground mt-0.5">
            TTL {zone.ttl}s · serial{" "}
            {(serverState && isTransferredZone(serverState)
              ? shownSerial(serverState)
              : zone.last_serial) || "—"}
            {zone.primary_ns && ` · ${zone.primary_ns}`}
            {serverState && <ZoneSyncPill state={serverState} />}
          </p>
          <WarningNotes
            notes={
              zone.provider_create_warning
                ? [zone.provider_create_warning]
                : undefined
            }
            className="mt-1"
          />
        </div>
        {/* #996 — three visible actions, the rest folded into two menus.
            This row had ELEVEN peer buttons and did not wrap, so at
            ~1,460px with the sidebar open the primary action was clipped
            to a sliver. ``shrink-0`` here plus ``min-w-0`` on the title
            block above is the other half: with menus the row fits, but a
            narrow window must wrap the actions under the title rather
            than clip them again (the Wave D admin-page rule). */}
        <div className="flex shrink-0 flex-wrap items-center justify-end gap-2 max-md:shrink">
          <AskAIButton
            context={[
              `DNS zone ${zone.name}`,
              `type: ${zone.zone_type}`,
              `kind: ${zone.kind}`,
              group?.name ? `server group: ${group.name}` : null,
              `TTL: ${zone.ttl}`,
              zone.last_serial ? `last serial: ${zone.last_serial}` : null,
              zone.primary_ns ? `primary NS: ${zone.primary_ns}` : null,
              `zone_id: ${zone.id}`,
            ]
              .filter(Boolean)
              .join(", ")}
            tooltip="Ask AI about this zone"
            prompt="Summarise this zone — record count, recent changes, and any drift between configured and authoritative state."
          />
          {!isForward && (
            <HeaderButton
              icon={RefreshCw}
              iconClassName={isFetching ? "animate-spin" : ""}
              onClick={() => {
                // Refresh everything the zone view can show — records,
                // pools, and per-server convergence — so the button
                // works on whichever tab the operator is on. Each
                // invalidation only re-fetches if the corresponding
                // query is currently mounted, so this stays cheap.
                qc.invalidateQueries({ queryKey: ["dns-records", zone.id] });
                qc.invalidateQueries({
                  queryKey: ["dns-pools", group.id, zone.id],
                });
                qc.invalidateQueries({ queryKey: ["dns-pools"] });
                qc.invalidateQueries({
                  queryKey: ["zone-server-state", group.id, zone.id],
                });
              }}
              disabled={isFetching}
              title="Reload the data shown in this view (records, pools, sync state) from SpatiumDDI — does not re-query the DNS server"
            >
              Refresh
            </HeaderButton>
          )}
          <ServicesUsingButton
            kind="dns_zone"
            resourceId={zone.id}
            label={zone.name}
          />
          {/* Data ▾ — everything that moves records in or out. A forward
              zone stores no records at all, so this collapses to nothing
              and HeaderMenu declines to render a trigger. */}
          <HeaderMenu
            label="Data"
            icon={Database}
            title="Import, export, or reconcile this zone's records with its authoritative server"
            items={
              isForward
                ? []
                : [
                    {
                      key: "sync",
                      label: syncMut.isPending
                        ? "Syncing…"
                        : "Sync with server",
                      icon: RefreshCw,
                      iconClassName: syncMut.isPending ? "animate-spin" : "",
                      disabled: syncMut.isPending || isStub,
                      onSelect: () => syncMut.mutate(),
                      title: isStub
                        ? "This is a stub zone: the server does not hold it authoritatively, so there is no zone data to transfer and nothing to compare. Sync with server does not apply."
                        : "Two-way additive sync with the zone's authoritative server: AXFR missing records into SpatiumDDI, then push anything in our DB that isn't on the wire. Never deletes.",
                      ...permissionGate(canWriteRecords, NEEDS_DNS_WRITE),
                    },
                    {
                      key: "import",
                      label: "Import zone file",
                      icon: Upload,
                      onSelect: () => setShowImport(true),
                      ...(unauthoredReason
                        ? { disabled: true, title: unauthoredReason }
                        : {}),
                      ...permissionGate(
                        can("write", "dns_record"),
                        NEEDS_RECORD_WRITE,
                      ),
                    },
                    {
                      key: "export",
                      label: "Export zone file",
                      icon: Download,
                      onSelect: handleExport,
                    },
                    {
                      key: "import-sheet",
                      label: "Import CSV / XLSX",
                      icon: Upload,
                      onSelect: () => setShowSheetImport(true),
                      title:
                        "Bulk-edit records from a spreadsheet: preview the adds, changes and deletes, then import",
                      ...(unauthoredReason
                        ? { disabled: true, title: unauthoredReason }
                        : {}),
                      ...permissionGate(
                        can("write", "dns_record"),
                        NEEDS_RECORD_WRITE,
                      ),
                    },
                    {
                      key: "apply-template",
                      label: "Apply template…",
                      icon: Sparkles,
                      onSelect: () => setShowApplyTemplate(true),
                      title:
                        "Add a template's records (mail hardening, CAA, Active Directory …) to this zone: preview first, nothing is overwritten",
                      ...(unauthoredReason
                        ? { disabled: true, title: unauthoredReason }
                        : {}),
                      ...permissionGate(
                        can("write", "dns_record"),
                        NEEDS_RECORD_WRITE,
                      ),
                    },
                    {
                      key: "export-csv",
                      label: "Export CSV",
                      icon: Download,
                      onSelect: () => handleSheetExport("csv"),
                    },
                    {
                      key: "export-xlsx",
                      label: "Export XLSX",
                      icon: Download,
                      onSelect: () => handleSheetExport("xlsx"),
                    },
                    {
                      key: "sheet-template",
                      label: "Download template",
                      icon: FileText,
                      onSelect: handleSheetTemplate,
                      title:
                        "A blank CSV with the columns and one example per common record type (example rows are ignored on import)",
                    },
                  ]
            }
          />
          {/* Zone ▾ — the once-per-zone lifecycle actions, Delete last. */}
          <HeaderMenu
            label="Zone"
            icon={Settings2}
            title="Edit, move, delegate or delete this zone"
            badge={showDelegateButton}
            badgeTitle="The parent zone is missing NS / glue records for this zone."
            items={[
              ...(delegateRefusal
                ? [
                    {
                      key: "delegate",
                      label: "Delegate",
                      icon: Workflow,
                      onSelect: () => {},
                      disabled: true,
                      title: delegateRefusal,
                    },
                  ]
                : []),
              ...(showDelegateButton
                ? [
                    {
                      key: "delegate",
                      label: "Delegate",
                      icon: Workflow,
                      onSelect: () => setShowDelegate(true),
                      title:
                        "The parent zone is missing NS / glue records for this zone. Review and create them.",
                      ...permissionGate(canWriteRecords, NEEDS_DNS_WRITE),
                    },
                  ]
                : []),
              {
                key: "edit",
                label: "Edit Zone",
                icon: Pencil,
                onSelect: () => setShowEditZone(true),
                disabled: !!zone.tailscale_tenant_id,
                title: zone.tailscale_tenant_id
                  ? "This zone is synthesised by the Tailscale integration; edits would be overwritten on the next sync."
                  : undefined,
                ...permissionGate(can("write", "dns_zone"), NEEDS_ZONE_WRITE),
              },
              ...((zone.zone_type === "primary" ||
                zone.zone_type === "master") &&
              moduleEnabled("dns.dynamic_update_acl")
                ? [
                    {
                      key: "dynamic-updates",
                      label: "Dynamic Updates",
                      icon: KeyRound,
                      onSelect: () => setShowUpdateAcl(true),
                      title:
                        "Manage which external clients (by TSIG key or source IP/CIDR) may send RFC 2136 dynamic updates to this zone.",
                      ...permissionGate(isSuperadmin, NEEDS_SUPERADMIN),
                    },
                  ]
                : []),
              ...(!isForward
                ? [
                    {
                      key: "subzone",
                      label: "Sub-zone",
                      icon: Plus,
                      onSelect: () => setShowAddSubzone(true),
                      title: `Create a sub-zone under ${zone.name.replace(/\.$/, "")}`,
                      ...permissionGate(
                        can("write", "dns_zone"),
                        NEEDS_ZONE_WRITE,
                      ),
                    },
                  ]
                : []),
              {
                key: "move",
                label: "Move",
                icon: ArrowRightLeft,
                onSelect: () => setShowMoveZone(true),
                disabled: !!zone.tailscale_tenant_id,
                title: zone.tailscale_tenant_id
                  ? "This zone is synthesised by the Tailscale integration; it is bound to that tenant's group."
                  : "Move this zone to another server group",
                ...permissionGate(isSuperadmin, NEEDS_SUPERADMIN),
              },
              {
                key: "delete",
                label: "Delete Zone",
                icon: Trash2,
                destructive: true,
                separatorBefore: true,
                onSelect: () => setConfirmDelete(true),
                disabled: !!zone.tailscale_tenant_id,
                title: zone.tailscale_tenant_id
                  ? "Unbind the DNS group on the Tailscale tenant to release this zone."
                  : undefined,
                ...permissionGate(can("delete", "dns_zone"), NEEDS_ZONE_DELETE),
              },
            ]}
          />
          {!isForward && (
            <HeaderButton
              variant="primary"
              icon={Plus}
              onClick={() => setShowAddRecord(true)}
              disabled={!!zone.tailscale_tenant_id || !!unauthoredReason}
              title={
                zone.tailscale_tenant_id
                  ? "Records are managed by the Tailscale reconciler."
                  : (unauthoredReason ??
                    `Add a record to ${zone.name.replace(/\.$/, "")} (${addRecordHint})`)
              }
              {...permissionGate(canWriteRecords, NEEDS_DNS_WRITE)}
            >
              Add Record
            </HeaderButton>
          )}
        </div>
      </div>

      {/* Forward-zone detail — no records, just forwarders + policy. */}
      {isForward && (
        <div className="flex-1 overflow-auto px-5 py-4">
          <div className="max-w-2xl space-y-4">
            <div className="rounded border bg-card p-4 text-sm">
              <p className="text-xs text-muted-foreground">
                <strong className="text-foreground">
                  Conditional forwarder.
                </strong>{" "}
                Queries for{" "}
                <code className="rounded bg-muted px-1 py-0.5 font-mono text-xs">
                  {zone.name.replace(/\.$/, "")}
                </code>{" "}
                are sent to the upstream resolvers below — no records are stored
                in SpatiumDDI for this zone.
              </p>
            </div>

            <div className="rounded border bg-card">
              <div className="border-b px-4 py-2 text-xs font-medium text-muted-foreground">
                Forwarders
              </div>
              <div className="divide-y">
                {zone.forwarders.length === 0 ? (
                  <p className="px-4 py-3 text-sm italic text-muted-foreground">
                    No forwarders configured.
                    {can("write", "dns_zone") && (
                      <>
                        {" "}
                        Click <em>Edit Zone</em> to add upstream resolvers.
                      </>
                    )}
                  </p>
                ) : (
                  zone.forwarders.map((ip, i) => (
                    <div
                      key={`${ip}-${i}`}
                      className="px-4 py-2 font-mono text-sm"
                    >
                      {ip}
                    </div>
                  ))
                )}
              </div>
            </div>

            <div className="rounded border bg-card px-4 py-3 text-sm">
              <div className="text-xs font-medium text-muted-foreground">
                Policy
              </div>
              <div className="mt-1">
                {zone.forward_only ? (
                  <span className="font-mono">forward only</span>
                ) : (
                  <span className="font-mono">forward first</span>
                )}
                <p className="mt-1 text-xs text-muted-foreground">
                  {zone.forward_only
                    ? "Queries are sent only to the forwarders. If they all fail, BIND returns SERVFAIL — it never falls back to recursion."
                    : "Queries are sent to the forwarders first. If they all fail, BIND falls back to normal recursion via the root servers."}
                </p>
              </div>
            </div>

            <div className="rounded border bg-card px-4 py-3 text-sm">
              <div className="text-xs font-medium text-muted-foreground">
                Upstream transport
              </div>
              <div className="mt-1">
                <span className="font-mono">
                  {
                    ZONE_FORWARD_TRANSPORT_LABELS[
                      zone.forward_transport ?? "do53"
                    ]
                  }
                </span>
                {zone.forward_transport &&
                  zone.forward_transport !== "do53" && (
                    <p className="mt-1 text-xs text-muted-foreground">
                      Certificate checked against{" "}
                      <span className="font-mono">
                        {zone.forward_tls_hostname ?? "—"}
                      </span>
                      .
                    </p>
                  )}
                <p className="mt-1 text-xs text-muted-foreground">
                  The zone&apos;s own setting; the group&apos;s forwarder
                  transport does not apply to it.
                </p>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Records / Pools tab strip — primary zones only. */}
      {!isForward && !zone.tailscale_tenant_id && (
        <div
          className="flex gap-1 border-b px-5"
          {...tabListProps("Zone sections", { manual: true })}
        >
          <button
            type="button"
            {...tabProps(zoneTabsId, "records", zoneView === "records")}
            onClick={() => setZoneView("records")}
            className={
              "border-b-2 px-3 py-2 text-xs font-medium transition-colors " +
              (zoneView === "records"
                ? "border-primary text-foreground"
                : "border-transparent text-muted-foreground hover:text-foreground")
            }
          >
            {/* No count until the records have loaded (#3385). */}
            Records
            {recordsPage !== undefined && ` (${recordsTotal.toLocaleString()})`}
          </button>
          <button
            type="button"
            {...tabProps(zoneTabsId, "pools", zoneView === "pools")}
            onClick={() => setZoneView("pools")}
            className={
              "border-b-2 px-3 py-2 text-xs font-medium transition-colors " +
              (zoneView === "pools"
                ? "border-primary text-foreground"
                : "border-transparent text-muted-foreground hover:text-foreground")
            }
          >
            {/* No count until the pools have loaded (#3426). */}
            Pools
            {poolsForCount !== undefined && ` (${poolsForCount.length})`}
          </button>
          {(!modulesReady || tlsCertsOn) && (
            <button
              type="button"
              {...tabProps(zoneTabsId, "certs", zoneView === "certs")}
              onClick={() => setZoneView("certs")}
              className={
                "border-b-2 px-3 py-2 text-xs font-medium transition-colors " +
                (zoneView === "certs"
                  ? "border-primary text-foreground"
                  : "border-transparent text-muted-foreground hover:text-foreground")
              }
            >
              Certificates
              {canReadCerts && !tlsCertsError
                ? ` (${tlsCerts?.items.length ?? 0})`
                : ""}
            </button>
          )}
          {/* No count — the drift report AXFRs every server in the group, so
              it's only fetched once the operator opens the tab (#61). */}
          <button
            type="button"
            {...tabProps(zoneTabsId, "drift", zoneView === "drift")}
            onClick={() => setZoneView("drift")}
            title="Compare what each server is actually serving against the database"
            className={
              "border-b-2 px-3 py-2 text-xs font-medium transition-colors " +
              (zoneView === "drift"
                ? "border-primary text-foreground"
                : "border-transparent text-muted-foreground hover:text-foreground")
            }
          >
            Drift
          </button>
          <button
            type="button"
            {...tabProps(zoneTabsId, "delegation", zoneView === "delegation")}
            onClick={() => setZoneView("delegation")}
            title="Compare what the parent zone publishes (NS, glue, DS) with what this zone serves"
            className={
              "border-b-2 px-3 py-2 text-xs font-medium transition-colors " +
              (zoneView === "delegation"
                ? "border-primary text-foreground"
                : "border-transparent text-muted-foreground hover:text-foreground")
            }
          >
            Delegation
          </button>
          <button
            type="button"
            {...tabProps(zoneTabsId, "scheduled", zoneView === "scheduled")}
            onClick={() => setZoneView("scheduled")}
            title="Record changes queued to apply at a set time"
            className={
              "border-b-2 px-3 py-2 text-xs font-medium transition-colors " +
              (zoneView === "scheduled"
                ? "border-primary text-foreground"
                : "border-transparent text-muted-foreground hover:text-foreground")
            }
          >
            Scheduled
            {scheduledPending > 0 && ` (${scheduledPending})`}
          </button>
          {/* Fetched only once opened, like Drift. */}
          <button
            type="button"
            {...tabProps(zoneTabsId, "transfers", zoneView === "transfers")}
            onClick={() => setZoneView("transfers")}
            title="Who transferred this zone, and who asked and was refused"
            className={
              "border-b-2 px-3 py-2 text-xs font-medium transition-colors " +
              (zoneView === "transfers"
                ? "border-primary text-foreground"
                : "border-transparent text-muted-foreground hover:text-foreground")
            }
          >
            Transfers
          </button>
        </div>
      )}

      {/* Pools sub-view */}
      {!isForward && !zone.tailscale_tenant_id && zoneView === "pools" && (
        <PoolsView group={group} zone={zone} />
      )}

      {/* Drift sub-view (#61) — mounted only while the tab is active so the
          expensive per-server AXFR fan-out isn't fired on every zone open. */}
      {!isForward && !zone.tailscale_tenant_id && zoneView === "drift" && (
        <DriftView group={group} zone={zone} />
      )}

      {!isForward && !zone.tailscale_tenant_id && zoneView === "delegation" && (
        <DelegationView group={group} zone={zone} />
      )}

      {/* Transfers sub-view (#4495) */}
      {!isForward && !zone.tailscale_tenant_id && zoneView === "transfers" && (
        <TransfersView group={group} zone={zone} />
      )}

      {/* Certificates sub-view */}
      {!isForward && !zone.tailscale_tenant_id && zoneView === "certs" && (
        <div className="flex-1 overflow-auto p-5">
          {modulesReady && !tlsCertsOn ? (
            <p className="text-sm text-muted-foreground">
              TLS certificate monitoring is disabled.
            </p>
          ) : (
            <>
              <label className="mb-4 flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={!!zone.auto_tls_probe}
                  disabled={autoTlsProbeMutation.isPending}
                  onChange={(e) =>
                    autoTlsProbeMutation.mutate(e.target.checked)
                  }
                  {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
                />
                <span>
                  Auto-discover &amp; probe every A/AAAA record in this zone
                </span>
              </label>
              {tlsCertsError || !canReadCerts ? (
                <p className="text-sm">
                  {tlsCertsError ? (
                    <ListReadError
                      error={tlsCertsError}
                      what="this zone's TLS certificates"
                    />
                  ) : (
                    <span className="text-muted-foreground">
                      {certPerms.unanswered ??
                        "You don't have permission to see this zone's TLS certificates."}
                    </span>
                  )}
                </p>
              ) : (
                <CertsCompactTable
                  targets={tlsCerts?.items ?? []}
                  isLoading={tlsCertsLoading}
                  emptyLabel="No TLS certificates linked to records in this zone."
                />
              )}
            </>
          )}
        </div>
      )}

      {bulkDeleteNotice && (
        <div
          role={bulkDeleteNoticeIsAlert ? "alert" : "status"}
          className="flex items-center justify-between border-b bg-amber-50 px-5 py-1.5 text-xs dark:bg-amber-900/10"
        >
          <span>{bulkDeleteNotice}</span>
          <button
            onClick={(e) => {
              handOffFocusOnRemove(e.currentTarget);
              setBulkDeleteNotice(null);
            }}
            className="rounded-md border px-2 py-1 hover:bg-muted"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Bulk actions — shown when any manual records are selected. */}
      {!isForward && zoneView === "records" && selectedRecords.size > 0 && (
        <div className="flex items-center justify-between border-b bg-amber-50 px-5 py-1.5 text-xs dark:bg-amber-900/10">
          <span>
            {selectedRecords.size} record
            {selectedRecords.size !== 1 ? "s" : ""} selected
          </span>
          <div className="flex items-center gap-2">
            <button
              onClick={(e) => {
                handOffFocusOnRemove(e.currentTarget);
                setSelectedRecords(new Set());
              }}
              className="rounded-md border px-2 py-1 hover:bg-muted"
            >
              Clear
            </button>
            <button
              onClick={() => {
                bulkDeleteRecords.reset();
                setConfirmBulkDelete(true);
              }}
              className="flex items-center gap-1 rounded-md border border-destructive/40 px-2 py-1 text-destructive hover:bg-destructive/10 disabled:cursor-not-allowed disabled:opacity-50"
              {...permissionGate(canDeleteRecords, NEEDS_DNS_DELETE)}
            >
              <Trash2 className="h-3 w-3" /> Delete selected
            </button>
          </div>
        </div>
      )}

      {/* Records table */}
      {!isForward && zoneView === "records" && (
        <div className="flex-1 overflow-auto">
          <div className="flex items-center gap-2 px-5 py-2">
            <input
              className="w-72 rounded-md border bg-background px-2 py-1 text-xs"
              placeholder="Search name / value / type…"
              value={recordSearch}
              onChange={(e) => {
                setRecordSearch(e.target.value);
                setRecordPage(1);
              }}
            />
            {/* A refused, failed or unanswered read has no count (#3385). */}
            {recordsPage !== undefined && (
              <span className="text-xs text-muted-foreground">
                {recordsTotal.toLocaleString()}{" "}
                {recordsTotal === 1 ? "record" : "records"}
                {hasRecFilter && " · page filtered"}
                {(isFetching || recordSearch !== debouncedRecordSearch) &&
                  " · searching…"}
              </span>
            )}
            <button
              type="button"
              role="switch"
              aria-checked={showIcons}
              onClick={() => setShowIcons(!showIcons)}
              className="whitespace-nowrap rounded-md border px-2 py-1 text-xs text-muted-foreground hover:text-foreground aria-checked:bg-accent aria-checked:text-foreground"
            >
              Show icons
            </button>
            <div className="ml-auto">
              <Pager
                page={recordPage}
                total={recordsTotal}
                answered={recordsPage !== undefined && !isFetching}
                pageSize={recordPageSize}
                onChange={setRecordPage}
              />
            </div>
          </div>
          {isFetching && records.length === 0 && (
            <p className="px-5 py-4 text-sm text-muted-foreground">Loading…</p>
          )}
          {filtered.length === 0 && !isFetching && (
            <div className="flex flex-col items-center justify-center h-40">
              <p className="text-sm text-muted-foreground italic">
                {recordsError != null ? (
                  <ListReadError
                    error={recordsError}
                    what="this zone's records"
                  />
                ) : hasRecFilter ? (
                  "No records match the current filter."
                ) : // #6556 - an empty search result is not an empty zone. The
                // debounced word counts too: its answer is still shown.
                recordSearch.trim() || debouncedRecordSearch.trim() ? (
                  "No records match the search."
                ) : (
                  `No records yet.${canWriteRecords ? ' Click "Add Record" to create one.' : ""}`
                )}
              </p>
            </div>
          )}
          <RefusedChanges servers={serverState?.servers} />
          {servedApex && !servedApex.driver_applies && (
            <p
              className="px-5 py-2 text-xs text-muted-foreground"
              data-testid="served-apex-driver-note"
            >
              This group's DNS driver builds the zone's SOA and apex NS itself,
              by a rule SpatiumDDI does not mirror, so they are not listed here.
            </p>
          )}
          {(filtered.length > 0 || showRecFilters || showServedApex) && (
            <div className="overflow-x-auto">
              <table className="w-full min-w-[720px] text-sm">
                <thead className="sticky top-0 bg-card">
                  <tr className="border-b text-xs text-muted-foreground">
                    <th className="w-8 py-2 pl-3">
                      {(() => {
                        const manualIds = filtered
                          .filter(
                            (r) => !r.auto_generated && !isPoolManagedRecord(r),
                          )
                          .map((r) => r.id);
                        const allSel =
                          manualIds.length > 0 &&
                          manualIds.every((id) => selectedRecords.has(id));
                        return (
                          <input
                            type="checkbox"
                            disabled={
                              manualIds.length === 0 || !canDeleteRecords
                            }
                            checked={allSel}
                            onChange={() => {
                              setSelectedRecords((prev) => {
                                const next = new Set(prev);
                                if (allSel)
                                  manualIds.forEach((id) => next.delete(id));
                                else manualIds.forEach((id) => next.add(id));
                                return next;
                              });
                            }}
                            title="Select all manual records (IPAM-managed records are skipped)"
                          />
                        );
                      })()}
                    </th>
                    {showIcons && (
                      <th className="w-6 py-2">
                        <span className="sr-only">Icon</span>
                      </th>
                    )}
                    {(["Name", "Type", "Value", "TTL", "Pri"] as const).map(
                      (col) => {
                        const filterKey =
                          col === "Name"
                            ? "name"
                            : col === "Type"
                              ? "type"
                              : col === "Value"
                                ? "value"
                                : null;
                        const hasFilter = filterKey
                          ? !!recFilter[filterKey as keyof typeof recFilter]
                          : false;
                        return (
                          <th
                            key={col}
                            className={
                              col === "Name"
                                ? "py-2 pl-5 text-left font-medium"
                                : "py-2 text-left font-medium"
                            }
                          >
                            <span className="inline-flex items-center gap-1">
                              {col}
                              {filterKey && (
                                <button
                                  onClick={() => setShowRecFilters((v) => !v)}
                                  title={`Filter by ${col}`}
                                  className={`rounded p-0.5 hover:bg-accent ${hasFilter ? "text-primary" : showRecFilters || hasRecFilter ? "text-primary/50" : "text-muted-foreground/40 hover:text-muted-foreground"}`}
                                >
                                  <Filter className="h-2.5 w-2.5" />
                                </button>
                              )}
                            </span>
                          </th>
                        );
                      },
                    )}
                    <th className="py-2 pr-3 text-right">
                      {hasRecFilter && (
                        <button
                          onClick={(e) => {
                            handOffFocusOnRemove(e.currentTarget);
                            setRecFilter({ name: "", type: "", value: "" });
                          }}
                          title="Clear filters"
                          className="rounded p-0.5 text-primary hover:text-destructive"
                        >
                          <X className="h-3 w-3" />
                        </button>
                      )}
                    </th>
                  </tr>
                  {showRecFilters && (
                    <tr className="border-b bg-muted/10 text-xs">
                      <td />
                      {showIcons && <td />}
                      <td className="px-2 py-1 pl-5">
                        <input
                          type="text"
                          value={recFilter.name}
                          onChange={(e) =>
                            setRecFilter((f) => ({
                              ...f,
                              name: e.target.value,
                            }))
                          }
                          placeholder="Filter…"
                          className="w-full rounded border border-border bg-background px-1.5 py-0.5 text-xs focus:outline-none focus:ring-1 focus:ring-ring"
                        />
                      </td>
                      <td className="px-2 py-1">
                        <select
                          value={recFilter.type}
                          onChange={(e) =>
                            setRecFilter((f) => ({
                              ...f,
                              type: e.target.value,
                            }))
                          }
                          className="w-full rounded border border-border bg-background px-1.5 py-0.5 text-xs focus:outline-none focus:ring-1 focus:ring-ring"
                        >
                          <option value="">All</option>
                          {recordTypes.map((t) => (
                            <option key={t} value={t}>
                              {t}
                            </option>
                          ))}
                        </select>
                      </td>
                      <td className="px-2 py-1">
                        <input
                          type="text"
                          value={recFilter.value}
                          onChange={(e) =>
                            setRecFilter((f) => ({
                              ...f,
                              value: e.target.value,
                            }))
                          }
                          placeholder="Filter…"
                          className="w-full rounded border border-border bg-background px-1.5 py-0.5 text-xs focus:outline-none focus:ring-1 focus:ring-ring"
                        />
                      </td>
                      <td />
                      <td />
                      <td />
                    </tr>
                  )}
                </thead>
                <tbody className={zebraBodyCls}>
                  {showServedApex &&
                    servedApex &&
                    // Under split-horizon each view renders its own apex;
                    // when they differ, one set of rows per view.
                    (servedApex.by_view?.length
                      ? servedApex.by_view
                      : [{ ...servedApex, view: undefined }]
                    ).map((a) => (
                      <ServedApexRows
                        key={a.view ?? ""}
                        apex={a}
                        serving={serverState?.servers}
                        viewName={a.view}
                        zoneName={zone.name}
                        onEditZone={() => setShowEditZone(true)}
                        iconCol={showIcons}
                        editDisabledReason={
                          zone.tailscale_tenant_id
                            ? "This zone is synthesised by the Tailscale integration; edits would be overwritten on the next sync."
                            : permissionGate(
                                can("write", "dns_zone"),
                                NEEDS_ZONE_WRITE,
                              ).title
                        }
                      />
                    ))}
                  {filtered.map((r) => (
                    <ContextMenu key={r.id}>
                      <ContextMenuTrigger asChild>
                        <tr
                          ref={registerHighlightRow(r.id)}
                          className={cn(
                            "border-b last:border-0 hover:bg-muted/40 group",
                            isHighlightedRow(r.id) && "spatium-row-highlight",
                          )}
                        >
                          <td className="w-8 py-1.5 pl-3">
                            {!r.auto_generated &&
                              !isPoolManagedRecord(r) &&
                              canDeleteRecords && (
                                <input
                                  type="checkbox"
                                  checked={selectedRecords.has(r.id)}
                                  onChange={() =>
                                    setSelectedRecords((prev) => {
                                      const next = new Set(prev);
                                      if (next.has(r.id)) next.delete(r.id);
                                      else next.add(r.id);
                                      return next;
                                    })
                                  }
                                />
                              )}
                          </td>
                          {showIcons && (
                            <td className="w-6 py-1.5">
                              <IconCell
                                icon={r.effective_icon}
                                source={r.icon_source}
                              />
                            </td>
                          )}
                          <td className="py-1.5 pl-5 font-mono text-xs font-medium">
                            {r.auto_generated ||
                            isPoolManagedRecord(r) ||
                            !canWriteRecords ? (
                              r.name
                            ) : (
                              <button
                                onClick={() => setEditRecord(r)}
                                className="hover:text-primary hover:underline"
                                title="Edit record"
                              >
                                {r.name}
                              </button>
                            )}
                          </td>
                          <td className="py-1.5">
                            <span className="inline-flex items-center gap-1.5">
                              <span
                                className={`inline-flex items-center rounded px-1.5 py-0.5 text-xs font-medium ${RECORD_TYPE_BADGE[r.record_type] ?? RECORD_TYPE_BADGE_FALLBACK}`}
                              >
                                {r.record_type}
                              </span>
                              {(r.record_type === "A" ||
                                r.record_type === "AAAA") &&
                                certStateByRecord.has(r.id) && (
                                  <TLSStatePill
                                    state={certStateByRecord.get(r.id)!}
                                  />
                                )}
                            </span>
                          </td>
                          <td className="py-1.5 font-mono text-xs text-muted-foreground max-w-xs truncate">
                            {r.value}
                          </td>
                          <td className="py-1.5 text-xs text-muted-foreground">
                            {r.ttl ?? "—"}
                          </td>
                          <td className="py-1.5 text-xs text-muted-foreground">
                            {r.priority ?? "—"}
                          </td>
                          <td className="py-1.5 pr-3">
                            {isPoolManagedRecord(r) ? (
                              <div className="flex items-center justify-end gap-1">
                                <span
                                  title={
                                    isSuperadmin
                                      ? "This record is rendered by a DNS pool's health-check pipeline. Manage it from the Pools tab — direct edits are blocked."
                                      : "This record is rendered by a DNS pool's health-check pipeline — direct edits are blocked. A superadmin manages the pool on the Pools tab."
                                  }
                                  className="flex items-center gap-1 rounded border border-violet-300/60 bg-violet-50 px-1.5 py-0.5 text-xs text-violet-700 dark:border-violet-700/40 dark:bg-violet-900/20 dark:text-violet-300"
                                >
                                  <Lock className="h-2.5 w-2.5" />
                                  Pool
                                </span>
                                <button
                                  className="h-6 w-6 flex items-center justify-center rounded text-muted-foreground hover:text-foreground"
                                  onClick={() => setZoneView("pools")}
                                  title={
                                    isSuperadmin
                                      ? "Open the Pools tab, where the health-check pool that renders this record is managed."
                                      : "Open the Pools tab to see the pool that renders this record. A superadmin manages it."
                                  }
                                  aria-label={
                                    isSuperadmin
                                      ? "Manage in Pools tab"
                                      : "View in Pools tab"
                                  }
                                >
                                  <Info className="h-3 w-3" />
                                </button>
                              </div>
                            ) : r.auto_generated ? (
                              <div className="flex items-center justify-end gap-1">
                                {r.tailscale_tenant_id ? (
                                  <span
                                    title="Synthesised by the Tailscale integration. Records are derived from the device list on every sync; manual edits are blocked."
                                    className="flex items-center gap-1 rounded border border-cyan-300/60 bg-cyan-50 px-1.5 py-0.5 text-xs text-cyan-700 dark:border-cyan-700/40 dark:bg-cyan-900/20 dark:text-cyan-300"
                                  >
                                    <Lock className="h-2.5 w-2.5" />
                                    Tailscale
                                  </span>
                                ) : (
                                  <span
                                    title={`This record was created automatically by IPAM.${
                                      can("write", "subnet") ||
                                      can("write", "address_set")
                                        ? " Edit the IP address in IPAM to change it."
                                        : ""
                                    }`}
                                    className="flex items-center gap-1 rounded border border-amber-300/60 bg-amber-50 px-1.5 py-0.5 text-xs text-amber-700 dark:border-amber-700/40 dark:bg-amber-900/20 dark:text-amber-400"
                                  >
                                    <Lock className="h-2.5 w-2.5" />
                                    IPAM
                                  </span>
                                )}
                                <span
                                  title="Managed externally — changes made here will be overwritten on the next sync."
                                  className="flex h-5 w-5 cursor-help items-center justify-center rounded text-muted-foreground/60 hover:text-muted-foreground"
                                >
                                  <Info className="h-3 w-3" />
                                </span>
                              </div>
                            ) : (
                              <div className="flex items-center justify-end gap-1">
                                <AskAIButton
                                  context={[
                                    `DNS record ${r.name} ${r.record_type} ${r.value}`,
                                    r.ttl != null ? `TTL: ${r.ttl}` : null,
                                    r.priority != null
                                      ? `priority: ${r.priority}`
                                      : null,
                                    `zone: ${zone.name}`,
                                    `record_id: ${r.id}`,
                                  ]
                                    .filter(Boolean)
                                    .join(", ")}
                                  tooltip="Ask AI about this record"
                                  prompt="What does this record point to, and is anything else using the same target?"
                                  iconOnly
                                  className="h-6 px-1 py-0"
                                />
                                <button
                                  className="h-6 w-6 flex items-center justify-center rounded text-muted-foreground hover:text-foreground"
                                  onClick={() => setPropagationRecord(r)}
                                  title="Queries this record at four public resolvers (Cloudflare, Google, Quad9, OpenDNS) from the control plane. The name leaves your network."
                                  aria-label="Check propagation across public resolvers"
                                >
                                  <Radar className="h-3 w-3" />
                                </button>
                                <button
                                  className="h-6 w-6 flex items-center justify-center rounded text-muted-foreground hover:text-foreground disabled:opacity-40"
                                  onClick={() => setEditRecord(r)}
                                  title="Edit record"
                                  aria-label="Edit record"
                                  {...permissionGate(
                                    canWriteRecords,
                                    NEEDS_DNS_WRITE,
                                  )}
                                >
                                  <Pencil className="h-3 w-3" />
                                </button>
                                <button
                                  className="h-6 w-6 flex items-center justify-center rounded text-muted-foreground hover:text-destructive disabled:opacity-40"
                                  onClick={() => setConfirmDeleteRecord(r)}
                                  title="Delete record"
                                  aria-label="Delete record"
                                  {...permissionGate(
                                    canDeleteRecords,
                                    NEEDS_DNS_DELETE,
                                  )}
                                >
                                  <Trash2 className="h-3 w-3" />
                                </button>
                              </div>
                            )}
                          </td>
                        </tr>
                      </ContextMenuTrigger>
                      <ContextMenuContent>
                        <ContextMenuLabel>
                          {r.name} {r.record_type}
                        </ContextMenuLabel>
                        <ContextMenuSeparator />
                        <ContextMenuItem
                          onSelect={() => void copyOrAlert(r.name)}
                        >
                          Copy Name
                        </ContextMenuItem>
                        <ContextMenuItem
                          onSelect={() => void copyOrAlert(r.value)}
                        >
                          Copy Value
                        </ContextMenuItem>
                        {isPoolManagedRecord(r) ? (
                          <>
                            <ContextMenuSeparator />
                            <ContextMenuItem
                              disabled
                              title="This record is rendered by a DNS pool's health-check pipeline, so it cannot be edited or deleted here. A superadmin manages the pool on the Pools tab."
                            >
                              Managed by a DNS pool — read-only
                            </ContextMenuItem>
                          </>
                        ) : r.auto_generated ? (
                          <>
                            <ContextMenuSeparator />
                            <ContextMenuItem disabled>
                              Managed by IPAM — read-only
                            </ContextMenuItem>
                          </>
                        ) : (
                          <>
                            <ContextMenuSeparator />
                            <ContextMenuItem
                              onSelect={() => setEditRecord(r)}
                              {...permissionGate(
                                canWriteRecords,
                                NEEDS_DNS_WRITE,
                              )}
                            >
                              Edit…
                            </ContextMenuItem>
                            <ContextMenuItem
                              onSelect={() => setScheduleFor({ record: r })}
                              {...(scheduleBlockedReason(zone)
                                ? {
                                    disabled: true,
                                    title: scheduleBlockedReason(zone),
                                  }
                                : {})}
                              {...permissionGate(
                                canWriteRecords,
                                NEEDS_DNS_WRITE,
                              )}
                            >
                              Schedule change…
                            </ContextMenuItem>
                            <ContextMenuItem
                              destructive
                              onSelect={() => setConfirmDeleteRecord(r)}
                              {...permissionGate(
                                canDeleteRecords,
                                NEEDS_DNS_DELETE,
                              )}
                            >
                              Delete…
                            </ContextMenuItem>
                          </>
                        )}
                      </ContextMenuContent>
                    </ContextMenu>
                  ))}
                </tbody>
              </table>
            </div>
          )}
          <div className="px-5 py-2">
            <Pager
              page={recordPage}
              total={recordsTotal}
              answered={recordsPage !== undefined && !isFetching}
              pageSize={recordPageSize}
              onChange={setRecordPage}
            />
          </div>
        </div>
      )}

      {(!hasZoneTabs || zoneView === "scheduled") && (
        <div className={hasZoneTabs ? "flex-1 overflow-auto p-5" : undefined}>
          <ScheduledChangesPanel
            groupId={group.id}
            zoneId={zone.id}
            canWrite={canWriteRecords}
            blockedReason={scheduleBlockedReason(zone)}
            onSchedule={() => setScheduleFor({ record: null })}
          />
        </div>
      )}
      {scheduleFor && (
        <ScheduleChangeModal
          groupId={group.id}
          zoneId={zone.id}
          record={scheduleFor.record}
          onClose={() => setScheduleFor(null)}
        />
      )}
      {showAddRecord && (
        <RecordModal
          groupId={group.id}
          zoneId={zone.id}
          zoneName={zone.name}
          onClose={() => setShowAddRecord(false)}
        />
      )}
      {editRecord && (
        <RecordModal
          groupId={group.id}
          zoneId={zone.id}
          zoneName={zone.name}
          record={editRecord}
          onClose={() => setEditRecord(null)}
        />
      )}
      {propagationRecord && (
        <PropagationCheckModal
          fqdn={propagationRecord.fqdn}
          recordType={propagationRecord.record_type}
          onClose={() => setPropagationRecord(null)}
        />
      )}
      {confirmDeleteRecord && (
        <RecordDeleteModal
          label={
            <span className="font-mono">
              {confirmDeleteRecord.name} {confirmDeleteRecord.record_type}
            </span>
          }
          isSuperadmin={isSuperadmin}
          mutation={deleteRecord}
          onDelete={(permanent) =>
            deleteRecord.mutate(
              { rec: confirmDeleteRecord, permanent },
              { onSuccess: () => setConfirmDeleteRecord(null) },
            )
          }
          onClose={() => {
            deleteRecord.reset();
            setConfirmDeleteRecord(null);
          }}
        />
      )}
      {confirmBulkDelete && (
        <DeleteChoiceModal
          title={`Delete ${countNoun(selectedRecords.size, "record")}`}
          intro={
            <>
              Delete the{" "}
              <span className="font-medium">{selectedRecords.size}</span>{" "}
              selected {selectedRecords.size === 1 ? "record" : "records"}?
              Moved to Trash, a superadmin can restore them from Administration
              → Trash. IPAM-managed records are excluded automatically.
            </>
          }
          softHeading="Move to Trash (reversible)"
          softBody={
            selectedRecords.size > BULK_DELETE_CHUNK
              ? `The records are split into ${Math.ceil(selectedRecords.size / BULK_DELETE_CHUNK)} batches. A superadmin can restore each batch separately from Administration → Trash.`
              : "A superadmin can restore them together from Administration → Trash."
          }
          softButtonLabel="Move to Trash"
          permanentBody="The records are removed immediately and retracted from the DNS server. There's no undo."
          allowPermanent={isSuperadmin}
          isSoftPending={
            bulkDeleteRecords.isPending &&
            !bulkDeleteRecords.variables?.permanent
          }
          isPermanentPending={
            bulkDeleteRecords.isPending &&
            !!bulkDeleteRecords.variables?.permanent
          }
          error={
            bulkDeleteRecords.isError
              ? formatApiError(bulkDeleteRecords.error, "Delete failed")
              : null
          }
          onSoft={() =>
            bulkDeleteRecords.mutate({
              ids: Array.from(selectedRecords),
              permanent: false,
            })
          }
          onPermanent={() =>
            bulkDeleteRecords.mutate({
              ids: Array.from(selectedRecords),
              permanent: true,
            })
          }
          onClose={() => {
            bulkDeleteRecords.reset();
            setConfirmBulkDelete(false);
          }}
        />
      )}
      {showMoveZone && (
        <MoveZoneModal
          zone={zone}
          onClose={() => setShowMoveZone(false)}
          onMoved={(targetGroupId) => {
            setShowMoveZone(false);
            // Both groups' zone lists changed, and the page's selection holds
            // the old group — so select the zone under the new one rather
            // than leaving the page on a 404. Router state, not `?group=`:
            // the page reads the address once, on open, but follows this
            // link every time (#6437).
            qc.invalidateQueries({ queryKey: ["dns-zones"] });
            qc.invalidateQueries({ queryKey: ["dns-groups"] });
            navigate("/dns", {
              replace: true,
              state: { selectGroup: targetGroupId, selectZone: zone.id },
            });
          }}
        />
      )}
      {showEditZone && (
        <ZoneModal
          groupId={group.id}
          views={views}
          zone={zone}
          onClose={() => setShowEditZone(false)}
        />
      )}
      {showAddSubzone && (
        <ZoneModal
          groupId={group.id}
          views={views}
          // Pre-fill with the parent suffix so the operator just types
          // the leading label at the cursor: "sub" + ".example.com".
          initialName={"." + zone.name.replace(/\.$/, "")}
          initialViewId={zone.view_id}
          onClose={() => setShowAddSubzone(false)}
        />
      )}
      {showUpdateAcl && (
        <DynamicUpdateAclModal
          groupId={group.id}
          zoneId={zone.id}
          zoneName={zone.name}
          onClose={() => setShowUpdateAcl(false)}
        />
      )}
      {showDelegate && (
        <DelegationModal
          groupId={group.id}
          zoneId={zone.id}
          zoneName={zone.name}
          onClose={() => setShowDelegate(false)}
        />
      )}
      {showImport && (
        <ImportZoneModal
          groupId={group.id}
          zone={zone}
          onClose={() => setShowImport(false)}
        />
      )}
      {showSheetImport && (
        <ZoneSpreadsheetImportModal
          groupId={group.id}
          zone={zone}
          onClose={() => setShowSheetImport(false)}
        />
      )}
      {showApplyTemplate && (
        <ApplyTemplateModal
          groupId={group.id}
          zone={zone}
          onClose={() => setShowApplyTemplate(false)}
        />
      )}
      {confirmDelete && (
        <DeleteZoneDialog
          zoneName={zone.name}
          onConfirm={() => deleteZone.mutate()}
          onClose={() => {
            setConfirmDelete(false);
            setDeleteNotice(null);
            deleteZone.reset();
          }}
          isPending={deleteZone.isPending}
          error={deleteZone.isError ? formatApiError(deleteZone.error) : null}
          notice={deleteNotice}
        />
      )}
      {syncResult && (
        <SyncResultModal
          zoneName={zone.name}
          result={syncResult}
          drivers={group.server_drivers ?? []}
          onClose={() => setSyncResult(null)}
        />
      )}
    </div>
  );
}

// ── Sync-with-server result modal ─────────────────────────────────────────────
//
// Surfaces the per-run summary from POST /dns/groups/{id}/zones/{id}/sync-with-server
// — counts for both directions (pulled from server → DB, pushed from DB → server)
// plus per-record lists and any push errors that came back.

type SyncRecord = {
  name: string;
  fqdn: string;
  record_type: string;
  value: string;
  ttl: number | null;
};

type RepairedRecord = {
  action: "repaired" | "removed";
  name: string;
  record_type: string;
  value: string;
  old_name: string;
  old_value: string;
};

type SyncResultPayload =
  | {
      ok: true;
      // pull direction
      server_records: number;
      existing_in_db: number;
      imported: number;
      skipped_unsupported: number;
      imported_records: SyncRecord[];
      // Rows an earlier version stored damaged (#6168).
      repaired_records?: RepairedRecord[];
      // push direction
      push_candidates: number;
      push_skipped_matching?: number;
      pushed: number;
      pushed_records: SyncRecord[];
      push_errors: string[];
      notes?: string[];
      queued_for_agent?: boolean;
    }
  | { ok: false; error: string };

/** Things a sync found that are worth a look and are not errors (#7309). */
function SyncNotes({ notes, total }: { notes: string[]; total?: number }) {
  return (
    <div className="mt-2 rounded-md border border-amber-500/40 bg-amber-500/10 p-3 text-xs text-amber-700 dark:text-amber-300">
      <div className="mb-1 font-medium">Notes ({total ?? notes.length})</div>
      <ul className="list-disc space-y-0.5 pl-4">
        {notes.map((n, i) => (
          <li key={i} className="font-mono break-all">
            {n}
          </li>
        ))}
      </ul>
      {total !== undefined && total > notes.length && (
        <p className="mt-1">{total - notes.length} more are not listed.</p>
      )}
    </div>
  );
}

export function SyncResultModal({
  zoneName,
  result,
  drivers,
  onClose,
}: {
  zoneName: string;
  result: SyncResultPayload;
  drivers: string[];
  onClose: () => void;
}) {
  if (!result.ok) {
    return (
      <Modal title="Sync with server — failed" onClose={onClose}>
        <div className="space-y-3">
          <div
            role="alert"
            className="rounded-md border border-destructive/30 bg-destructive/10 p-3 text-xs text-destructive"
          >
            {result.error}
          </div>
          <p className="text-xs text-muted-foreground">
            Common causes: zone transfers not allowed from this host, dynamic
            updates not permitted, or the primary server unreachable.
            {drivers.includes("windows_dns") &&
              " On Windows DNS, check DNS Manager → zone → Properties → Zone Transfers."}
          </p>
          <div className="flex justify-end pt-1">
            <button
              onClick={onClose}
              className="rounded-md border px-3 py-1.5 text-sm hover:bg-accent"
            >
              Close
            </button>
          </div>
        </div>
      </Modal>
    );
  }

  const {
    server_records,
    existing_in_db,
    imported,
    skipped_unsupported,
    imported_records,
    repaired_records = [],
    push_skipped_matching,
    pushed,
    pushed_records,
    push_errors,
    notes = [],
    queued_for_agent,
  } = result;
  const somethingHappened =
    imported > 0 ||
    pushed > 0 ||
    push_errors.length > 0 ||
    repaired_records.length > 0;
  const wide =
    imported_records.length > 0 ||
    pushed_records.length > 0 ||
    repaired_records.length > 0;

  return (
    <Modal
      title={`Sync with server — ${zoneName.replace(/\.$/, "")}`}
      onClose={onClose}
      wide={wide}
    >
      <div className="space-y-4">
        {/* Pull direction */}
        <div>
          <div className="mb-2 text-xs font-medium text-muted-foreground">
            ⬇ Server → SpatiumDDI (pull)
          </div>
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-4">
            <Stat label="On server" value={server_records} />
            <Stat label="Already in DB" value={existing_in_db} />
            <Stat
              label="Imported"
              value={imported}
              highlight={imported > 0 ? "good" : undefined}
            />
            <Stat
              label="Skipped"
              value={skipped_unsupported}
              hint="unsupported record type"
            />
          </div>
          {imported > 0 && (
            <RecordTable
              records={imported_records}
              heading="New records added to SpatiumDDI"
            />
          )}
          {repaired_records.length > 0 && (
            <RepairedTable records={repaired_records} />
          )}
        </div>

        {/* Push direction */}
        <div>
          <div className="mb-2 text-xs font-medium text-muted-foreground">
            ⬆ SpatiumDDI → Server (push)
          </div>
          <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
            <Stat
              label={queued_for_agent ? "Queued for delivery" : "Pushed"}
              value={pushed}
              highlight={
                pushed > 0 && push_errors.length === 0 ? "good" : undefined
              }
            />
            <Stat
              label="Errors"
              value={push_errors.length}
              highlight={push_errors.length > 0 ? "bad" : undefined}
            />
            <Stat
              label="Skipped"
              value={push_skipped_matching ?? 0}
              hint="DB already matches server"
            />
          </div>
          {queued_for_agent && pushed > 0 && (
            <p className="mt-2 text-xs text-muted-foreground">
              These records are queued, not yet on the server. They are applied
              in the background (an agent applies them on its next poll; for an
              agentless server the retry sweep does, a batch at a time), so a
              large zone can take a few minutes to converge. Failed writes are
              retried; check the server's record-op queue for errors.
            </p>
          )}
          {pushed > 0 && (
            <RecordTable
              records={pushed_records}
              heading={
                queued_for_agent
                  ? "Records queued — delivered to the server in the background"
                  : "Records applied to the server"
              }
            />
          )}
          {push_errors.length > 0 && (
            <div
              role="alert"
              className="mt-2 rounded-md border border-destructive/30 bg-destructive/10 p-3"
            >
              <div className="mb-1 text-xs font-medium text-destructive">
                Push errors ({push_errors.length})
              </div>
              <ul className="list-disc space-y-0.5 pl-4 text-xs text-destructive">
                {push_errors.map((e, i) => (
                  <li key={i} className="font-mono break-all">
                    {e}
                  </li>
                ))}
              </ul>
            </div>
          )}
          {notes.length > 0 && <SyncNotes notes={notes} />}
        </div>

        {!somethingHappened && (
          <p className="text-xs text-muted-foreground">
            Already in sync — the DB and the authoritative server hold the same
            records.
          </p>
        )}

        <div className="flex justify-end pt-1">
          <button
            onClick={onClose}
            className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90"
          >
            Done
          </button>
        </div>
      </div>
    </Modal>
  );
}

function RepairedTable({ records }: { records: RepairedRecord[] }) {
  return (
    <div className="mt-2 rounded-md border">
      <div className="border-b px-3 py-2 text-xs font-medium text-muted-foreground">
        Records an earlier version stored damaged ({records.length})
      </div>
      <div className="max-h-60 overflow-auto">
        <table className="w-full text-xs">
          <thead className="bg-muted/40">
            <tr className="text-left">
              <th className="px-3 py-1.5 font-medium">Name</th>
              <th className="px-3 py-1.5 font-medium">Type</th>
              <th className="px-3 py-1.5 font-medium">Stored value</th>
              <th className="px-3 py-1.5 font-medium">Result</th>
            </tr>
          </thead>
          <tbody className={zebraBodyCls}>
            {records.map((r, i) => (
              <tr key={i} className="border-t align-top">
                <td className="px-3 py-1 font-mono">{r.name}</td>
                <td className="px-3 py-1">{r.record_type}</td>
                <td className="px-3 py-1 font-mono break-all">{r.old_value}</td>
                <td className="px-3 py-1">
                  {r.action === "repaired" ? (
                    <>
                      Corrected from the server:{" "}
                      <span className="font-mono break-all">{r.value}</span>
                    </>
                  ) : (
                    "Removed, the right record is already there"
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function RecordTable({
  records,
  heading,
}: {
  records: SyncRecord[];
  heading: string;
}) {
  return (
    <div className="mt-2 rounded-md border">
      <div className="border-b px-3 py-2 text-xs font-medium text-muted-foreground">
        {heading}
      </div>
      <div className="max-h-60 overflow-auto">
        <table className="w-full text-xs">
          <thead className="bg-muted/40">
            <tr className="text-left">
              <th className="px-3 py-1.5 font-medium">Name</th>
              <th className="px-3 py-1.5 font-medium">Type</th>
              <th className="px-3 py-1.5 font-medium">Value</th>
              <th className="px-3 py-1.5 font-medium">TTL</th>
            </tr>
          </thead>
          <tbody className={zebraBodyCls}>
            {records.map((r, i) => (
              <tr key={i} className="border-t">
                <td className="px-3 py-1 font-mono">{r.name}</td>
                <td className="px-3 py-1">
                  <span className="inline-flex items-center rounded bg-muted px-1.5 py-0.5 text-[10px] font-medium">
                    {r.record_type}
                  </span>
                </td>
                <td className="px-3 py-1 font-mono break-all">{r.value}</td>
                <td className="px-3 py-1 text-muted-foreground">
                  {r.ttl ?? "—"}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function Stat({
  label,
  value,
  highlight,
  hint,
}: {
  label: string;
  value: number;
  highlight?: "good" | "bad";
  hint?: string;
}) {
  return (
    <div
      className={cn(
        "rounded-md border p-3",
        highlight === "good" &&
          "border-emerald-500/30 bg-emerald-500/5 dark:bg-emerald-500/10",
        highlight === "bad" &&
          "border-destructive/30 bg-destructive/5 dark:bg-destructive/10",
      )}
    >
      <div className="text-xs text-muted-foreground">{label}</div>
      <div className="text-xl font-semibold tabular-nums">{value}</div>
      {hint && (
        <div className="mt-0.5 text-[10px] text-muted-foreground/70">
          {hint}
        </div>
      )}
    </div>
  );
}

const SERVED_BADGE_CLS =
  "inline-flex items-center rounded border border-sky-300/60 bg-sky-50 px-1.5 py-0.5 text-[10px] font-medium text-sky-700 dark:border-sky-700/40 dark:bg-sky-900/20 dark:text-sky-300";

/** The SOA and apex NS a zone serves from its settings (#3518). Rows only:
 * no checkbox, no edit link, no row actions, so nothing can select or write
 * them. The way to change them is Edit Zone (SOA, Primary NS) or an NS
 * record. */
function ServedApexRows({
  apex,
  viewName,
  zoneName,
  onEditZone,
  editDisabledReason,
  iconCol = false,
  serving,
}: {
  serving?: ZoneServing;
  apex: Pick<
    ServedApex,
    | "soa"
    | "ns"
    | "source"
    | "placeholder_glue_loopback"
    | "placeholder_reason"
    | "unaddressed_primary_ns"
    | "unaddressed_ns"
  >;
  viewName?: string;
  zoneName: string;
  onEditZone: () => void;
  editDisabledReason: string | undefined;
  /** The record list shows its icon column (#5022): keep the apex rows aligned. */
  iconCol?: boolean;
}) {
  const editButton = (
    <button
      type="button"
      onClick={onEditZone}
      disabled={!!editDisabledReason}
      title={editDisabledReason ?? "Change this in Edit Zone"}
      className="rounded border px-1.5 py-0.5 text-xs hover:bg-accent disabled:cursor-not-allowed disabled:opacity-50"
    >
      Edit Zone
    </button>
  );
  const badge = (
    <span
      className={SERVED_BADGE_CLS}
      title={`Served by the zone's settings, not a stored record, so ${zoneName} has no row to edit`}
    >
      from zone settings
    </span>
  );
  const typeBadge = (t: string) => (
    <span
      className={`inline-flex items-center rounded px-1.5 py-0.5 text-xs font-medium ${RECORD_TYPE_BADGE[t] ?? RECORD_TYPE_BADGE_FALLBACK}`}
    >
      {t}
    </span>
  );
  const showNs = apex.source !== "declared";
  // The placeholder is ``ns1.<zone>`` (glued to loopback unless the zone
  // holds its own address for ns1), or ``invalid.`` for a zone whose name is
  // not a host name, which never resolves.
  const { warning, unaddressed } = servedApexWords(apex, zoneName, serving);
  // A declared apex draws no NS rows of ours, so its warning gets its own row.
  const declaredWarning =
    apex.source === "declared"
      ? [warning, unaddressed].filter((w): w is string => !!w)
      : [];
  const nameCell = (
    <td className="py-1.5 pl-5 font-mono text-xs font-medium">
      <span className="inline-flex items-center gap-1.5">
        @
        {viewName && (
          <span
            className="rounded border px-1 py-0.5 font-sans text-[10px] text-muted-foreground"
            title={`Served in view ${viewName}; the zone's views serve different apexes`}
            data-testid="served-apex-view"
          >
            view {viewName}
          </span>
        )}
      </span>
    </td>
  );
  return (
    <>
      <tr
        className="border-b bg-muted/20"
        data-testid="served-apex-soa"
        aria-label="SOA served from zone settings"
      >
        <td className="w-8 py-1.5 pl-3" />
        {iconCol && <td className="w-6" />}
        {nameCell}
        <td className="py-1.5">
          <span className="inline-flex items-center gap-1.5">
            {typeBadge("SOA")}
          </span>
        </td>
        <td className="py-1.5 font-mono text-xs text-muted-foreground max-w-xs truncate">
          {apex.soa.mname} {apex.soa.rname}
        </td>
        <td className="py-1.5 text-xs text-muted-foreground">—</td>
        <td className="py-1.5 text-xs text-muted-foreground">—</td>
        <td className="py-1.5 pr-3">
          <div className="flex items-center justify-end gap-1.5">
            {badge}
            {editButton}
          </div>
        </td>
      </tr>
      {declaredWarning.length > 0 && (
        <tr
          className="border-b bg-muted/20"
          data-testid="served-apex-declared-warning"
        >
          <td className="w-8 py-1.5 pl-3" />
          {iconCol && <td className="w-6" />}
          <td colSpan={iconCol ? 7 : 6} className="py-1.5 pr-3">
            {declaredWarning.map((w) => (
              <div
                key={w}
                role="alert"
                className="text-xs text-amber-700 dark:text-amber-400"
                data-testid="served-apex-warning"
              >
                {w}
              </div>
            ))}
          </td>
        </tr>
      )}
      {showNs &&
        apex.ns.map((ns) => (
          <tr
            key={ns}
            className="border-b bg-muted/20"
            data-testid="served-apex-ns"
            aria-label="NS served from zone settings"
          >
            <td className="w-8 py-1.5 pl-3" />
            {iconCol && <td className="w-6" />}
            {nameCell}
            <td className="py-1.5">
              <span className="inline-flex items-center gap-1.5">
                {typeBadge("NS")}
              </span>
            </td>
            <td className="py-1.5 font-mono text-xs text-muted-foreground max-w-xs">
              <div className="truncate">{ns}</div>
              {warning && (
                <div
                  role="alert"
                  className="mt-1 whitespace-normal font-sans text-amber-700 dark:text-amber-400"
                  data-testid="served-apex-warning"
                >
                  {warning}
                </div>
              )}
            </td>
            <td className="py-1.5 text-xs text-muted-foreground">—</td>
            <td className="py-1.5 text-xs text-muted-foreground">—</td>
            <td className="py-1.5 pr-3">
              <div className="flex items-center justify-end gap-1.5">
                {badge}
                {editButton}
              </div>
            </td>
          </tr>
        ))}
    </>
  );
}

// ── Servers Tab ────────────────────────────────────────────────────────────────

export function ServersTab({ group }: { group: DNSServerGroup }) {
  const qc = useQueryClient();
  const navigate = useNavigate();
  const { isSuperadmin } = useDnsGrants();
  const serverGate = permissionGate(isSuperadmin, NEEDS_SUPERADMIN);
  const [showAdd, setShowAdd] = useState(false);
  const [editServer, setEditServer] = useState<DNSServer | null>(null);
  const [detailServer, setDetailServer] = useState<DNSServer | null>(null);
  const [confirmDeleteServer, setConfirmDeleteServer] =
    useState<DNSServer | null>(null);
  // Issue #182 — per-row Pause/Resume affordance. The Pause click
  // opens a small modal that captures an optional reason; Resume
  // fires immediately. ``pauseInFlightFor`` tracks which row is
  // mid-mutation so we don't disable every Pause/Resume button at
  // once when one of them is busy.
  const [pausePrompt, setPausePrompt] = useState<DNSServer | null>(null);
  const pauseInFlightFor = useRef<string | null>(null);
  const pauseMut = useMutation({
    mutationFn: ({ id, reason }: { id: string; reason: string }) =>
      dnsApi.pauseServer(group.id, id, reason),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["dns-servers"] }),
    onSettled: () => {
      pauseInFlightFor.current = null;
    },
  });
  const resumeMut = useMutation({
    mutationFn: (id: string) => dnsApi.resumeServer(group.id, id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["dns-servers"] }),
    onSettled: () => {
      pauseInFlightFor.current = null;
    },
  });

  const {
    data: servers = [],
    isFetching,
    error: serversError,
  } = useQuery({
    queryKey: ["dns-servers", group.id],
    queryFn: () => dnsApi.listServers(group.id),
    // Refetch frequently so the health dot stays fresh as the Celery
    // Beat-scheduled dns-health-sweep task updates server rows. While a
    // delete is being worked off (#4173) poll quickly so "Removing…" clears.
    refetchInterval: (query) =>
      query.state.data?.some((s) => s.removing) ? 3_000 : 30_000,
  });
  // The serials line counts the group's zones, so it waits for that read: a
  // refused or failed one draws no "no zones" (#3385).
  const { data: zones } = useQuery({
    queryKey: ["dns-zones", group.id],
    queryFn: () => dnsApi.listZones(group.id),
  });

  // #5941 — "version differs", from the URL so a summary can link to it.
  const [onlyDiffers, setOnlyDiffers] = useVersionDiffersFilter();
  const shownServers = onlyDiffers ? servers.filter(versionDiffers) : servers;

  const healthCounts = servers.reduce(
    (acc, s) => {
      acc[s.status] = (acc[s.status] ?? 0) + 1;
      return acc;
    },
    {} as Record<string, number>,
  );

  const del = useMutation({
    mutationFn: (s: DNSServer) => dnsApi.deleteServer(group.id, s.id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["dns-servers", group.id] });
      // Logs offers and validates a pick against this list (#4234).
      qc.invalidateQueries({ queryKey: ["logs-agent-sources"] });
      qc.invalidateQueries({ queryKey: ["logs-sources"] });
      setConfirmDeleteServer(null);
    },
  });

  const statusCls: Record<string, string> = {
    active: "bg-emerald-500/15 text-emerald-600",
    unreachable: "bg-red-500/15 text-red-600",
    syncing: "bg-blue-500/15 text-blue-600",
    error: "bg-red-500/15 text-red-600",
    disabled: "bg-muted text-muted-foreground",
  };
  const dotCls: Record<string, string> = {
    active: "bg-emerald-500",
    unreachable: "bg-red-500",
    syncing: "bg-blue-500",
    error: "bg-red-500",
    disabled: "bg-muted-foreground/40",
  };

  return (
    <div>
      {resumeMut.isError && (
        <div
          role="alert"
          className="mb-3 flex items-center justify-between rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-xs text-destructive"
        >
          <span>
            Resume failed: {formatApiError(resumeMut.error, "request failed")}
          </span>
          <button
            type="button"
            onClick={(e) => {
              handOffFocusOnRemove(e.currentTarget);
              resumeMut.reset();
            }}
            className="rounded border px-2 py-0.5 hover:bg-muted"
          >
            Dismiss
          </button>
        </div>
      )}
      {servers.length > 0 && (
        <div className="mb-4 rounded-md border bg-card p-3">
          <div className="flex items-center gap-4 flex-wrap text-xs">
            <span className="font-medium text-muted-foreground uppercase tracking-wider">
              Health
            </span>
            {(["active", "unreachable", "syncing", "error"] as const).map(
              (s) =>
                healthCounts[s] ? (
                  <span key={s} className="flex items-center gap-1.5">
                    <span
                      className={`inline-block h-2 w-2 rounded-full ${dotCls[s]}`}
                    />
                    {healthCounts[s]} {s}
                  </span>
                ) : null,
            )}
            {zones !== undefined && (
              <ZoneSerialsLine zoneCount={zones.length} servers={servers} />
            )}
          </div>
        </div>
      )}
      <div className="flex items-center justify-between mb-4">
        <div>
          <span className="text-xs font-medium text-muted-foreground uppercase tracking-wider">
            DNS Servers
          </span>
          <p className="text-xs text-muted-foreground mt-0.5">
            Servers can also be auto-registered by BIND9 agent containers using
            the <code className="font-mono">DNS_AGENT_KEY</code> env var.
          </p>
        </div>
        <div className="ml-auto mr-3">
          <VersionDiffersToggle
            checked={onlyDiffers}
            onChange={setOnlyDiffers}
          />
        </div>
        <button
          className="flex items-center gap-1 rounded-md border px-2 py-1 text-xs hover:bg-accent disabled:cursor-not-allowed disabled:opacity-50"
          onClick={() => setShowAdd(true)}
          {...serverGate}
        >
          <Plus className="h-3 w-3" /> Add Server
        </button>
      </div>
      {isFetching && servers.length === 0 && (
        <p className="text-sm text-muted-foreground">Loading…</p>
      )}
      {servers.length === 0 && !isFetching && (
        <p className="text-sm text-muted-foreground italic">
          <ListEmpty error={serversError} what="the servers">
            No servers.
            {!serverGate.disabled &&
              " Add one manually or start a DNS agent container."}
          </ListEmpty>
        </p>
      )}
      <div className="space-y-2">
        {onlyDiffers && servers.length > 0 && shownServers.length === 0 && (
          <p className="text-sm italic text-muted-foreground">
            No agent in this group runs another release than the control plane.
          </p>
        )}
        {shownServers.map((s) => (
          <div
            key={s.id}
            className="flex flex-wrap items-center justify-between gap-2 rounded-md border bg-card px-3 py-2.5 group cursor-pointer hover:bg-accent/40"
            onClick={() => setDetailServer(s)}
            title="Click to view details"
          >
            <div className="flex items-center gap-3">
              <Cpu className="h-4 w-4 text-muted-foreground flex-shrink-0" />
              <div>
                <div className="flex items-center gap-2">
                  <span
                    className={`inline-block h-2 w-2 rounded-full ${dotCls[s.status] ?? "bg-muted"}`}
                    title={`status: ${s.status}${s.last_health_check_at ? ` · last check: ${new Date(s.last_health_check_at).toLocaleString()}` : " · never checked"}`}
                  />
                  <button
                    type="button"
                    onClick={() => setDetailServer(s)}
                    aria-label={`View details of ${s.name}`}
                    className="text-sm font-medium hover:underline focus-visible:underline focus:outline-none"
                  >
                    {s.name}
                  </button>
                  {s.removing ? (
                    <span
                      className="inline-flex items-center rounded bg-amber-500/15 px-1.5 py-0.5 text-xs font-medium text-amber-700 dark:text-amber-400"
                      title="Being deleted in the background; its agent is refused and the row disappears when done"
                    >
                      Removing…
                    </span>
                  ) : (
                    <span
                      className={`inline-flex items-center rounded px-1.5 py-0.5 text-xs font-medium ${statusCls[s.status] ?? "bg-muted text-muted-foreground"}`}
                    >
                      {s.status}
                    </span>
                  )}
                  <span className="inline-flex items-center rounded border px-1.5 py-0.5 text-xs">
                    {s.driver}
                  </span>
                  {s.driver === "technitium_api" && <ExperimentalBadge />}
                  {s.maintenance_mode && (
                    <span
                      className="inline-flex items-center rounded bg-amber-500/15 px-1.5 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-400"
                      title={
                        s.maintenance_reason
                          ? `Paused: ${s.maintenance_reason}`
                          : "In operator-set maintenance mode"
                      }
                    >
                      Maintenance
                    </span>
                  )}
                  <ConfigApplyChip server={s} />
                  <SpoolChip server={s} />
                  <DaemonStateChip server={s} />
                  <DuplicateAgentChip server={s} />
                </div>
                <p className="text-xs text-muted-foreground">
                  {s.host}:{s.port}
                  {s.last_seen_ip && (
                    <span
                      className="ml-1.5 font-mono"
                      title="Source IP of the most recent agent heartbeat"
                    >
                      ({s.last_seen_ip})
                    </span>
                  )}
                  {s.roles.length > 0 && ` · ${s.roles.join(", ")}`}
                  {s.last_sync_at &&
                    ` · synced ${new Date(s.last_sync_at).toLocaleDateString()}`}
                  {s.last_health_check_at &&
                    ` · health ${humanTime(s.last_health_check_at)}`}
                </p>
              </div>
            </div>
            <div className="ml-auto flex flex-wrap items-center justify-end gap-1">
              <AgentVersionCell server={s} className="mr-3" />
              <AgentMemoryCell server={s} className="mr-2" />
              {isCloudDriver(s.driver) && (
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    navigate("/admin/dns-import", {
                      state: { cloudServerId: s.id },
                    });
                  }}
                  className="inline-flex items-center gap-1 rounded border border-sky-600/40 bg-sky-500/10 px-1.5 py-1 text-[11px] font-medium text-sky-700 hover:bg-sky-500/20 disabled:opacity-50 dark:text-sky-400"
                  title="Sync existing hosted zones in from the provider"
                  {...serverGate}
                >
                  <Cloud className="h-3 w-3" />
                  Sync
                </button>
              )}
              {s.maintenance_mode ? (
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    pauseInFlightFor.current = s.id;
                    resumeMut.mutate(s.id);
                  }}
                  disabled={
                    (pauseMut.isPending || resumeMut.isPending) &&
                    pauseInFlightFor.current === s.id
                  }
                  className="inline-flex items-center gap-1 rounded border border-emerald-600/40 bg-emerald-500/10 px-1.5 py-1 text-[11px] font-medium text-emerald-700 hover:bg-emerald-500/20 disabled:opacity-50 dark:text-emerald-400"
                  title="Resume — exit maintenance mode"
                  {...serverGate}
                >
                  <Play className="h-3 w-3" />
                  {(pauseMut.isPending || resumeMut.isPending) &&
                  pauseInFlightFor.current === s.id
                    ? "…"
                    : "Resume"}
                </button>
              ) : (
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    setPausePrompt(s);
                  }}
                  className="inline-flex items-center gap-1 rounded border border-amber-600/40 bg-amber-500/10 px-1.5 py-1 text-[11px] font-medium text-amber-700 hover:bg-amber-500/20 disabled:opacity-50 dark:text-amber-400"
                  title="Asks for a reason, then stops config pushes to this server and mutes its stale-heartbeat alert. The service keeps running."
                  {...serverGate}
                >
                  <Pause className="h-3 w-3" />
                  Pause
                </button>
              )}
              <button
                className="h-7 w-7 flex items-center justify-center rounded text-muted-foreground hover:text-foreground disabled:opacity-40"
                onClick={(e) => {
                  e.stopPropagation();
                  setEditServer(s);
                }}
                title="Edit server"
                aria-label="Edit server"
                {...serverGate}
              >
                <Pencil className="h-3.5 w-3.5" />
              </button>
              <button
                className="h-7 w-7 flex items-center justify-center rounded text-muted-foreground hover:text-destructive disabled:opacity-40"
                onClick={(e) => {
                  e.stopPropagation();
                  setConfirmDeleteServer(s);
                }}
                title="Delete server"
                aria-label="Delete server"
                {...serverGate}
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </div>
          </div>
        ))}
      </div>
      {showAdd && (
        <ServerModal groupId={group.id} onClose={() => setShowAdd(false)} />
      )}
      {editServer && (
        <ServerModal
          groupId={group.id}
          server={editServer}
          onClose={() => setEditServer(null)}
        />
      )}
      {detailServer && (
        <ServerDetailModal
          server={detailServer}
          onClose={() => setDetailServer(null)}
        />
      )}
      {pausePrompt && (
        <PauseServerModal
          serverName={pausePrompt.name}
          serverKind="DNS"
          isPending={pauseMut.isPending}
          error={pauseMut.isError ? formatApiError(pauseMut.error) : null}
          onConfirm={(reason) => {
            pauseInFlightFor.current = pausePrompt.id;
            pauseMut.mutate(
              { id: pausePrompt.id, reason },
              { onSuccess: () => setPausePrompt(null) },
            );
          }}
          onCancel={() => {
            setPausePrompt(null);
            pauseMut.reset();
          }}
        />
      )}
      {confirmDeleteServer && (
        <ConfirmDestroyModal
          title="Delete DNS Server"
          description={
            <>
              {`Remove "${confirmDeleteServer.name}" (${confirmDeleteServer.host}:${confirmDeleteServer.port}) from this group? Its query log and RPZ history is kept; the rest is removed in the background.`}
              {/* #7379 — as the DHCP delete says it. */}
              {servers.length === 1 && !!zones?.length && (
                <span className="mt-1 block text-amber-700 dark:text-amber-400">
                  It is the only server in this group: with none left, no server
                  managed by SpatiumDDI is given the group&rsquo;s zones.
                </span>
              )}
              <ServerDeleteAgentNote />
            </>
          }
          checkLabel="I understand this deletes the server row, and a running agent will register it again."
          onConfirm={() => del.mutate(confirmDeleteServer)}
          onClose={() => {
            setConfirmDeleteServer(null);
            del.reset();
          }}
          isPending={del.isPending}
          // A refused delete (404 when the server is already gone, or a
          // future 409 guard) leaves this confirm open; say why in it (#4744).
          error={
            del.isError
              ? formatApiError(del.error, "Failed to delete the DNS server")
              : null
          }
        />
      )}
    </div>
  );
}

function SyncStat({
  label,
  value,
  accent,
}: {
  label: string;
  value: number | string;
  accent?: "good" | "bad";
}) {
  const color =
    accent === "good"
      ? "text-emerald-600 dark:text-emerald-400"
      : accent === "bad"
        ? "text-destructive"
        : "text-foreground";
  return (
    <div className="rounded-md border bg-card px-2.5 py-1.5">
      <div className="text-[10px] uppercase tracking-wider text-muted-foreground">
        {label}
      </div>
      <div className={`text-lg font-semibold tabular-nums ${color}`}>
        {value}
      </div>
    </div>
  );
}

// ── Views Tab ─────────────────────────────────────────────────────────────────

/**
 * Views tab (#876) — full CRUD.
 *
 * View storage, per-view zone rendering and per-view RPZ all shipped with
 * #24, but the only way to define a view was the REST API, which meant
 * split-horizon DNS and per-subnet blocklist scoping were both
 * unreachable from the product. This tab is that missing surface.
 *
 * `match_clients` is the whole point: it is the address-match-list BIND
 * tests a query's source address against, so "the adult lists on the
 * guest VLAN only" is a view whose match_clients is the guest CIDRs plus
 * a blocklist scoped to that view.
 */
export function ViewsTab({ group }: { group: DNSServerGroup }) {
  const qc = useQueryClient();
  const { can } = useDnsGrants();
  const [editing, setEditing] = useState<DNSView | null>(null);
  const [creating, setCreating] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState<DNSView | null>(null);
  // #4180 — the read-only detail modal a row click / Enter opens.
  const [detailId, setDetailId] = useState<string | null>(null);

  const { data: viewsData, error: viewsError } = useQuery({
    queryKey: ["dns-views", group.id],
    queryFn: () => dnsApi.listViews(group.id),
  });
  const views = viewsData ?? [];
  const { data: servers = [] } = useQuery({
    queryKey: ["dns-servers", group.id],
    queryFn: () => dnsApi.listServers(group.id),
  });
  const { data: blocklists = [] } = useQuery({
    queryKey: ["dns-blocklists"],
    queryFn: () => dnsBlocklistApi.list(),
  });
  const { data: groupZones = [] } = useQuery({
    queryKey: ["dns-zones", group.id],
    queryFn: () => dnsApi.listZones(group.id),
  });
  const detailView = views.find((v) => v.id === detailId) ?? null;

  // Per-view RPZ is rendered by the BIND9 driver only — render_rpz_zone is
  // a no-op on Windows / PowerDNS / cloud, and Technitium blocks natively
  // with no per-view concept. Saying so here beats an operator scoping a
  // list to a view and waiting for filtering that will never arrive.
  const hasBind = servers.some((s) => s.driver === "bind9");
  // #4565: only BIND9 serves views, and the API refuses a new one elsewhere.
  // Views such a group already holds stay listed so they can be removed.
  const viewsUnsupported = viewsUnsupportedReason(servers.map((s) => s.driver));

  const delMut = useMutation({
    // The modal lists the blocking lists scoped to the view, so confirming
    // it is the acknowledgement the API asks for (#2275).
    mutationFn: ({ id, refuse }: { id: string; refuse: boolean }) =>
      dnsApi.deleteView(group.id, id, {
        acknowledgeBlocklistDetach: blocklists.some((b) =>
          b.applied_view_ids?.includes(id),
        ),
        acknowledgeRefusedClients: refuse,
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["dns-views", group.id] });
      qc.invalidateQueries({ queryKey: ["dns-blocklists"] });
      setConfirmDelete(null);
    },
    // A refusal stays in the open confirm (announced there).
  });
  // #7378 — the delete that would leave clients no view answers: the open
  // confirm says so, and its button then acknowledges it.
  const delRefuses = acknowledgeAsk(delMut.error, VIEW_CLIENTS_REFUSED);

  return (
    <div>
      <div className="flex items-center justify-between mb-3">
        <span className="text-xs font-medium text-muted-foreground uppercase tracking-wider">
          Views
        </span>
        <button
          className="flex items-center gap-1 rounded-md border px-2 py-1 text-xs hover:bg-accent disabled:cursor-not-allowed disabled:opacity-50"
          onClick={() => {
            setCreating(true);
          }}
          {...disabledBecause(viewsUnsupported != null, viewsUnsupported ?? "")}
          {...permissionGate(can("write", "dns_group"), NEEDS_GROUP_WRITE)}
        >
          <Plus className="h-3 w-3" /> New View
        </button>
      </div>

      {hasBind && (
        <DnsMemoryBanner
          groupId={group.id}
          refreshKey={JSON.stringify([
            views.map((v) => v.id),
            blocklists.map((b) => [
              b.id,
              b.applied_group_ids,
              b.applied_view_ids,
            ]),
          ])}
        />
      )}

      {viewsUnsupported != null && (
        <div
          role="note"
          className="mb-3 rounded-md border border-amber-500/40 bg-amber-500/5 p-2 text-xs text-amber-700 dark:text-amber-400"
        >
          <strong>This group cannot serve views.</strong> {viewsUnsupported}
          {views.length > 0 &&
            ` The views below were stored before this was refused: a zone that is the same in every view is served to every client, a zone that differs between views serves only the records identical in every view. ${
              can("delete", "dns_group")
                ? "Remove them."
                : "A user with delete permission on DNS server groups can remove them."
            }`}
        </div>
      )}

      {/* A refused or failed read says so, and one not answered yet says
          nothing: neither is "No views defined." (#3426). */}
      {views.length === 0 && viewsError != null && (
        <p className="text-sm">
          <ListReadError error={viewsError} what="this group's views" />
        </p>
      )}
      {views.length === 0 && viewsData !== undefined && viewsError == null ? (
        <div className="rounded-md border border-dashed p-4 text-sm text-muted-foreground">
          <p className="font-medium text-foreground">No views defined.</p>
          <p className="mt-1">
            A view serves different answers to different clients, matched on the
            query's source address. Use one to run split-horizon DNS, or to
            apply a blocking list to just one VLAN. Rebinding protection is a
            per-view setting, so a group with no views has none: create a view
            to turn it on.
          </p>
          <p className="mt-1">
            Note that once any view exists, <em>every</em> zone in this group is
            served from inside a view — zones with no view of their own are
            rendered into all of them, until a record of the zone is scoped to a
            view: the zone, with its unscoped records, is then limited to the
            views its records name.
          </p>
        </div>
      ) : views.length === 0 ? null : (
        <div className="space-y-2">
          {views.map((v) => {
            const scoped = blocklists.filter((b) =>
              b.applied_view_ids?.includes(v.id),
            );
            return (
              <div
                key={v.id}
                role="button"
                tabIndex={0}
                aria-label={`View details of ${v.name}`}
                onClick={() => setDetailId(v.id)}
                onKeyDown={(e) => {
                  // Only the row itself: Enter on an inner button is its own.
                  if (e.target === e.currentTarget && e.key === "Enter") {
                    e.preventDefault();
                    setDetailId(v.id);
                  }
                }}
                className="cursor-pointer rounded-md border bg-card px-3 py-2.5 hover:bg-accent/30 focus:outline-none focus-visible:ring-2 focus-visible:ring-ring"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <span className="text-sm font-medium font-mono">
                      {v.name}
                    </span>
                    <span className="ml-2 text-xs text-muted-foreground">
                      order {v.order}
                    </span>
                    {!v.recursion && (
                      <span className="ml-2 rounded bg-muted px-1.5 py-0.5 text-[10px] font-medium">
                        no recursion
                      </span>
                    )}
                  </div>
                  <div className="flex shrink-0 items-center gap-1">
                    <button
                      className="h-7 w-7 flex items-center justify-center rounded text-muted-foreground hover:text-foreground disabled:opacity-40"
                      title="Edit view"
                      aria-label="Edit view"
                      onClick={(e) => {
                        e.stopPropagation();
                        setEditing(v);
                      }}
                      {...permissionGate(
                        can("write", "dns_group"),
                        NEEDS_GROUP_WRITE,
                      )}
                    >
                      <Pencil className="h-3.5 w-3.5" />
                    </button>
                    <button
                      className="h-7 w-7 flex items-center justify-center rounded text-muted-foreground hover:text-destructive disabled:opacity-40"
                      title="Delete view"
                      aria-label="Delete view"
                      onClick={(e) => {
                        e.stopPropagation();
                        setConfirmDelete(v);
                      }}
                      {...permissionGate(
                        can("delete", "dns_group"),
                        NEEDS_GROUP_DELETE,
                      )}
                    >
                      <Trash2 className="h-3.5 w-3.5" />
                    </button>
                  </div>
                </div>
                {v.description && (
                  <p className="text-xs text-muted-foreground mt-0.5">
                    {v.description}
                  </p>
                )}
                <div className="mt-1.5 flex flex-wrap items-center gap-1">
                  <span className="text-[10px] uppercase tracking-wider text-muted-foreground/70">
                    clients
                  </span>
                  {v.match_clients.map((c) => (
                    <span
                      key={c}
                      className="inline-flex items-center rounded bg-muted px-1.5 py-0.5 text-xs font-mono"
                    >
                      {c}
                    </span>
                  ))}
                </div>
                {scoped.length > 0 && (
                  <div className="mt-1.5 flex flex-wrap items-center gap-1">
                    <span className="text-[10px] uppercase tracking-wider text-muted-foreground/70">
                      blocking
                    </span>
                    {scoped.map((b) => (
                      <span
                        key={b.id}
                        className="inline-flex items-center rounded bg-rose-500/10 px-1.5 py-0.5 text-xs text-rose-600 dark:text-rose-400"
                        title={countNoun(b.entry_count, "entry", "entries")}
                      >
                        {b.name}
                      </span>
                    ))}
                  </div>
                )}
              </div>
            );
          })}
        </div>
      )}

      {detailView && !editing && !confirmDelete && (
        <ViewDetailModal
          view={detailView}
          zones={groupZones.filter((z) => z.view_id === detailView.id)}
          blocklists={blocklists.filter((b) =>
            b.applied_view_ids?.includes(detailView.id),
          )}
          canEdit={can("write", "dns_group")}
          canDelete={can("delete", "dns_group")}
          onClose={() => setDetailId(null)}
          onEdit={() => {
            setEditing(detailView);
          }}
          onDelete={() => {
            setConfirmDelete(detailView);
          }}
        />
      )}

      {(creating || editing) && (
        <ViewModal
          groupId={group.id}
          view={editing}
          onClose={() => {
            setCreating(false);
            setEditing(null);
          }}
        />
      )}

      {confirmDelete && (
        <ConfirmModal
          open
          title={`Delete view "${confirmDelete.name}"?`}
          confirmLabel={delRefuses ? "Delete anyway" : "Delete view"}
          tone="destructive"
          loading={delMut.isPending}
          error={
            delMut.error ? formatApiError(delMut.error, "Delete failed") : null
          }
          onClose={() => {
            setConfirmDelete(null);
            delMut.reset();
          }}
          onConfirm={() =>
            delMut.mutate({
              id: confirmDelete.id,
              refuse: delRefuses !== null,
            })
          }
          message={
            <div className="space-y-2 text-sm">
              <p>
                A view that still scopes zones or records cannot be deleted:
                they would otherwise be served from every remaining view. Move
                them to another view or delete them first, including any in the
                Trash.
              </p>
              {(() => {
                const scoped = blocklists.filter((b) =>
                  b.applied_view_ids?.includes(confirmDelete.id),
                );
                if (scoped.length === 0) return null;
                return (
                  <p className="text-amber-700 dark:text-amber-400">
                    Blocking lists scoped to this view lose that scope, so the
                    clients it matches stop being filtered by them:{" "}
                    {scoped.map((b) => b.name).join(", ")}. A list scoped to
                    nothing else stops being applied anywhere.
                  </p>
                );
              })()}
              {views.length === 1 && (
                <p className="text-amber-700 dark:text-amber-400">
                  This is the last view in the group. Removing it returns the
                  group to serving one flat set of zones to every client.
                </p>
              )}
            </div>
          }
        />
      )}
    </div>
  );
}

/** Read-only detail of one view (#4180). Edit / Delete hand over to the
 * existing edit form and delete confirm, under the row actions' gates. */
function ViewDetailModal({
  view,
  zones,
  blocklists,
  canEdit,
  canDelete,
  onClose,
  onEdit,
  onDelete,
}: {
  view: DNSView;
  zones: DNSZone[];
  blocklists: { id: string; name: string }[];
  canEdit: boolean;
  canDelete: boolean;
  onClose: () => void;
  onEdit: () => void;
  onDelete: () => void;
}) {
  const chips = (items: string[] | null | undefined, empty: string) =>
    items && items.length > 0 ? (
      <div className="flex flex-wrap gap-1">
        {items.map((c) => (
          <span
            key={c}
            className="inline-flex items-center rounded bg-muted px-1.5 py-0.5 text-xs font-mono"
          >
            {c}
          </span>
        ))}
      </div>
    ) : (
      <span className="text-xs text-muted-foreground">{empty}</span>
    );
  const row = (label: string, body: ReactNode) => (
    <div className="grid grid-cols-[9rem_1fr] gap-2 py-1.5 text-sm">
      <div className="text-xs uppercase tracking-wider text-muted-foreground">
        {label}
      </div>
      <div>{body}</div>
    </div>
  );
  return (
    <Modal title={`View ${view.name}`} onClose={onClose} wide>
      <div className="divide-y">
        {row("Name", <span className="font-mono">{view.name}</span>)}
        {view.description && row("Description", view.description)}
        {row("Order", view.order)}
        {row("Match clients", chips(view.match_clients, "none"))}
        {row("Match destinations", chips(view.match_destinations, "any"))}
        {row("Recursion", view.recursion ? "Enabled" : "Disabled")}
        {row(
          "Allow query",
          chips(view.allow_query, "inherited from the group"),
        )}
        {row(
          "Allow query cache",
          chips(view.allow_query_cache, "inherited from the group"),
        )}
        {blocklists.length > 0 &&
          row(
            "Blocking lists",
            chips(
              blocklists.map((b) => b.name),
              "none",
            ),
          )}
        {row(
          `Zones (${zones.length})`,
          zones.length === 0 ? (
            <span className="text-xs text-muted-foreground">
              No zone is scoped to this view.
            </span>
          ) : (
            <ul className="space-y-0.5 font-mono text-xs">
              {zones.map((z) => (
                <li key={z.id}>{z.name}</li>
              ))}
            </ul>
          ),
        )}
      </div>
      <div className="mt-4 flex justify-end gap-2">
        <button
          type="button"
          className="rounded-md border px-3 py-1.5 text-sm hover:bg-accent disabled:cursor-not-allowed disabled:opacity-50"
          onClick={onDelete}
          {...permissionGate(canDelete, NEEDS_GROUP_DELETE)}
        >
          Delete
        </button>
        <button
          type="button"
          className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:cursor-not-allowed disabled:opacity-50"
          onClick={onEdit}
          {...permissionGate(canEdit, NEEDS_GROUP_WRITE)}
        >
          Edit
        </button>
      </div>
    </Modal>
  );
}

/** Create / edit a DNS view.
 *
 * `match_clients` is entered as one element per line, mirroring the ACL
 * editor next door — an operator who has typed one has typed both. The
 * "Add subnets…" picker exists because what people actually mean by
 * "scope this to the guest VLAN" is the guest VLAN's CIDR, and retyping a
 * prefix they already modelled in IPAM is how typos get in.
 *
 * Validation is server-side (`app/services/dns/named_conf_validation.py`): these
 * strings are interpolated verbatim into named.conf, so the client checks
 * nothing it could be wrong about and simply renders the 422.
 */
type ViewModalProps = {
  groupId: string;
  view: DNSView | null;
  onClose: () => void;
};

// Edit reads the view fresh on open (#3269), and Save sends only what changed.
export function ViewModal(props: ViewModalProps) {
  const fresh = useFreshRow(props.view ?? undefined, () =>
    dnsApi
      .listViews(props.groupId)
      .then((views) => views.find((v) => v.id === props.view!.id)),
  );
  if (fresh.error)
    return (
      <FreshRowError
        title="Edit View"
        error={fresh.error}
        onRetry={fresh.retry}
        onClose={props.onClose}
      />
    );
  if (!fresh.ready) return null;
  return <ViewModalForm {...props} view={fresh.row ?? null} />;
}

function ViewModalForm({ groupId, view, onClose }: ViewModalProps) {
  const qc = useQueryClient();
  const [name, setName] = useState(view?.name ?? "");
  const [description, setDescription] = useState(view?.description ?? "");
  const [order, setOrder] = useState(String(view?.order ?? 0));
  const [recursion, setRecursion] = useState(view?.recursion ?? true);
  const [matchClients, setMatchClients] = useState(
    (view?.match_clients ?? ["any"]).join("\n"),
  );
  const [matchDestinations, setMatchDestinations] = useState(
    (view?.match_destinations ?? []).join("\n"),
  );
  const [showSubnets, setShowSubnets] = useState(false);
  const [error, setError] = useState("");
  // Default forwarders for this view (#3523); empty inherits the group's.
  const [forwarders, setForwarders] = useState(
    (view?.forwarders ?? []).join("\n"),
  );
  const [forwardPolicy, setForwardPolicy] = useState<"" | "first" | "only">(
    view?.forward_policy ?? "",
  );
  const [forwardTransport, setForwardTransport] = useState<"do53" | "tls">(
    view?.forward_transport ?? "do53",
  );
  const [forwardTlsHostname, setForwardTlsHostname] = useState(
    view?.forward_tls_hostname ?? "",
  );
  // Open the section once, for a view that already forwards. Deriving ``open``
  // from the textarea on every render would collapse it under the cursor the
  // moment the operator clears the box.
  const [forwardersOpenAtStart] = useState(
    () => (view?.forwarders ?? []).length > 0,
  );
  // Rebinding protection (#4728): off by default; empty ranges = the preset.
  const [denyPrivate, setDenyPrivate] = useState(
    view?.deny_answer_private ?? false,
  );
  const [denyRanges, setDenyRanges] = useState(
    (view?.deny_answer_ranges ?? []).join("\n"),
  );
  const [denyExcept, setDenyExcept] = useState(
    (view?.deny_answer_except_from ?? []).join("\n"),
  );
  const [denyOpenAtStart] = useState(() => view?.deny_answer_private ?? false);
  const { data: presetCatalog } = useQuery({
    queryKey: ["dns", "forwarder-presets"],
    queryFn: () => dnsApi.forwarderPresets(),
    staleTime: Infinity,
  });

  function applyPreset(id: string) {
    const preset = (presetCatalog?.presets ?? []).find((p) => p.id === id);
    if (!preset) return;
    setForwarders(preset.ipv4.join("\n"));
    setForwardTlsHostname(preset.tls_hostname);
    // An upstream that refuses plain port 53 is switched to DoT rather than
    // left in a state the API refuses.
    if (preset.requires_encrypted) setForwardTransport("tls");
  }

  const lines = (s: string) =>
    s
      .split("\n")
      .map((l) => l.trim())
      .filter(Boolean);

  // #7378 — the refused Save that would leave clients no view answers, kept
  // so that confirming sends it again with the acknowledgement.
  const [refused, setRefused] = useState<{
    message: string;
    payload: Partial<DNSView>;
  } | null>(null);

  const saveMut = useMutation({
    mutationFn: (
      payload: Partial<DNSView> & { acknowledge_refused_clients?: boolean },
    ) =>
      view
        ? dnsApi.updateView(groupId, view.id, payload)
        : dnsApi.createView(groupId, payload),
    onSuccess: (saved) => {
      if (view) patchCachedRow(qc, ["dns-views", groupId], saved);
      qc.invalidateQueries({ queryKey: ["dns-views", groupId] });
      qc.invalidateQueries({ queryKey: ["dns-blocklists"] });
      onClose();
    },
    onError: (e: ApiError, payload) => {
      const message = acknowledgeAsk(e, VIEW_CLIENTS_REFUSED);
      if (message) setRefused({ message, payload });
      else {
        setRefused(null);
        setError(formatApiError(e, "Save failed"));
      }
    },
  });

  function submit(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    const clients = lines(matchClients);
    if (clients.length === 0) {
      // BIND treats an empty match-clients as "match nothing", so a view
      // saved this way silently answers no one. Refuse rather than let an
      // operator ship a view that looks configured and serves nobody.
      setError(
        "Add at least one client match — an address, a CIDR prefix, an ACL name, or 'any'.",
      );
      return;
    }
    // A cleared Order is refused, never saved as 0 (#3740): 0 sorts the view
    // ahead of every view ordered 1 and up, and the operator never saw it.
    const orderText = order.trim();
    const orderNum = Number(orderText);
    if (orderText === "" || !Number.isInteger(orderNum) || orderNum < 0) {
      setError(
        "Order is required: a whole number, 0 or higher. Views are evaluated lowest first.",
      );
      return;
    }
    const body = {
      name: name.trim(),
      description: description.trim(),
      order: orderNum,
      recursion,
      match_clients: clients,
      match_destinations: lines(matchDestinations),
      forwarders: lines(forwarders).length ? lines(forwarders) : null,
      forward_policy:
        lines(forwarders).length && forwardPolicy ? forwardPolicy : null,
      forward_transport: lines(forwarders).length ? forwardTransport : "do53",
      forward_tls_hostname:
        lines(forwarders).length &&
        forwardTransport === "tls" &&
        forwardTlsHostname.trim()
          ? forwardTlsHostname.trim()
          : null,
      deny_answer_private: denyPrivate,
      deny_answer_ranges: lines(denyRanges).length ? lines(denyRanges) : null,
      deny_answer_except_from: lines(denyExcept).length
        ? lines(denyExcept)
        : null,
    };
    if (!view) {
      saveMut.mutate(body);
      return;
    }
    // Edit sends only what the operator changed (#3269).
    const viewWas = (v: DNSView) => ({
      name: v.name,
      description: v.description ?? "",
      order: v.order ?? 0,
      recursion: v.recursion ?? true,
      match_clients: v.match_clients ?? ["any"],
      match_destinations: v.match_destinations ?? [],
      forwarders: v.forwarders?.length ? v.forwarders : null,
      forward_policy: v.forwarders?.length ? v.forward_policy : null,
      forward_transport: v.forward_transport ?? "do53",
      forward_tls_hostname: v.forwarders?.length
        ? v.forward_tls_hostname
        : null,
      deny_answer_private: v.deny_answer_private ?? false,
      deny_answer_ranges: v.deny_answer_ranges?.length
        ? v.deny_answer_ranges
        : null,
      deny_answer_except_from: v.deny_answer_except_from?.length
        ? v.deny_answer_except_from
        : null,
    });
    const diff = changedFields(viewWas(view), body);
    if (Object.keys(diff).length === 0) {
      onClose();
      return;
    }
    // The match lists go whole: refuse when another client changed them since
    // this dialog opened (#5179).
    void listsMovedMessage(
      viewWas(view),
      diff,
      () =>
        dnsApi.listViews(groupId).then((views) => {
          const r = views.find((x) => x.id === view.id);
          return r && viewWas(r);
        }),
      {
        forwarders: "Forwarders",
        match_clients: "Match clients",
        match_destinations: "Match destinations",
      },
    ).then((msg) => (msg ? setError(msg) : saveMut.mutate(diff)));
  }

  return (
    <Modal
      title={view ? `Edit view "${view.name}"` : "New view"}
      onClose={onClose}
      wide
    >
      <form onSubmit={submit} className="space-y-3">
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <Field label="Name">
            <input
              className={inputCls}
              value={name}
              onChange={(e) => setName(e.target.value)}
              placeholder="guest"
              required
            />
          </Field>
          <Field label="Order">
            <input
              className={inputCls}
              type="number"
              min={0}
              step={1}
              value={order}
              onChange={(e) => setOrder(e.target.value)}
              placeholder="0"
            />
          </Field>
          <Field label="Recursion">
            <label className="flex h-[30px] items-center gap-2 text-xs">
              <input
                type="checkbox"
                checked={recursion}
                onChange={(e) => setRecursion(e.target.checked)}
              />
              Answer recursive queries
            </label>
          </Field>
        </div>
        <p className="-mt-1 text-[11px] text-muted-foreground">
          Order is a whole number, 0 or higher; lower is evaluated first. Views
          are evaluated low order first, and a client is served by the first
          view it matches — so put the most specific view above the catch-all.
          Once a group has a view, a client that matches none is refused.
        </p>

        <Field label="Description">
          <input
            className={inputCls}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Optional"
          />
        </Field>

        <div>
          <div className="mb-1 flex items-center justify-between">
            <label
              htmlFor="dns-view-match-clients"
              className="text-xs font-medium text-muted-foreground"
            >
              Match clients (one per line; prefix ! to negate)
            </label>
            <button
              type="button"
              className="flex items-center gap-1 rounded border px-2 py-0.5 text-[11px] hover:bg-accent"
              onClick={() => setShowSubnets(true)}
            >
              <Plus className="h-3 w-3" /> Add subnets…
            </button>
          </div>
          <textarea
            id="dns-view-match-clients"
            value={matchClients}
            onChange={(e) => setMatchClients(e.target.value)}
            className="w-full rounded border bg-background px-2 py-1 font-mono text-xs resize-none h-24 focus:outline-none focus:ring-1 focus:ring-ring"
            placeholder={"10.20.0.0/16\n192.168.50.0/24\nany"}
          />
          <p className="mt-1 text-[11px] text-muted-foreground">
            An address, a CIDR prefix, a named ACL from the ACLs tab, or one of{" "}
            <span className="font-mono">any</span> /{" "}
            <span className="font-mono">none</span> /{" "}
            <span className="font-mono">localhost</span> /{" "}
            <span className="font-mono">localnets</span>.
          </p>
        </div>

        <details className="rounded border bg-muted/20 px-2 py-1.5">
          <summary className="cursor-pointer text-xs text-muted-foreground">
            Match destinations (advanced)
          </summary>
          <div className="mt-2">
            <textarea
              aria-label="Match destinations (advanced)"
              value={matchDestinations}
              onChange={(e) => setMatchDestinations(e.target.value)}
              className="w-full rounded border bg-background px-2 py-1 font-mono text-xs resize-none h-16 focus:outline-none focus:ring-1 focus:ring-ring"
              placeholder="Leave empty unless the server listens on several addresses"
            />
            <p className="mt-1 text-[11px] text-muted-foreground">
              Matches the address the query arrived <em>on</em>, not the client
              it came from. Only useful on a multi-homed server.
            </p>
          </div>
        </details>

        <details
          className="rounded border bg-muted/20 px-2 py-1.5"
          open={denyOpenAtStart}
        >
          <summary className="cursor-pointer text-xs text-muted-foreground">
            Rebinding protection (BIND9 only)
          </summary>
          <div className="mt-2 space-y-2">
            <label className="flex items-center gap-2 text-xs">
              <input
                type="checkbox"
                checked={denyPrivate}
                onChange={(e) => setDenyPrivate(e.target.checked)}
              />
              Refuse answers that map a name to a private address
            </label>
            <p className="text-[11px] text-muted-foreground">
              Applies to answers this view fetches from other servers, never to
              the zones it serves itself. That includes forward zones and the
              view&apos;s forwarders: an internal server you forward to that
              answers with a private address is refused too, so list its domain
              below. A refused answer is returned as SERVFAIL. Off by default.
            </p>
            {denyPrivate && (
              <>
                <Field label="Address ranges (one per line)">
                  <textarea
                    aria-label="Address ranges"
                    value={denyRanges}
                    onChange={(e) => setDenyRanges(e.target.value)}
                    className="h-16 w-full resize-none rounded border bg-background px-2 py-1 font-mono text-xs focus:outline-none focus:ring-1 focus:ring-ring"
                    placeholder="Leave empty for the default list"
                  />
                </Field>
                <p className="text-[11px] text-muted-foreground">
                  Empty uses the default: RFC 1918, RFC 6598 (CGNAT), loopback,
                  link-local and IPv6 ULA. The NAT64 prefix is not filtered, so
                  DNS64 answers still work.
                </p>
                <Field label="Allowed domains (one per line)">
                  <textarea
                    aria-label="Allowed domains"
                    value={denyExcept}
                    onChange={(e) => setDenyExcept(e.target.value)}
                    className="h-16 w-full resize-none rounded border bg-background px-2 py-1 font-mono text-xs focus:outline-none focus:ring-1 focus:ring-ring"
                    placeholder="partner.example.com"
                  />
                </Field>
                <p className="text-[11px] text-muted-foreground">
                  Names under these domains may resolve to a private address,
                  e.g. a partner reached over a VPN.
                </p>
              </>
            )}
          </div>
        </details>

        <details
          className="rounded border bg-muted/20 px-2 py-1.5"
          open={forwardersOpenAtStart}
        >
          <summary className="cursor-pointer text-xs text-muted-foreground">
            Forwarders (BIND9 only)
          </summary>
          <div className="mt-2 space-y-2">
            <p className="text-[11px] text-muted-foreground">
              Default upstream resolvers for clients this view matches, e.g. a
              filtering resolver for a guest VLAN. Leave empty to inherit the
              group&apos;s forwarders.
            </p>
            <Field label="Preset">
              <select
                className={inputCls}
                value=""
                onChange={(e) => applyPreset(e.target.value)}
              >
                <option value="">Fill from a public resolver…</option>
                {[
                  ...new Set(
                    (presetCatalog?.presets ?? []).map((p) => p.provider),
                  ),
                ].map((provider) => (
                  <optgroup key={provider} label={provider}>
                    {(presetCatalog?.presets ?? [])
                      .filter((p) => p.provider === provider)
                      .map((p) => (
                        <option key={p.id} value={p.id}>
                          {p.name}
                        </option>
                      ))}
                  </optgroup>
                ))}
              </select>
            </Field>
            <textarea
              aria-label="View forwarders"
              value={forwarders}
              onChange={(e) => setForwarders(e.target.value)}
              className="w-full rounded border bg-background px-2 py-1 font-mono text-xs resize-none h-16 focus:outline-none focus:ring-1 focus:ring-ring"
              placeholder={
                "Inherits the group's forwarders\n10.0.0.5\n10.0.0.6@5353"
              }
            />
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-2">
              <Field label="Fallback policy">
                <select
                  className={inputCls}
                  value={forwardPolicy}
                  onChange={(e) =>
                    setForwardPolicy(e.target.value as "" | "first" | "only")
                  }
                >
                  <option value="">Inherit the group&apos;s</option>
                  <option value="first">
                    forward first — fall back to recursion
                  </option>
                  <option value="only">
                    forward only — never fall back to recursion
                  </option>
                </select>
              </Field>
              <Field label="Upstream transport">
                <select
                  className={inputCls}
                  value={forwardTransport}
                  onChange={(e) =>
                    setForwardTransport(e.target.value as "do53" | "tls")
                  }
                >
                  <option value="do53">Plain DNS (port 53)</option>
                  <option value="tls">DNS over TLS (DoT)</option>
                </select>
              </Field>
            </div>
            {forwardTransport === "tls" && (
              <Field label="Certificate name (DoT)">
                <input
                  className={inputCls}
                  value={forwardTlsHostname}
                  onChange={(e) => setForwardTlsHostname(e.target.value)}
                  placeholder="family.cloudflare-dns.com"
                />
              </Field>
            )}
          </div>
        </details>

        {error && <FormError>{error}</FormError>}

        <div className="flex justify-end gap-2 border-t pt-3">
          <button
            type="button"
            className="rounded-md border px-3 py-1.5 text-xs hover:bg-accent"
            onClick={onClose}
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={saveMut.isPending}
            className="rounded-md bg-primary px-3 py-1.5 text-xs text-primary-foreground disabled:opacity-50"
          >
            {saveMut.isPending ? "Saving…" : view ? "Save changes" : "Create"}
          </button>
        </div>
      </form>

      <ConfirmModal
        open={refused !== null}
        title="Refuse the clients that match no view?"
        message={refused?.message}
        confirmLabel="Save anyway"
        tone="destructive"
        loading={saveMut.isPending}
        // A refused re-send closes this and is the form's error.
        error={null}
        onConfirm={() =>
          saveMut.mutate({
            ...refused!.payload,
            acknowledge_refused_clients: true,
          })
        }
        onClose={() => setRefused(null)}
      />

      {showSubnets && (
        <SubnetPickerModal
          onClose={() => setShowSubnets(false)}
          onPick={(cidrs) => {
            setMatchClients((prev) => {
              const existing = lines(prev);
              const merged = [...existing];
              for (const c of cidrs) if (!merged.includes(c)) merged.push(c);
              return merged.join("\n");
            });
            setShowSubnets(false);
          }}
        />
      )}
    </Modal>
  );
}

/** Pick IPAM subnets and return their CIDRs.
 *
 * Views are the mechanism, but subnets are what operators think in — this
 * turns "the guest VLAN" into the prefix without a copy-paste round trip
 * through the IPAM page.
 */
function SubnetPickerModal({
  onClose,
  onPick,
}: {
  onClose: () => void;
  onPick: (cidrs: string[]) => void;
}) {
  const [filter, setFilter] = useState("");
  const [picked, setPicked] = useState<Set<string>>(new Set());
  const { data: subnets = [], isLoading } = useQuery({
    queryKey: ["ipam-subnets", "view-picker"],
    queryFn: () => ipamApi.listSubnets(),
  });

  const q = filter.trim().toLowerCase();
  const shown = q
    ? subnets.filter(
        (s) =>
          s.network.toLowerCase().includes(q) ||
          (s.name ?? "").toLowerCase().includes(q),
      )
    : subnets;

  return (
    <Modal title="Add subnets" onClose={onClose}>
      <div className="space-y-3">
        <input
          className={inputCls}
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
          placeholder="Filter by name or CIDR…"
          autoFocus
        />
        <div className="max-h-72 overflow-y-auto rounded border">
          {isLoading && (
            <p className="p-3 text-xs text-muted-foreground">Loading…</p>
          )}
          {!isLoading && shown.length === 0 && (
            <p className="p-3 text-xs text-muted-foreground italic">
              No subnets match.
            </p>
          )}
          {shown.map((s) => (
            <label
              key={s.id}
              className="flex cursor-pointer items-center gap-2 border-b px-2 py-1.5 text-xs last:border-0 hover:bg-accent/50"
            >
              <input
                type="checkbox"
                checked={picked.has(s.network)}
                onChange={() =>
                  setPicked((prev) => {
                    const next = new Set(prev);
                    if (next.has(s.network)) next.delete(s.network);
                    else next.add(s.network);
                    return next;
                  })
                }
              />
              <span className="font-mono">{s.network}</span>
              {s.name && (
                <span className="truncate text-muted-foreground">{s.name}</span>
              )}
            </label>
          ))}
        </div>
        <div className="flex items-center justify-between border-t pt-3">
          <span className="text-xs text-muted-foreground">
            {picked.size} selected
          </span>
          <div className="flex gap-2">
            <button
              type="button"
              className="rounded-md border px-3 py-1.5 text-xs hover:bg-accent"
              onClick={onClose}
            >
              Cancel
            </button>
            <button
              type="button"
              disabled={picked.size === 0}
              className="rounded-md bg-primary px-3 py-1.5 text-xs text-primary-foreground disabled:opacity-50"
              onClick={() => onPick(Array.from(picked))}
            >
              Add {picked.size > 0 ? picked.size : ""}
            </button>
          </div>
        </div>
      </div>
    </Modal>
  );
}

// ── ACLs Tab ──────────────────────────────────────────────────────────────────

export function AclsTab({ groupId }: { groupId: string }) {
  const qc = useQueryClient();
  const { can } = useDnsGrants();
  const [showCreate, setShowCreate] = useState(false);
  // ConfirmModal rather than window.confirm — a native dialog can't be
  // styled, can't explain the blast radius, and is blocked outright in
  // some embedded browsers. (Project convention; this was the last
  // window.confirm on the DNS page.)
  const [confirmDelete, setConfirmDelete] = useState<DNSAcl | null>(null);
  const [newName, setNewName] = useState("");
  const [newDesc, setNewDesc] = useState("");
  const [newEntries, setNewEntries] = useState("");
  const [error, setError] = useState("");
  // #2444 — the server refuses a delete of an ACL that another ACL or a zone
  // cites (409); the reason is shown in the dialog, which stays open.
  const [deleteError, setDeleteError] = useState("");

  const { data: aclsData, error: aclsError } = useQuery({
    queryKey: ["dns-acls", groupId],
    queryFn: () => dnsApi.listAcls(groupId),
  });
  const acls = aclsData ?? [];

  const createMut = useMutation({
    mutationFn: (d: Record<string, unknown>) => dnsApi.createAcl(groupId, d),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["dns-acls", groupId] });
      setShowCreate(false);
      setNewName("");
      setNewDesc("");
      setNewEntries("");
    },
    onError: (e: ApiError) => setError(formatApiError(e)),
  });
  const delMut = useMutation({
    mutationFn: (id: string) => dnsApi.deleteAcl(groupId, id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["dns-acls", groupId] });
      setConfirmDelete(null);
    },
    onError: (e: ApiError) =>
      setDeleteError(formatApiError(e, "Failed to delete the ACL")),
  });

  function createAcl(e: React.FormEvent) {
    e.preventDefault();
    setError("");
    const entries = newEntries
      .split("\n")
      .map((l) => l.trim())
      .filter(Boolean)
      .map((val, i) => ({
        value: val.startsWith("!") ? val.slice(1) : val,
        negate: val.startsWith("!"),
        order: i,
      }));
    createMut.mutate({ name: newName, description: newDesc, entries });
  }

  return (
    <div>
      <div className="flex items-center justify-between mb-3">
        <span className="text-xs font-medium text-muted-foreground uppercase tracking-wider">
          Named ACLs
        </span>
        <button
          className="flex items-center gap-1 rounded-md border px-2 py-1 text-xs hover:bg-accent disabled:cursor-not-allowed disabled:opacity-50"
          onClick={() => setShowCreate(true)}
          {...permissionGate(can("write", "dns_group"), NEEDS_GROUP_WRITE)}
        >
          <Plus className="h-3 w-3" /> New ACL
        </button>
      </div>
      {showCreate && (
        <form
          onSubmit={createAcl}
          className="mb-4 rounded-md border bg-muted/30 p-3 space-y-3"
        >
          <div className="grid grid-cols-2 gap-3">
            <Field label="ACL Name">
              <input
                className={inputCls}
                value={newName}
                onChange={(e) => setNewName(e.target.value)}
                placeholder="internal-clients"
                required
              />
            </Field>
            <Field label="Description">
              <input
                className={inputCls}
                value={newDesc}
                onChange={(e) => setNewDesc(e.target.value)}
                placeholder="Optional"
              />
            </Field>
          </div>
          <Field label="Entries (one per line; prefix ! to negate)">
            <textarea
              value={newEntries}
              onChange={(e) => setNewEntries(e.target.value)}
              className="w-full rounded border bg-background px-2 py-1 font-mono text-xs resize-none h-20 focus:outline-none focus:ring-1 focus:ring-ring"
              placeholder={"10.0.0.0/8\n192.168.0.0/16\n!198.51.100.0/24"}
            />
          </Field>
          {error && <FormError>{error}</FormError>}
          <div className="flex justify-end gap-2">
            <button
              type="button"
              className="rounded-md border px-2 py-1 text-xs hover:bg-accent"
              onClick={() => setShowCreate(false)}
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={createMut.isPending}
              className="rounded-md bg-primary px-2 py-1 text-xs text-primary-foreground disabled:opacity-50"
            >
              Create
            </button>
          </div>
        </form>
      )}
      {/* A refused or failed read says so, and one not answered yet says
          nothing: neither is "No named ACLs defined." (#3426). */}
      {acls.length === 0 && !showCreate && aclsError != null && (
        <p className="text-sm">
          <ListReadError error={aclsError} what="this group's ACLs" />
        </p>
      )}
      {acls.length === 0 &&
        !showCreate &&
        aclsData !== undefined &&
        aclsError == null && (
          <p className="text-sm text-muted-foreground italic">
            No named ACLs defined.
          </p>
        )}
      <div className="space-y-2">
        {acls.map((acl) => (
          <div
            key={acl.id}
            className="rounded-md border bg-card px-3 py-2.5 group"
          >
            <div className="flex items-center justify-between">
              <div>
                <span className="text-sm font-medium font-mono">
                  {acl.name}
                </span>
                {acl.description && (
                  <span className="ml-2 text-xs text-muted-foreground">
                    {acl.description}
                  </span>
                )}
              </div>
              <button
                className="h-7 w-7 flex items-center justify-center rounded opacity-0 group-hover:opacity-100 text-muted-foreground hover:text-destructive disabled:opacity-0"
                onClick={() => {
                  setDeleteError("");
                  setConfirmDelete(acl);
                }}
                title="Delete ACL"
                aria-label="Delete ACL"
                {...permissionGate(
                  can("delete", "dns_group"),
                  NEEDS_GROUP_DELETE,
                )}
              >
                <Trash2 className="h-3.5 w-3.5" />
              </button>
            </div>
            {acl.entries.length > 0 && (
              <div className="mt-1.5 flex flex-wrap gap-1">
                {acl.entries.map((entry) => (
                  <span
                    key={entry.id}
                    className={`inline-flex items-center rounded bg-muted px-1.5 py-0.5 text-xs font-mono ${entry.negate ? "line-through opacity-60" : ""}`}
                  >
                    {entry.negate ? "!" : ""}
                    {entry.value}
                  </span>
                ))}
              </div>
            )}
          </div>
        ))}
      </div>
      {confirmDelete && (
        <ConfirmModal
          open
          title={`Delete ACL "${confirmDelete.name}"?`}
          confirmLabel="Delete ACL"
          tone="destructive"
          onClose={() => setConfirmDelete(null)}
          loading={delMut.isPending}
          error={deleteError || null}
          onConfirm={() => {
            setDeleteError("");
            delMut.mutate(confirmDelete.id);
          }}
          message={
            <div className="space-y-2">
              <p className="text-sm">
                An ACL that another ACL, a view or a zone still cites by name
                cannot be deleted — the server refuses it, and the reason is
                shown here. Remove the references first.
              </p>
            </div>
          }
        />
      )}
    </div>
  );
}

// ── TSIG Keys Tab ─────────────────────────────────────────────────────────────

export function TSIGKeysTab({ group }: { group: DNSServerGroup }) {
  const qc = useQueryClient();
  const { isSuperadmin } = useDnsGrants();
  const {
    data: keysData,
    isFetching,
    error: keysError,
  } = useQuery({
    queryKey: ["dns-tsig-keys", group.id],
    queryFn: () => dnsApi.listTSIGKeys(group.id),
  });
  const keys = keysData ?? [];
  const [showAdd, setShowAdd] = useState(false);
  const [editKey, setEditKey] = useState<DNSTSIGKey | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<DNSTSIGKey | null>(null);
  const [confirmRotate, setConfirmRotate] = useState<DNSTSIGKey | null>(null);
  // Lives across modals — surfaces the freshly-issued plaintext secret one
  // last time after create / rotate so the operator can copy it.
  const [revealedSecret, setRevealedSecret] = useState<{
    name: string;
    algorithm: string;
    secret: string;
    action: "created" | "rotated";
  } | null>(null);

  const [deleteError, setDeleteError] = useState<string | null>(null);
  const [rotateError, setRotateError] = useState<string | null>(null);
  const deleteMut = useMutation({
    mutationFn: (id: string) => dnsApi.deleteTSIGKey(group.id, id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["dns-tsig-keys", group.id] });
      setConfirmDelete(null);
    },
    // The server refuses a key something still cites (409, #2282) and says
    // what cites it; the dialog stays open, so show that reason in it.
    onError: (e: unknown) =>
      setDeleteError(formatApiError(e, "Failed to delete the TSIG key")),
  });
  const rotateMut = useMutation({
    mutationFn: (id: string) => dnsApi.rotateTSIGKey(group.id, id),
    // A refused rotate (403 for a non-superadmin, 409/422) leaves the dialog
    // open; say why in it, or nothing says the key was not rotated (#3490).
    onError: (e: unknown) =>
      setRotateError(formatDialogError(e, "Failed to rotate the TSIG key")),
    onSuccess: (key) => {
      qc.invalidateQueries({ queryKey: ["dns-tsig-keys", group.id] });
      setRotateError(null);
      setConfirmRotate(null);
      if (key.secret) {
        setRevealedSecret({
          name: key.name,
          algorithm: key.algorithm,
          secret: key.secret,
          action: "rotated",
        });
      }
    },
  });

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium text-muted-foreground uppercase tracking-wider">
          {/* A refused, failed or unanswered read has no count (#3426). */}
          {keysData !== undefined && (
            <>
              {keys.length} TSIG key{keys.length !== 1 ? "s" : ""}
            </>
          )}
        </span>
        <div className="flex items-center gap-2">
          <button
            onClick={() =>
              qc.invalidateQueries({ queryKey: ["dns-tsig-keys", group.id] })
            }
            className="flex items-center gap-1 rounded-md border px-2 py-1 text-xs hover:bg-muted/50"
            disabled={isFetching}
          >
            <RefreshCw
              className={cn("h-3 w-3", isFetching && "animate-spin")}
            />
            Refresh
          </button>
          <button
            onClick={() => setShowAdd(true)}
            className="flex items-center gap-1 rounded-md bg-primary px-2 py-1 text-xs text-primary-foreground hover:bg-primary/90 disabled:cursor-not-allowed disabled:opacity-50"
            {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
          >
            <Plus className="h-3 w-3" /> New TSIG Key
          </button>
        </div>
      </div>

      <p className="rounded border bg-muted/20 px-3 py-2 text-xs text-muted-foreground">
        Named TSIG keys distributed to every BIND9 agent in this group. Use them
        to authenticate external <code>nsupdate</code> clients (allow-update) or
        downstream secondaries pulling AXFR (allow-transfer). Reference a key
        from a zone's allow-update / allow-transfer field as{" "}
        <code>key {"<name>;"}</code>.
      </p>

      {/* A refused or failed read says so, and one not answered yet says
          nothing: neither is "No TSIG keys yet" (#3426). */}
      {keys.length === 0 && keysError != null && (
        <p className="text-xs">
          <ListReadError error={keysError} what="this group's TSIG keys" />
        </p>
      )}
      {keys.length === 0 && keysData !== undefined && keysError == null && (
        <p className="text-xs italic text-muted-foreground">
          No TSIG keys yet.
          {isSuperadmin && (
            <>
              {" "}
              Click <em>New TSIG Key</em> to add one.
            </>
          )}
        </p>
      )}

      <div className="overflow-x-auto rounded border">
        <table className="w-full min-w-[640px] text-sm">
          <thead className="bg-muted/30 text-xs text-muted-foreground">
            <tr className="border-b">
              <th className="px-3 py-1.5 text-left font-medium">Name</th>
              <th className="px-2 py-1.5 text-left font-medium">Algorithm</th>
              <th className="px-2 py-1.5 text-left font-medium">Purpose</th>
              <th className="px-2 py-1.5 text-left font-medium">
                Last rotated
              </th>
              <th className="px-3 py-1.5 text-right font-medium">Actions</th>
            </tr>
          </thead>
          <tbody>
            {keys.map((k) => (
              <tr
                key={k.id}
                className="border-b last:border-0 hover:bg-muted/20"
              >
                <td className="px-3 py-1.5 font-mono text-xs">{k.name}</td>
                <td className="px-2 py-1.5 font-mono text-xs">{k.algorithm}</td>
                <td className="px-2 py-1.5 text-xs text-muted-foreground">
                  {k.purpose ?? "—"}
                </td>
                <td className="px-2 py-1.5 text-xs text-muted-foreground">
                  {k.last_rotated_at
                    ? new Date(k.last_rotated_at).toLocaleString()
                    : "never"}
                </td>
                <td className="px-3 py-1.5 text-right">
                  <div className="inline-flex items-center gap-1">
                    <button
                      onClick={() => {
                        setRotateError(null);
                        setConfirmRotate(k);
                      }}
                      className="rounded border px-2 py-0.5 text-xs hover:bg-muted/50 disabled:opacity-50"
                      title="Generate a fresh secret of the same algorithm and replace the stored one"
                      {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
                    >
                      Rotate
                    </button>
                    <button
                      onClick={() => setEditKey(k)}
                      className="h-6 w-6 inline-flex items-center justify-center rounded hover:bg-muted/50 disabled:opacity-40"
                      title="Edit metadata"
                      aria-label="Edit metadata"
                      {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
                    >
                      <Pencil className="h-3 w-3" />
                    </button>
                    <button
                      onClick={() => {
                        setDeleteError(null);
                        setConfirmDelete(k);
                      }}
                      className="h-6 w-6 inline-flex items-center justify-center rounded text-muted-foreground hover:bg-destructive/10 hover:text-destructive disabled:opacity-40"
                      title="Delete key"
                      aria-label="Delete key"
                      {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
                    >
                      <Trash2 className="h-3 w-3" />
                    </button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {showAdd && (
        <TSIGKeyModal
          groupId={group.id}
          onClose={() => setShowAdd(false)}
          onCreated={(secret) => {
            setShowAdd(false);
            setRevealedSecret({ ...secret, action: "created" });
          }}
        />
      )}
      {editKey && (
        <TSIGKeyModal
          groupId={group.id}
          existing={editKey}
          onClose={() => setEditKey(null)}
        />
      )}
      {confirmDelete && (
        <ConfirmDestroyModal
          title="Delete TSIG Key"
          description={`Permanently delete "${confirmDelete.name}"? A key that an ACL, a view, a server option or a zone (allow-query, allow-transfer, also-notify, or a secondary zone's per-primary key) still cites cannot be deleted: the server refuses, names what cites it, and the key stays until those references are removed. Dynamic-update grants for the key are removed with it.`}
          error={deleteError}
          checkLabel={`I understand "${confirmDelete.name}" will be deleted from every BIND9 server in this group on the next config push.`}
          onConfirm={() => {
            setDeleteError(null);
            deleteMut.mutate(confirmDelete.id);
          }}
          onClose={() => setConfirmDelete(null)}
          isPending={deleteMut.isPending}
        />
      )}
      {confirmRotate && (
        <ConfirmDestroyModal
          title="Rotate TSIG Key"
          description={`Generate a new secret for "${confirmRotate.name}"? The old secret stops working immediately on the next BIND9 push — every consuming client must be updated with the new value.`}
          checkLabel={`I understand consumers of "${confirmRotate.name}" will break until reconfigured.`}
          // A rotate deletes nothing: step 2 must not use the delete wording
          // (#3277). The key stays and a new secret replaces the old one.
          confirmTitle="Confirm TSIG Key Rotation"
          warning="The old secret is replaced and stops working on the next config push."
          confirmButtonLabel="Rotate key"
          pendingLabel="Rotating…"
          error={rotateError}
          onConfirm={() => {
            setRotateError(null);
            rotateMut.mutate(confirmRotate.id);
          }}
          onClose={() => {
            setRotateError(null);
            setConfirmRotate(null);
          }}
          isPending={rotateMut.isPending}
        />
      )}
      {revealedSecret && (
        <RevealedSecretModal
          name={revealedSecret.name}
          algorithm={revealedSecret.algorithm}
          secret={revealedSecret.secret}
          action={revealedSecret.action}
          onClose={() => setRevealedSecret(null)}
        />
      )}
    </div>
  );
}

type TSIGKeyModalProps = {
  groupId: string;
  existing?: DNSTSIGKey;
  onClose: () => void;
  onCreated?: (s: { name: string; algorithm: string; secret: string }) => void;
};

// Edit reads the key fresh on open and Save sends only what changed (#3379).
export function TSIGKeyModal(props: TSIGKeyModalProps) {
  const fresh = useFreshRow(props.existing, () =>
    dnsApi
      .listTSIGKeys(props.groupId)
      .then((rows) => rows.find((k) => k.id === props.existing!.id)),
  );
  if (fresh.error)
    return (
      <FreshRowError
        title="Edit TSIG Key"
        error={fresh.error}
        onRetry={fresh.retry}
        onClose={props.onClose}
      />
    );
  if (!fresh.ready) return null;
  return <TSIGKeyModalForm {...props} existing={fresh.row} />;
}

function TSIGKeyModalForm({
  groupId,
  existing,
  onClose,
  onCreated,
}: TSIGKeyModalProps) {
  const qc = useQueryClient();
  const isEdit = !!existing;
  const [name, setName] = useState(existing?.name ?? "");
  const [algorithm, setAlgorithm] = useState(
    existing?.algorithm ?? "hmac-sha256",
  );
  const [purpose, setPurpose] = useState<string>(existing?.purpose ?? "");
  const [notes, setNotes] = useState<string>(existing?.notes ?? "");
  // Optional operator-supplied secret — empty string means "let the server
  // generate one." Only used on the create path.
  const [secret, setSecret] = useState<string>("");

  const generateMut = useMutation({
    mutationFn: () => dnsApi.generateTSIGSecret(groupId, algorithm),
    onSuccess: (r) => setSecret(r.secret),
  });

  const saveMut = useMutation({
    mutationFn: () => {
      if (isEdit && existing) {
        const diff = changedFields(
          {
            name: existing.name,
            algorithm: existing.algorithm,
            purpose: existing.purpose || null,
            notes: existing.notes ?? "",
          },
          { name, algorithm, purpose: purpose || null, notes },
        );
        if (Object.keys(diff).length === 0) return Promise.resolve(existing);
        return dnsApi.updateTSIGKey(groupId, existing.id, diff);
      }
      return dnsApi.createTSIGKey(groupId, {
        name,
        algorithm,
        secret: secret.trim() || null,
        purpose: purpose || null,
        notes,
      });
    },
    onSuccess: (key) => {
      qc.invalidateQueries({ queryKey: ["dns-tsig-keys", groupId] });
      if (!isEdit && key.secret && onCreated) {
        onCreated({
          name: key.name,
          algorithm: key.algorithm,
          secret: key.secret,
        });
      } else {
        onClose();
      }
    },
  });

  return (
    <Modal
      title={isEdit ? `Edit ${existing!.name}` : "New TSIG Key"}
      onClose={onClose}
    >
      <div className="space-y-3 text-sm">
        <div>
          <label
            htmlFor="dnspage-name"
            className="mb-0.5 block text-xs font-medium"
          >
            Name
          </label>
          <input
            id="dnspage-name"
            type="text"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. tsig-update.spatium.local."
            className="w-full rounded border bg-background px-2 py-1 text-xs font-mono"
          />
          <p className="mt-0.5 text-[11px] text-muted-foreground">
            RFC 1035 dotted ASCII label. Lower-case letters, digits, dots,
            dashes. The convention is to end with a trailing dot (FQDN).
          </p>
        </div>
        <div>
          <label
            htmlFor="dnspage-algorithm"
            className="mb-0.5 block text-xs font-medium"
          >
            Algorithm
          </label>
          <select
            id="dnspage-algorithm"
            value={algorithm}
            onChange={(e) => setAlgorithm(e.target.value)}
            className="w-full rounded border bg-background px-2 py-1 text-xs"
          >
            {[
              "hmac-sha1",
              "hmac-sha224",
              "hmac-sha256",
              "hmac-sha384",
              "hmac-sha512",
            ].map((a) => (
              <option key={a} value={a}>
                {a}
              </option>
            ))}
          </select>
          <p className="mt-0.5 text-[11px] text-muted-foreground">
            BIND9 + dnspython both default to <code>hmac-sha256</code>. Older
            clients may still need <code>hmac-sha1</code>.
          </p>
        </div>
        {!isEdit && (
          <div>
            <label
              htmlFor="dnspage-secret-optional"
              className="mb-0.5 block text-xs font-medium"
            >
              Secret (optional)
            </label>
            <div className="flex items-center gap-2">
              <input
                id="dnspage-secret-optional"
                type="text"
                value={secret}
                onChange={(e) => setSecret(e.target.value)}
                placeholder="Leave blank to generate"
                className="flex-1 rounded border bg-background px-2 py-1 text-xs font-mono"
              />
              <button
                type="button"
                onClick={() => generateMut.mutate()}
                disabled={generateMut.isPending}
                className="rounded border px-2 py-1 text-xs hover:bg-muted/50 disabled:opacity-50"
              >
                Generate
              </button>
            </div>
            <p className="mt-0.5 text-[11px] text-muted-foreground">
              Base64-encoded random bytes. Leave blank to have the server
              generate one of the right size for the chosen algorithm.
            </p>
          </div>
        )}
        <div>
          <label
            htmlFor="dnspage-purpose-optional"
            className="mb-0.5 block text-xs font-medium"
          >
            Purpose (optional)
          </label>
          <input
            id="dnspage-purpose-optional"
            type="text"
            value={purpose}
            onChange={(e) => setPurpose(e.target.value)}
            placeholder="e.g. nsupdate, axfr-pull"
            className="w-full rounded border bg-background px-2 py-1 text-xs"
          />
        </div>
        <div>
          <label
            htmlFor="dnspage-notes"
            className="mb-0.5 block text-xs font-medium"
          >
            Notes
          </label>
          <textarea
            id="dnspage-notes"
            value={notes}
            onChange={(e) => setNotes(e.target.value)}
            rows={2}
            className="w-full rounded border bg-background px-2 py-1 text-xs"
            placeholder="What is this key for?"
          />
        </div>
        {saveMut.isError && (
          <FormError>{formatApiError(saveMut.error, "Save failed")}</FormError>
        )}
        <div className="flex justify-end gap-2 pt-1">
          <button
            type="button"
            onClick={onClose}
            className="rounded border px-3 py-1.5 text-xs hover:bg-muted/50"
          >
            Cancel
          </button>
          <button
            type="button"
            onClick={() => saveMut.mutate()}
            disabled={saveMut.isPending || !name.trim()}
            className="rounded bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            {saveMut.isPending ? "Saving…" : isEdit ? "Save" : "Create"}
          </button>
        </div>
      </div>
    </Modal>
  );
}

export function RevealedSecretModal({
  name,
  algorithm,
  secret,
  action,
  onClose,
}: {
  name: string;
  algorithm: string;
  secret: string;
  action: "created" | "rotated";
  onClose: () => void;
}) {
  // #3222 — the plaintext is shown once; closing before copying it loses it.
  const secrets = useMemo(() => [secret], [secret]);
  const guard = useSecretCloseGuard({ onClose, secrets, noun: "secret" });
  return (
    <>
      <Modal title="Copy this secret now" onClose={guard.requestClose}>
        <div className="space-y-3 text-sm" {...guard.copyProps}>
          <p className="text-xs text-muted-foreground">
            This is the only time the plaintext secret for{" "}
            <code className="font-mono">{name}</code> will be shown. Copy it
            into your <code>nsupdate</code> client / secondary-server config
            before closing. SpatiumDDI keeps it encrypted at rest (it has to, to
            sign DNS updates), but the UI never shows it again — rotate the key
            to get a new one.
          </p>
          <div className="rounded border bg-muted/30 p-3 font-mono text-xs">
            <div className="mb-1 text-muted-foreground">{algorithm}</div>
            <div className="break-all">{secret}</div>
          </div>
          <button
            type="button"
            onClick={async () => {
              if (await copyToClipboard(secret)) guard.markTaken();
            }}
            className="inline-flex items-center gap-1.5 rounded border px-2 py-1 text-xs hover:bg-muted/50"
          >
            <Copy className="h-3 w-3" /> Copy secret
          </button>
          <p className="text-[11px] text-muted-foreground">
            Key {action} • The new value will reach BIND9 servers on the next
            ConfigBundle long-poll (typically within seconds).
          </p>
          <div className="flex justify-end pt-1">
            <button
              type="button"
              onClick={guard.requestClose}
              className="rounded bg-primary px-3 py-1.5 text-xs font-medium text-primary-foreground hover:bg-primary/90"
            >
              I have copied it
            </button>
          </div>
        </div>
      </Modal>
      {guard.confirm}
    </>
  );
}

// ── Options Tab ───────────────────────────────────────────────────────────────

/** Trust anchors for ``dnssec-validation yes`` (#3572). Adds and deletes go
 *  straight to the API (they are their own rows, not part of the options
 *  PUT); the server holds every rule, this only pre-checks the obvious. */
function TrustAnchorEditor({
  groupId,
  anchors,
  locked,
  canWrite,
}: {
  groupId: string;
  anchors: DNSTrustAnchor[];
  locked: boolean;
  canWrite: boolean;
}) {
  const singlePress = useSinglePress();
  const qc = useQueryClient();
  const [zone, setZone] = useState(".");
  const [algorithm, setAlgorithm] = useState("8");
  const [keyTag, setKeyTag] = useState("");
  const [publicKey, setPublicKey] = useState("");
  const [initialKey, setInitialKey] = useState(true);
  const [localErr, setLocalErr] = useState<string | null>(null);
  const refresh = () =>
    qc.invalidateQueries({ queryKey: ["dns-options", groupId] });
  const addMut = useMutation({
    mutationFn: (d: Omit<DNSTrustAnchor, "id" | "added_at">) =>
      dnsApi.addTrustAnchor(groupId, d),
    // #6914: emptied at the press, put back if refused.
    onMutate: () => {
      setKeyTag("");
      setPublicKey("");
    },
    onSuccess: refresh,
    onError: (_e, sent) => {
      setKeyTag(putBack(String(sent.key_tag)));
      setPublicKey(putBack(sent.public_key));
    },
  });
  const delMut = useMutation({
    mutationFn: (id: string) => dnsApi.deleteTrustAnchor(groupId, id),
    onSuccess: refresh,
  });
  function add() {
    setLocalErr(null);
    const tag = Number(keyTag);
    if (
      keyTag.trim() === "" ||
      !Number.isInteger(tag) ||
      tag < 0 ||
      tag > 65535
    )
      return setLocalErr("Key tag must be a whole number from 0 to 65535.");
    const alg = Number(algorithm);
    if (!Number.isInteger(alg) || alg < 1 || alg > 255)
      return setLocalErr(
        "Algorithm must be a DNSSEC algorithm number (1-255).",
      );
    if (!/^[A-Za-z0-9+/\s]+={0,2}$/.test(publicKey.trim()))
      return setLocalErr("Public key must be the base64 DNSKEY public key.");
    addMut.mutate({
      zone_name: zone.trim() || ".",
      algorithm: alg,
      key_tag: tag,
      public_key: publicKey.trim(),
      is_initial_key: initialKey,
    });
  }
  const err =
    localErr ??
    (addMut.isError
      ? formatApiError(addMut.error, "Could not add the anchor")
      : null);
  return (
    <div className="space-y-2 border-t pt-3" data-testid="trust-anchors">
      <h5 className="text-xs font-medium">Trust anchors (BIND9)</h5>
      {anchors.length === 0 ? (
        <p className="text-xs text-muted-foreground">No trust anchors.</p>
      ) : (
        <ul className="space-y-1">
          {anchors.map((a) => (
            <li
              key={a.id}
              className="flex items-center justify-between gap-2 rounded border px-2 py-1 text-xs"
            >
              <span className="min-w-0 break-all">
                <span className="font-mono">{a.zone_name}</span> · alg{" "}
                {a.algorithm} · tag {a.key_tag} ·{" "}
                {a.is_initial_key ? "initial-key" : "static-key"}
              </span>
              <button
                type="button"
                aria-label={`Delete trust anchor ${a.zone_name} ${a.key_tag}`}
                disabled={delMut.isPending || !canWrite}
                {...permissionGate(canWrite, NEEDS_SUPERADMIN)}
                onClick={(ev) => singlePress(ev, () => delMut.mutate(a.id))}
                className="text-destructive hover:underline disabled:opacity-50"
              >
                Delete
              </button>
            </li>
          ))}
        </ul>
      )}
      {delMut.isError && (
        <FormError>{formatApiError(delMut.error, "Delete failed")}</FormError>
      )}
      {locked ? (
        <p className="text-xs text-muted-foreground">
          Only BIND9 applies trust anchors; this group has a server that would
          ignore them, so none can be added.
        </p>
      ) : (
        <div className="space-y-2">
          <div className="grid grid-cols-3 gap-2">
            <Field label="Zone">
              <input
                className={inputCls}
                value={zone}
                onChange={(e) => setZone(e.target.value)}
                placeholder="."
              />
            </Field>
            <Field label="Algorithm">
              <input
                type="number"
                min={1}
                max={255}
                className={inputCls}
                value={algorithm}
                onChange={(e) => setAlgorithm(e.target.value)}
              />
            </Field>
            <Field label="Key tag">
              <input
                type="number"
                min={0}
                max={65535}
                className={inputCls}
                value={keyTag}
                onChange={(e) => setKeyTag(e.target.value)}
              />
            </Field>
          </div>
          <Field label="Public key (base64 DNSKEY)">
            <textarea
              className={inputCls}
              rows={2}
              value={publicKey}
              onChange={(e) => setPublicKey(e.target.value)}
            />
          </Field>
          <label className="flex items-center gap-2 text-xs">
            <input
              type="checkbox"
              className="h-4 w-4"
              checked={initialKey}
              onChange={(e) => setInitialKey(e.target.checked)}
            />
            initial-key (RFC 5011 managed; required for the root zone)
          </label>
          {err && <FormError>{err}</FormError>}
          <button
            type="button"
            disabled={addMut.isPending || !canWrite}
            {...permissionGate(canWrite, NEEDS_SUPERADMIN)}
            onClick={add}
            className="rounded-md border px-3 py-1 text-xs hover:bg-muted disabled:opacity-50"
          >
            {addMut.isPending ? "Adding…" : "Add trust anchor"}
          </button>
        </div>
      )}
    </div>
  );
}

const OPTIONS_RELOAD_HINT =
  "Press Load current options to see the stored lists (your unsaved changes here are dropped), then make your change again.";

export function OptionsTab({ groupId }: { groupId: string }) {
  const qc = useQueryClient();
  // Server options take a superadmin (dns/router.py).
  const { isSuperadmin } = useDnsGrants();
  // The certificate pointer below is worded by the store's own write gate
  // (CertificatesTab `writeGate`), not by this tab's superadmin gate (#5391).
  const certPerms = usePermissions();
  const canManageCerts =
    certPerms.can("admin", "appliance") ||
    certPerms.can("write", "certificate_store");
  // Read again on every open (#3739): the cached copy may predate another
  // client's change, and the form is filled from this read, not the cache.
  const {
    data: opts,
    isFetching,
    isError: optsError,
    error: optsErrorValue,
  } = useQuery({
    queryKey: ["dns-options", groupId],
    queryFn: () => dnsApi.getOptions(groupId),
    refetchOnMount: "always",
  });
  // Certificate picker for the DoT/DoH listeners (issue #50). Shares the
  // appliance cert store with the web UI cert + the ACME client, so the
  // operator issues once and points both at it. Reading it takes ``read`` on
  // ``certificate_store`` (#3067); a 403 is said under the picker rather than
  // shown as an empty store.
  // #5070 — the Let's Encrypt half of the pointer below needs the
  // security.certificates module, which an operator can turn off.
  const acmeOn = useModuleOn("security.certificates");
  const { data: certs, error: certsError } = useQuery({
    queryKey: ["appliance-tls-certs"],
    queryFn: () => applianceTlsApi.list(),
    retry: false,
  });
  // #5071 — the store is managed on the top-level Certificates page, the
  // same on every install type, so no install-type lookup is needed here.

  // The group's servers, for the value-specific rules below (Technitium's
  // forward policy and TLS hostname, BIND9's trust-anchor requirement).
  const { data: groupServers = [] } = useQuery({
    queryKey: ["dns-servers", groupId],
    queryFn: () => dnsApi.listServers(groupId),
  });
  const techUnsupported = groupServers.some((s) => s.driver === "technitium");
  // #4562: which options the group's drivers apply comes from the API's
  // per-driver table (``option_support`` on the options response), not from a
  // copy kept here. ``locked`` = a driver does not apply the option and the
  // stored value already does nothing, so the control is disabled; a stored
  // value that would be ignored stays editable so it can be cleared.
  const support = opts?.option_support ?? {};
  const lock = (field: string) => support[field]?.locked ?? false;
  const supportNote = (fields: string[], states: string[]) => {
    const lines = Array.from(
      new Set(
        fields
          .map((f) => support[f])
          .filter((e) => e && states.includes(e.state))
          .map(
            (e) =>
              `This group has a ${e!.drivers.join(" / ")} server: ${e!.note}.`,
          ),
      ),
    );
    return lines.map((line) => (
      <p key={line} className="text-xs text-muted-foreground">
        {line}
      </p>
    ));
  };
  // Every limit of the named options, or only the ones not applied at all
  // (where the card already explains a partial one in more detail).
  const note = (...fields: string[]) =>
    supportNote(fields, ["not_applied", "partial"]);
  const noteUnapplied = (...fields: string[]) =>
    supportNote(fields, ["not_applied"]);
  // #1764: with forwarders set Technitium never falls back to recursion
  // ('only'), so 'first' is not offered unless it is what is stored.
  const forwardFirstLocked =
    techUnsupported && opts?.forward_policy !== "first";
  // #3560: BIND9 9.20 will not load ``dnssec-validation yes`` without a
  // trust anchor, so the API refuses the change on a group that renders
  // BIND9 (an empty group counts). Offered only once an anchor exists; a
  // group already stored at ``yes`` keeps the option so it can be re-saved.
  const rendersBind9 =
    groupServers.length === 0 || groupServers.some((s) => s.driver === "bind9");
  const dnssecYesLocked =
    rendersBind9 &&
    (opts?.trust_anchors?.length ?? 0) === 0 &&
    opts?.dnssec_validation !== "yes";
  // Trust anchors are rendered by BIND9 only (#2266).
  const anchorsLocked = groupServers.some((s) => s.driver !== "bind9");
  const lockTitle = (field: string) =>
    lock(field)
      ? `Not applied by ${support[field].drivers.join(" / ")}: ${support[field].note}.`
      : undefined;

  const [forwardersEnabled, setForwardersEnabled] = useState(false);
  const [forwarders, setForwarders] = useState("");
  const [forwardPolicy, setForwardPolicy] = useState("first");
  const [recursionEnabled, setRecursionEnabled] = useState(true);
  const [allowRecursion, setAllowRecursion] = useState(
    "localhost, localnets, 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, fc00::/7, fe80::/10",
  );
  const [dnssecValidation, setDnssecValidation] = useState("auto");
  const [trustAnchorTelemetry, setTrustAnchorTelemetry] = useState(false);
  const [notifyEnabled, setNotifyEnabled] = useState("yes");
  const [allowQuery, setAllowQuery] = useState("any");
  const [allowTransfer, setAllowTransfer] = useState("none");
  // #3572 — the BIND9 settings the API accepted but the form never showed.
  const [alsoNotify, setAlsoNotify] = useState("");
  const [allowNotify, setAllowNotify] = useState("");
  const [allowQueryCache, setAllowQueryCache] = useState(
    "localhost, localnets",
  );
  const [blackhole, setBlackhole] = useState("");
  const [updateForwarding, setUpdateForwarding] = useState("");
  const [queryLogEnabled, setQueryLogEnabled] = useState(false);
  const [responseLogEnabled, setResponseLogEnabled] = useState(false);
  const [queryLogSampleRate, setQueryLogSampleRate] = useState("1");
  const [queryLogChannel, setQueryLogChannel] = useState("file");
  const [queryLogFile, setQueryLogFile] = useState(
    "/var/log/named/queries.log",
  );
  const [queryLogSeverity, setQueryLogSeverity] = useState("info");
  // RRL + amplification (issue #146). Optional numerics held as strings so
  // "" round-trips to null.
  const [rrlEnabled, setRrlEnabled] = useState(false);
  const [rrlRps, setRrlRps] = useState(15);
  const [rrlWindow, setRrlWindow] = useState(15);
  const [rrlSlip, setRrlSlip] = useState(2);
  const [rrlQpsScale, setRrlQpsScale] = useState("");
  const [rrlExempt, setRrlExempt] = useState("");
  const [rrlLogOnly, setRrlLogOnly] = useState(false);
  const [minimalResponses, setMinimalResponses] = useState(false);
  const [tcpClients, setTcpClients] = useState("");
  const [clientsPerQuery, setClientsPerQuery] = useState("");
  const [maxClientsPerQuery, setMaxClientsPerQuery] = useState("");
  const [recursiveClients, setRecursiveClients] = useState("");
  const [serveStale, setServeStale] = useState(false);
  const [staleAnswerTtl, setStaleAnswerTtl] = useState("");
  const [maxStaleTtl, setMaxStaleTtl] = useState("");
  const [ixfrFromDifferences, setIxfrFromDifferences] = useState("");
  const [maxJournalSize, setMaxJournalSize] = useState("");
  const [notifyDefer, setNotifyDefer] = useState("");
  const [staleRefreshTime, setStaleRefreshTime] = useState("");
  const [maxRecursionQueries, setMaxRecursionQueries] = useState("");
  const [maxQueryCount, setMaxQueryCount] = useState("");
  // dnsdist front for PowerDNS (#146 Phase 2).
  const [dnsdistEnabled, setDnsdistEnabled] = useState(false);
  const [dnsdistMaxQps, setDnsdistMaxQps] = useState("");
  const [dnsdistAction, setDnsdistAction] = useState("truncate");
  const [dnsdistDynblockQps, setDnsdistDynblockQps] = useState("");
  const [dnsdistDynblockSeconds, setDnsdistDynblockSeconds] = useState(60);
  // Encrypted transports (issue #50).
  const [dotEnabled, setDotEnabled] = useState(false);
  const [dotPort, setDotPort] = useState(853);
  const [allowTransferTlsOnly, setAllowTransferTlsOnly] = useState(false);
  const [dohEnabled, setDohEnabled] = useState(false);
  const [dohPort, setDohPort] = useState(443);
  const [dohPath, setDohPath] = useState("/dns-query");
  // DoQ (#741) — Technitium only. UDP, so it may share dot_port's number.
  const [doqEnabled, setDoqEnabled] = useState(false);
  const [doqPort, setDoqPort] = useState(853);
  const [tlsCertificateId, setTlsCertificateId] = useState("");
  const [forwardTransport, setForwardTransport] = useState("do53");
  const [forwardTlsHostname, setForwardTlsHostname] = useState("");
  const [forwardTlsVerify, setForwardTlsVerify] = useState(true);
  const [dnstap, setDnstap] = useState<DnstapForm>(() => dnstapForm(null));
  const [dirty, setDirty] = useState(false);
  const [saved, setSaved] = useState(false);
  // The options the form was last filled from. A Save sends only what differs
  // from it (#3739), so an option the operator did not touch stays as another
  // client stored it. Fill from a settled read only (not the stale cache a
  // refetch is about to replace), and again when a later read arrives
  // (header Refresh, own Save) unless the operator has unsaved edits.
  const [filledFrom, setFilledFrom] = useState<DNSServerOptions | null>(null);
  // A Save refused because a list it would send moved since the fill (#5179),
  // and whether that check's re-read is still in flight.
  const [staleMsg, setStaleMsg] = useState<string | null>(null);
  const [checking, setChecking] = useState(false);

  // Fill every field from one stored row and make it the next Save's
  // baseline. Used for a settled read and for the answer to our own Save.
  function fillFrom(o: DNSServerOptions) {
    setForwardersEnabled(o.forwarders.length > 0);
    setForwarders(o.forwarders.join("\n"));
    setForwardPolicy(o.forward_policy);
    setRecursionEnabled(o.recursion_enabled);
    setAllowRecursion(o.allow_recursion.join(", "));
    setDnssecValidation(o.dnssec_validation);
    setTrustAnchorTelemetry(o.trust_anchor_telemetry ?? false);
    setNotifyEnabled(o.notify_enabled);
    setAllowQuery(o.allow_query.join(", "));
    setAllowTransfer(o.allow_transfer.join(", "));
    setAlsoNotify((o.also_notify ?? []).join(", "));
    setAllowNotify((o.allow_notify ?? []).join(", "));
    setAllowQueryCache((o.allow_query_cache ?? []).join(", "));
    setBlackhole((o.blackhole ?? []).join(", "));
    setUpdateForwarding((o.allow_update_forwarding ?? []).join(", "));
    setQueryLogEnabled(o.query_log_enabled);
    setResponseLogEnabled(o.response_log_enabled);
    setQueryLogSampleRate(String(o.query_log_sample_rate ?? 1));
    setQueryLogChannel(o.query_log_channel);
    setQueryLogFile(o.query_log_file);
    setQueryLogSeverity(o.query_log_severity);
    setDnstap(dnstapForm(o.dnstap));
    setRrlEnabled(o.rrl_enabled);
    setRrlRps(o.rrl_responses_per_second);
    setRrlWindow(o.rrl_window);
    setRrlSlip(o.rrl_slip);
    setRrlQpsScale(o.rrl_qps_scale?.toString() ?? "");
    setRrlExempt(o.rrl_exempt_clients.join(", "));
    setRrlLogOnly(o.rrl_log_only);
    setMinimalResponses(o.minimal_responses);
    setTcpClients(o.tcp_clients?.toString() ?? "");
    setClientsPerQuery(o.clients_per_query?.toString() ?? "");
    setMaxClientsPerQuery(o.max_clients_per_query?.toString() ?? "");
    setRecursiveClients(o.recursive_clients?.toString() ?? "");
    setServeStale(o.serve_stale_enabled);
    setStaleAnswerTtl(o.stale_answer_ttl?.toString() ?? "");
    setMaxStaleTtl(o.max_stale_ttl?.toString() ?? "");
    setIxfrFromDifferences(o.ixfr_from_differences ?? "");
    setMaxJournalSize(o.max_journal_size?.toString() ?? "");
    setNotifyDefer(o.notify_defer?.toString() ?? "");
    setStaleRefreshTime(o.stale_refresh_time?.toString() ?? "");
    setMaxRecursionQueries(o.max_recursion_queries?.toString() ?? "");
    setMaxQueryCount(o.max_query_count?.toString() ?? "");
    setDnsdistEnabled(o.dnsdist_enabled);
    setDnsdistMaxQps(o.dnsdist_max_qps_per_client?.toString() ?? "");
    setDnsdistAction(o.dnsdist_action);
    setDnsdistDynblockQps(o.dnsdist_dynblock_qps?.toString() ?? "");
    setDnsdistDynblockSeconds(o.dnsdist_dynblock_seconds);
    setDotEnabled(o.dot_enabled);
    setDotPort(o.dot_port);
    setAllowTransferTlsOnly(o.allow_transfer_tls_only ?? false);
    setDohEnabled(o.doh_enabled);
    setDohPort(o.doh_port);
    setDoqEnabled(o.doq_enabled ?? false);
    setDoqPort(o.doq_port ?? 853);
    setDohPath(o.doh_path);
    setTlsCertificateId(o.tls_certificate_id ?? "");
    setForwardTransport(o.forward_transport);
    setForwardTlsHostname(o.forward_tls_hostname ?? "");
    setForwardTlsVerify(o.forward_tls_verify);
    setFilledFrom(o);
  }

  if (opts && !isFetching && opts !== filledFrom && (!dirty || !filledFrom)) {
    fillFrom(opts);
  }

  const saveMut = useMutation({
    mutationFn: (d: Record<string, unknown>) =>
      dnsApi.updateOptions(groupId, d),
    onSuccess: (stored) => {
      // The stored options are the next Save's baseline, so an edit made
      // before the refetch lands is not refused as another client's change
      // to a list this Save wrote (#5179).
      // The cache gets the same object, so the fill does not run again from
      // the pre-save read while the refetch is pending. The form is filled
      // from the stored row too: a Save sends only its changed lists, so the
      // answer can carry another client's change to a list this tab still
      // shows as it was, and leaving the field stale would make the next Save
      // put that list back. The refetch usually answers the same data, so
      // TanStack keeps the cached object and the fill above never re-runs.
      fillFrom(
        qc.setQueryData<DNSServerOptions>(["dns-options", groupId], stored) ??
          stored,
      );
      qc.invalidateQueries({ queryKey: ["dns-options", groupId] });
      setDirty(false);
      setSaved(true);
      setTimeout(() => setSaved(false), 2000);
    },
  });

  function list(s: string) {
    return s
      .split(/[,\n]+/)
      .map((x) => x.trim())
      .filter(Boolean);
  }

  // "" → null (clear), else the parsed number. Used for the optional RRL /
  // amplification numerics.
  function numOrNull(s: string): number | null {
    const t = s.trim();
    return t === "" ? null : Number(t);
  }

  // For the REQUIRED RRL numerics: a blank/invalid input must not silently
  // coerce to 0 (Number("") === 0). slip=0 is a valid-but-different BIND
  // behavior; rps/window=0 fail server validation. Fall back to the BIND
  // default instead.
  function numOrDefault(raw: string, dflt: number): number {
    const n = Number(raw);
    return raw.trim() === "" || Number.isNaN(n) ? dflt : n;
  }

  // ── Resolver presets (issue #877) ──────────────────────────────────
  const { data: presetCatalog } = useQuery({
    queryKey: ["dns", "forwarder-presets"],
    queryFn: () => dnsApi.forwarderPresets(),
    // Static catalogue shipped with the release — refetching it is pointless.
    staleTime: Infinity,
  });

  const presetsByProvider = useMemo(() => {
    const grouped = new Map<string, ResolverPreset[]>();
    for (const p of presetCatalog?.presets ?? []) {
      const bucket = grouped.get(p.provider);
      if (bucket) bucket.push(p);
      else grouped.set(p.provider, [p]);
    }
    return [...grouped.entries()];
  }, [presetCatalog]);

  /** Which catalogued upstream the current forwarder list resolves to, or
   *  null when it is empty, custom, or mixed. Drives both the DoT nudge and
   *  the hostname advisory below. */
  const appliedPreset = useMemo(() => {
    const presets = presetCatalog?.presets ?? [];
    if (!presets.length) return null;
    const addresses = list(forwarders).map((f) =>
      f.split("@")[0].trim().toLowerCase(),
    );
    if (!addresses.length) return null;
    const matched = new Set<string>();
    for (const addr of addresses) {
      const hit = presets.find((p) =>
        [...p.ipv4, ...p.ipv6].some((a) => a.toLowerCase() === addr),
      );
      if (hit) matched.add(hit.id);
    }
    if (matched.size !== 1) return null;
    return presets.find((p) => p.id === [...matched][0]) ?? null;
  }, [presetCatalog, forwarders]);

  /** Advisory, not a block: providers put several names in one certificate
   *  (Cloudflare's covers one.one.one.one as well as cloudflare-dns.com) and
   *  the catalogue records only the canonical one, so a mismatch is worth
   *  flagging but not worth refusing. The API separately hard-refuses the
   *  unambiguous case — forwarders spanning two certificate names. */
  const forwarderHostnameHint = useMemo(() => {
    // Applies to every encrypted transport, not just tls: https and quic
    // address the upstream BY NAME and the API requires a hostname for
    // them unconditionally, so a wrong one there is at least as
    // fail-closed as it is on DoT. Only opportunistic DoT (verify off)
    // and plaintext do53 authenticate nothing and need no opinion.
    if (forwardTransport === "do53") return null;
    if (forwardTransport === "tls" && !forwardTlsVerify) return null;
    if (!appliedPreset) return null;
    const typed = forwardTlsHostname.trim().toLowerCase();
    if (!typed || typed === appliedPreset.tls_hostname.toLowerCase())
      return null;
    return `These forwarders are ${appliedPreset.name}, which documents its encrypted-DNS hostname as ${appliedPreset.tls_hostname} — not ${forwardTlsHostname.trim()}. If that name is not on the upstream's certificate, every query will fail closed with SERVFAIL.`;
  }, [forwardTransport, forwardTlsVerify, forwardTlsHostname, appliedPreset]);

  /** Caveats worth showing about the selected upstream — its own documented
   *  quirks, plus the one interaction the operator cannot see coming. */
  const presetAdvisories = useMemo(() => {
    if (!appliedPreset) return [];
    const out: string[] = [];
    // An upstream that answers a forged address for a blocked name produces
    // bogus data for a SIGNED name, so validating downstream turns the
    // block into SERVFAIL. That is the same fail-closed symptom this
    // feature exists to prevent, arriving from the opposite direction —
    // and nothing in either setting hints at the interaction.
    if (
      appliedPreset.blocking_method === "forged_address" &&
      dnssecValidation !== "no"
    ) {
      out.push(
        `${appliedPreset.name} answers blocked names with a forged address rather than NXDOMAIN. With DNSSEC validation on, a blocked name that is signed validates as bogus and returns SERVFAIL instead of the block. Quad9 avoids this by answering NXDOMAIN.`,
      );
    }
    if (appliedPreset.notes) out.push(appliedPreset.notes);
    return out;
  }, [appliedPreset, dnssecValidation]);

  const [presetIncludeV6, setPresetIncludeV6] = useState(false);

  function applyResolverPreset(id: string) {
    const preset = (presetCatalog?.presets ?? []).find((p) => p.id === id);
    if (!preset) return;
    const addresses = presetIncludeV6
      ? [...preset.ipv4, ...preset.ipv6]
      : [...preset.ipv4];
    setForwarders(addresses.join("\n"));
    // Always fill the hostname, even on do53: it costs nothing, and it means
    // switching to DoT later is one click rather than a lookup.
    setForwardTlsHostname(preset.tls_hostname);
    // Upstreams that refuse plaintext 53 get switched over rather than left
    // in a state the API will reject on save — do53 here is not a weaker
    // choice, it is a broken one.
    if (preset.requires_encrypted && forwardTransport === "do53") {
      setForwardTransport("tls");
      setForwardTlsVerify(true);
    }
    setDirty(true);
  }

  function save() {
    const body = {
      forwarders: forwardersEnabled ? list(forwarders) : [],
      forward_policy: forwardPolicy,
      recursion_enabled: recursionEnabled,
      allow_recursion: list(allowRecursion),
      dnssec_validation: dnssecValidation,
      trust_anchor_telemetry: trustAnchorTelemetry,
      notify_enabled: notifyEnabled,
      allow_query: list(allowQuery),
      allow_transfer: list(allowTransfer),
      also_notify: list(alsoNotify),
      allow_notify: list(allowNotify),
      allow_query_cache: list(allowQueryCache),
      blackhole: list(blackhole),
      allow_update_forwarding: list(updateForwarding),
      query_log_enabled: queryLogEnabled,
      // Only meaningful with query logging on; the API 422s the other
      // combination, so never send it (#914).
      response_log_enabled: queryLogEnabled && responseLogEnabled,
      query_log_sample_rate: Math.max(
        1,
        Math.floor(Number(queryLogSampleRate)) || 1,
      ),
      query_log_channel: queryLogChannel,
      query_log_file: queryLogFile,
      query_log_severity: queryLogSeverity,
      dnstap: dnstapBody(dnstap, filledFrom?.dnstap),
      rrl_enabled: rrlEnabled,
      rrl_responses_per_second: rrlRps,
      rrl_window: rrlWindow,
      rrl_slip: rrlSlip,
      rrl_qps_scale: numOrNull(rrlQpsScale),
      rrl_exempt_clients: list(rrlExempt),
      rrl_log_only: rrlLogOnly,
      minimal_responses: minimalResponses,
      tcp_clients: numOrNull(tcpClients),
      clients_per_query: numOrNull(clientsPerQuery),
      max_clients_per_query: numOrNull(maxClientsPerQuery),
      recursive_clients: numOrNull(recursiveClients),
      serve_stale_enabled: serveStale,
      stale_answer_ttl: numOrNull(staleAnswerTtl),
      max_stale_ttl: numOrNull(maxStaleTtl),
      ixfr_from_differences: ixfrFromDifferences || null,
      max_journal_size: numOrNull(maxJournalSize),
      notify_defer: numOrNull(notifyDefer),
      stale_refresh_time: numOrNull(staleRefreshTime),
      max_recursion_queries: numOrNull(maxRecursionQueries),
      max_query_count: numOrNull(maxQueryCount),
      dnsdist_enabled: dnsdistEnabled,
      dnsdist_max_qps_per_client: numOrNull(dnsdistMaxQps),
      dnsdist_action: dnsdistAction,
      dnsdist_dynblock_qps: numOrNull(dnsdistDynblockQps),
      dnsdist_dynblock_seconds: dnsdistDynblockSeconds,
      dot_enabled: dotEnabled,
      dot_port: dotPort,
      allow_transfer_tls_only: dotEnabled && allowTransferTlsOnly,
      doh_enabled: dohEnabled,
      doh_port: dohPort,
      doh_path: dohPath.trim() || "/dns-query",
      doq_enabled: doqEnabled,
      doq_port: doqPort,
      // "" is the "no cert linked" shape; send explicit null so the server's
      // exclude_none re-injection clears the column instead of dropping it.
      tls_certificate_id: tlsCertificateId || null,
      forward_transport: forwardTransport,
      forward_tls_hostname: forwardTlsHostname.trim() || null,
      forward_tls_verify: forwardTlsVerify,
    };
    // Send only what changed (#3739). The baseline is the fill-time read run
    // through the same shaping, so a field left alone compares equal.
    if (!filledFrom) return;
    const optsWas = (o: DNSServerOptions) => ({
      forwarders: o.forwarders,
      forward_policy: o.forward_policy,
      recursion_enabled: o.recursion_enabled,
      allow_recursion: o.allow_recursion,
      dnssec_validation: o.dnssec_validation,
      trust_anchor_telemetry: o.trust_anchor_telemetry ?? false,
      notify_enabled: o.notify_enabled,
      allow_query: o.allow_query,
      allow_transfer: o.allow_transfer,
      also_notify: o.also_notify ?? [],
      allow_notify: o.allow_notify ?? [],
      allow_query_cache: o.allow_query_cache ?? [],
      blackhole: o.blackhole ?? [],
      allow_update_forwarding: o.allow_update_forwarding ?? [],
      query_log_enabled: o.query_log_enabled,
      response_log_enabled: o.query_log_enabled && o.response_log_enabled,
      query_log_sample_rate: o.query_log_sample_rate ?? 1,
      query_log_channel: o.query_log_channel,
      query_log_file: o.query_log_file,
      query_log_severity: o.query_log_severity,
      dnstap: dnstapBody(dnstapForm(o.dnstap), o.dnstap),
      rrl_enabled: o.rrl_enabled,
      rrl_responses_per_second: o.rrl_responses_per_second,
      rrl_window: o.rrl_window,
      rrl_slip: o.rrl_slip,
      rrl_qps_scale: o.rrl_qps_scale ?? null,
      rrl_exempt_clients: o.rrl_exempt_clients,
      rrl_log_only: o.rrl_log_only,
      minimal_responses: o.minimal_responses,
      tcp_clients: o.tcp_clients ?? null,
      clients_per_query: o.clients_per_query ?? null,
      max_clients_per_query: o.max_clients_per_query ?? null,
      recursive_clients: o.recursive_clients ?? null,
      serve_stale_enabled: o.serve_stale_enabled,
      stale_answer_ttl: o.stale_answer_ttl ?? null,
      max_stale_ttl: o.max_stale_ttl ?? null,
      ixfr_from_differences: o.ixfr_from_differences ?? null,
      max_journal_size: o.max_journal_size ?? null,
      notify_defer: o.notify_defer ?? null,
      stale_refresh_time: o.stale_refresh_time ?? null,
      max_recursion_queries: o.max_recursion_queries ?? null,
      max_query_count: o.max_query_count ?? null,
      dnsdist_enabled: o.dnsdist_enabled,
      dnsdist_max_qps_per_client: o.dnsdist_max_qps_per_client ?? null,
      dnsdist_action: o.dnsdist_action,
      dnsdist_dynblock_qps: o.dnsdist_dynblock_qps ?? null,
      dnsdist_dynblock_seconds: o.dnsdist_dynblock_seconds,
      dot_enabled: o.dot_enabled,
      dot_port: o.dot_port,
      allow_transfer_tls_only: o.allow_transfer_tls_only ?? false,
      doh_enabled: o.doh_enabled,
      doh_port: o.doh_port,
      doh_path: o.doh_path.trim() || "/dns-query",
      doq_enabled: o.doq_enabled ?? false,
      doq_port: o.doq_port ?? 853,
      tls_certificate_id: o.tls_certificate_id ?? null,
      forward_transport: o.forward_transport,
      forward_tls_hostname: o.forward_tls_hostname?.trim() || null,
      forward_tls_verify: o.forward_tls_verify,
    });
    const diff = changedFields(optsWas(filledFrom), body);
    if (Object.keys(diff).length === 0) {
      // Nothing differs from what is stored: say so rather than look broken.
      setDirty(false);
      setSaved(true);
      setTimeout(() => setSaved(false), 2000);
      return;
    }
    // The lists go whole: refuse when another client changed one since the
    // form was filled (#5179).
    setStaleMsg(null);
    setChecking(true);
    void listsMovedMessage(
      optsWas(filledFrom),
      diff,
      () => dnsApi.getOptions(groupId).then(optsWas),
      {
        forwarders: "Forwarders",
        allow_recursion: "Allow recursion",
        allow_query: "Allow query",
        allow_transfer: "Allow transfer",
        also_notify: "Also notify",
        allow_notify: "Allow notify",
        allow_query_cache: "Allow query cache",
        blackhole: "Blackhole",
        allow_update_forwarding: "Allow update forwarding",
        rrl_exempt_clients: "RRL exempt clients",
      },
      OPTIONS_RELOAD_HINT,
    )
      .then((msg) => (msg ? setStaleMsg(msg) : saveMut.mutate(diff)))
      .finally(() => setChecking(false));
  }

  // Drop the unsaved edits and refill the form from a fresh read.
  function loadCurrent() {
    setStaleMsg(null);
    setDirty(false);
    qc.invalidateQueries({ queryKey: ["dns-options", groupId] });
  }

  // No editable form until the form has been filled from a settled read
  // (#3864): with a cached copy the query is not "loading" while the re-read
  // is pending, and the form would show its built-in defaults, take edits the
  // fill then overwrites, and Save would have no baseline.
  if (!filledFrom) {
    if (optsError && !isFetching)
      return (
        <p className="text-sm text-destructive">
          <ListReadError error={optsErrorValue} what="the group's options" />
        </p>
      );
    return <p className="text-sm text-muted-foreground">Loading…</p>;
  }

  // Full-width select to prevent text/arrow overlap
  const selCls =
    "w-full rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-ring appearance-none";

  const card = "rounded-md border p-4 space-y-3";
  const cardTitle = "text-sm font-medium flex items-center gap-2";

  // #4562: a driver that applies no group option at all (Windows DNS, the
  // hosted providers, agentless Technitium). A form whose every save is
  // refused or ignored says less than this one line.
  if (opts?.options_unmanaged_note) {
    return (
      <p className="max-w-xl rounded-md border bg-muted/20 px-3 py-2 text-sm text-muted-foreground">
        {opts.options_unmanaged_note}
      </p>
    );
  }

  return (
    // #6914: off while its own Save runs, whose answer fills every box again.
    <fieldset
      disabled={saveMut.isPending || checking}
      className="min-w-0 space-y-5 max-w-xl"
    >
      <div className="flex items-center justify-between">
        <p className="text-xs text-muted-foreground">
          Zone/view overrides take precedence over server defaults.
        </p>
        <button
          disabled={!dirty || saveMut.isPending || checking}
          onClick={save}
          className={`flex items-center gap-1.5 rounded-md px-3 py-1.5 text-sm disabled:opacity-50 ${saved ? "border text-emerald-600" : "bg-primary text-primary-foreground hover:bg-primary/90"}`}
          {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
        >
          {saved ? (
            <>
              <RefreshCw className="h-3.5 w-3.5" /> Saved
            </>
          ) : saveMut.isPending ? (
            "Saving…"
          ) : (
            "Save Changes"
          )}
        </button>
      </div>

      {/* Server-side validation (e.g. the issue-#50 encrypted-transport
          rules) returns 422 with an explanatory message. Without this the
          button just flips back to "Save Changes" and the operator has no
          idea why nothing happened. */}
      {saveMut.isError && (
        <FormError className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2">
          {formatApiError(saveMut.error, "Save failed")}
        </FormError>
      )}
      {staleMsg && (
        <FormError className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2">
          {staleMsg}{" "}
          {staleMsg.endsWith(OPTIONS_RELOAD_HINT) && (
            <button
              type="button"
              onClick={loadCurrent}
              className="ml-1 underline"
            >
              Load current options
            </button>
          )}
        </FormError>
      )}

      {/* Stored values a Technitium server here will not apply (#1763):
          saved before the gate, or before the server joined the group. */}
      {(opts?.technitium_warnings?.length ?? 0) > 0 && (
        <div className="rounded-md border border-amber-500/40 bg-amber-500/5 px-3 py-2 text-xs text-amber-700 dark:text-amber-400">
          <p className="font-medium">
            This group has a Technitium server, which does not apply:
          </p>
          <ul className="mt-1 list-disc pl-4">
            {opts?.technitium_warnings?.map((w) => (
              <li key={w} className="break-words">
                {w}
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Stored values another driver here does not apply (#4562). */}
      {(opts?.unapplied_warnings?.length ?? 0) > 0 && (
        <div className="rounded-md border border-amber-500/40 bg-amber-500/5 px-3 py-2 text-xs text-amber-700 dark:text-amber-400">
          <p className="font-medium">
            Stored settings this group&apos;s servers do not apply:
          </p>
          <ul className="mt-1 list-disc pl-4">
            {opts?.unapplied_warnings?.map((w) => (
              <li key={w} className="break-words">
                {w}
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Stored forwarders pinned to port 53 in a group that forwards
          encrypted (#2128): saved before the refusal, they render as TLS to
          port 53 and never answer. */}
      {(opts?.forwarder_warnings?.length ?? 0) > 0 && (
        <div className="rounded-md border border-amber-500/40 bg-amber-500/5 px-3 py-2 text-xs text-amber-700 dark:text-amber-400">
          <p className="font-medium">These forwarders cannot answer:</p>
          <ul className="mt-1 list-disc pl-4">
            {opts?.forwarder_warnings?.map((w) => (
              <li key={w} className="break-words">
                {w}
              </li>
            ))}
          </ul>
        </div>
      )}

      <div className={card}>
        <div className="flex items-center justify-between">
          <h4 className={cardTitle}>
            <Layers className="h-4 w-4 text-muted-foreground" /> Forwarders
          </h4>
          <label className="flex items-center gap-2 cursor-pointer text-sm">
            <input
              type="checkbox"
              checked={forwardersEnabled}
              onChange={(e) => {
                setForwardersEnabled(e.target.checked);
                setDirty(true);
              }}
              className="h-4 w-4"
            />
            Enable
          </label>
        </div>
        {!forwardersEnabled && (
          <p className="text-xs text-muted-foreground">
            Forwarders disabled — suitable for authoritative-only or air-gapped
            servers.
          </p>
        )}
        {forwardersEnabled && (
          <>
            <Field label="Use a well-known resolver">
              <select
                className={selCls}
                value=""
                onChange={(e) => applyResolverPreset(e.target.value)}
              >
                <option value="">Choose a preset…</option>
                {presetsByProvider.map(([provider, items]) => (
                  <optgroup key={provider} label={provider}>
                    {items.map((p) => (
                      <option key={p.id} value={p.id}>
                        {p.name} — {p.filtering}
                      </option>
                    ))}
                  </optgroup>
                ))}
              </select>
              <div className="space-y-2 pt-1">
                <label className="flex items-center gap-2 text-xs text-muted-foreground">
                  <input
                    type="checkbox"
                    checked={presetIncludeV6}
                    onChange={(e) => setPresetIncludeV6(e.target.checked)}
                    className="h-3.5 w-3.5"
                  />
                  Include IPv6 addresses
                </label>
                <p className="text-xs text-muted-foreground">
                  Fills the resolvers below and the matching DoT hostname
                  together — with verification on they have to agree, and a
                  mismatch fails closed rather than falling back to plaintext.
                </p>
              </div>
            </Field>
            <Field label="Upstream resolvers (one per line)">
              <textarea
                value={forwarders}
                onChange={(e) => {
                  setForwarders(e.target.value);
                  setDirty(true);
                }}
                className="w-full rounded border bg-background px-2 py-1 font-mono text-xs resize-none h-16 focus:outline-none focus:ring-1 focus:ring-ring"
                placeholder={"1.1.1.1\n8.8.8.8"}
              />
              {/* The presets fill this box; they never police it. Say so,
                  so nobody reads the picker above as a required choice. */}
              <p className="text-xs text-muted-foreground">
                {appliedPreset
                  ? `Recognised as ${appliedPreset.name}. Edit freely — any resolver address works, including your own.`
                  : "Type any resolver address, or pick a preset above to fill this in. Addresses may pin a port as ip@port."}
              </p>
            </Field>
            {presetAdvisories.map((advisory) => (
              <p
                key={advisory}
                className="rounded-md border border-dashed px-3 py-2 text-xs text-muted-foreground"
              >
                {advisory}
              </p>
            ))}
            {/* Only do53 is plaintext — https and quic are already encrypted,
                so nudging there would claim a plaintext leak that isn't
                happening AND downgrade a working DoH/DoQ config to DoT. The
                requires_encrypted case gets the same button with a harder
                message: on do53 that upstream does not merely leak, it
                answers nothing, and the API refuses the save. */}
            {appliedPreset && forwardTransport === "do53" && (
              <p
                className={cn(
                  "flex flex-wrap items-center gap-2 rounded-md border border-dashed px-3 py-2 text-xs",
                  appliedPreset.requires_encrypted
                    ? "border-amber-500/40 bg-amber-500/5 text-amber-700 dark:text-amber-400"
                    : "text-muted-foreground",
                )}
              >
                <span>
                  {appliedPreset.requires_encrypted
                    ? `${appliedPreset.name} answers only over an encrypted transport and returns REFUSED on plaintext port 53, so forwarding to it over do53 fails every query. Saving this combination is rejected.`
                    : `${appliedPreset.name} supports DNS-over-TLS. Queries currently leave in plaintext on port 53.`}
                </span>
                <button
                  type="button"
                  onClick={() => {
                    setForwardTransport("tls");
                    setForwardTlsVerify(true);
                    setForwardTlsHostname(appliedPreset.tls_hostname);
                    setDirty(true);
                  }}
                  className="rounded-md border px-2 py-1 font-medium hover:bg-accent"
                >
                  Switch to DoT
                </button>
              </p>
            )}
            {forwarderHostnameHint && (
              <p className="rounded-md border border-amber-500/40 bg-amber-500/5 px-3 py-2 text-xs text-amber-700 dark:text-amber-400">
                {forwarderHostnameHint}
              </p>
            )}
            <Field label="Forward policy">
              <select
                disabled={lock("forward_policy")}
                className={selCls}
                value={forwardPolicy}
                onChange={(e) => {
                  setForwardPolicy(e.target.value);
                  setDirty(true);
                }}
              >
                <option
                  value="first"
                  disabled={forwardFirstLocked}
                  title={
                    forwardFirstLocked
                      ? "Not supported by Technitium: with forwarders set it never falls back to recursion."
                      : undefined
                  }
                >
                  first — try forwarders first, fall back to recursion
                </option>
                <option value="only">
                  only — always send to forwarders, never recurse
                </option>
              </select>
            </Field>
            {note("forwarders", "forward_policy")}
          </>
        )}
      </div>

      <div className={card}>
        <h4 className={cardTitle}>Recursion</h4>
        {note("recursion_enabled", "allow_recursion")}
        <label className="flex items-center gap-2 cursor-pointer">
          <input
            type="checkbox"
            disabled={lock("recursion_enabled")}
            checked={recursionEnabled}
            onChange={(e) => {
              setRecursionEnabled(e.target.checked);
              setDirty(true);
            }}
            className="h-4 w-4"
          />
          <span className="text-sm">Enable recursion</span>
        </label>
        <Field label="allow-recursion (comma-separated CIDRs / ACL names)">
          <input
            className={inputCls}
            disabled={lock("allow_recursion")}
            value={allowRecursion}
            onChange={(e) => {
              setAllowRecursion(e.target.value);
              setDirty(true);
            }}
            placeholder="blank = default (local + private networks)"
          />
          <p className="text-xs text-muted-foreground">
            Blank = default (local + private networks: localhost, localnets, RFC
            1918, fc00::/7, fe80::/10); &quot;none&quot; refuses everyone. Add
            public, CGNAT or Tailscale client networks explicitly, or
            &quot;any&quot; to open recursion to everyone (an open resolver).
          </p>
        </Field>
      </div>

      <div className={card}>
        <h4 className={cardTitle}>
          <Shield className="h-4 w-4 text-muted-foreground" /> DNSSEC Validation
        </h4>
        {note("dnssec_validation")}
        <Field label="Validation mode">
          <select
            disabled={lock("dnssec_validation")}
            className={selCls}
            value={dnssecValidation}
            onChange={(e) => {
              setDnssecValidation(e.target.value);
              setDirty(true);
            }}
          >
            <option value="auto">
              auto — validate using built-in managed keys (recommended)
            </option>
            <option value="yes" disabled={dnssecYesLocked}>
              yes — validate; only against the trust anchors below (BIND9)
            </option>
            <option value="no">no — do not validate DNSSEC signatures</option>
          </select>
        </Field>
        {dnssecYesLocked && (
          <p className="text-xs text-muted-foreground">
            &quot;yes&quot; needs a trust anchor first: BIND 9.20 will not load
            it without one.{" "}
            {isSuperadmin
              ? 'Add an anchor below, or use "auto" (BIND\'s built-in root key).'
              : 'Adding one, or switching to "auto" (BIND\'s built-in root key), needs a superadmin.'}{" "}
            A root (&quot;.&quot;) anchor must be initial-key (is_initial_key:
            true, the default): a static root anchor is refused, because BIND
            will not load it beside &quot;auto&quot; and it stops validating at
            the next root key rollover.
          </p>
        )}
        {note("trust_anchor_telemetry")}
        <label className="flex items-center gap-2 cursor-pointer text-sm">
          <input
            type="checkbox"
            checked={trustAnchorTelemetry}
            disabled={lock("trust_anchor_telemetry")}
            title={lockTitle("trust_anchor_telemetry")}
            onChange={(e) => {
              setTrustAnchorTelemetry(e.target.checked);
              setDirty(true);
            }}
            className="h-4 w-4"
          />
          Send trust-anchor telemetry to the root (BIND9, RFC 8145)
        </label>
        <p className="text-xs text-muted-foreground">
          Off by default. When on, a validating resolver asks the root about
          once a day for _ta-&lt;key tags&gt;, telling the root operators which
          root keys it trusts, so they can measure readiness for a key rollover.
        </p>
        <TrustAnchorEditor
          groupId={groupId}
          anchors={opts?.trust_anchors ?? []}
          locked={anchorsLocked}
          canWrite={isSuperadmin}
        />
        {(opts?.dnssec_warnings?.length ?? 0) > 0 && (
          <div className="mt-2 rounded-md border border-amber-500/40 bg-amber-500/10 px-3 py-2 text-xs text-amber-700 dark:text-amber-300">
            {opts?.dnssec_warnings?.map((w) => (
              <p key={w}>{w}</p>
            ))}
          </div>
        )}
      </div>

      <div className={card}>
        <div className="flex items-center justify-between">
          <h4 className={cardTitle}>
            <Shield className="h-4 w-4 text-muted-foreground" /> Rate limiting
            (RRL) &amp; amplification
          </h4>
          <label className="flex items-center gap-2 cursor-pointer text-sm">
            <input
              disabled={lock("rrl_enabled")}
              type="checkbox"
              checked={rrlEnabled}
              onChange={(e) => {
                setRrlEnabled(e.target.checked);
                setDirty(true);
              }}
              className="h-4 w-4"
            />
            Enable RRL
          </label>
        </div>
        <p className="text-xs text-muted-foreground">
          BIND9 Response Rate Limiting drops/truncates duplicate responses to
          the same client /24 — the primary defense against DNS amplification.
          Applies to every view on this server group.
        </p>
        {note("rrl_enabled", "rrl_qps_scale", "rrl_log_only")}
        {rrlEnabled && (
          <>
            <div className="grid grid-cols-3 gap-3">
              <Field label="responses/sec (1–1000)">
                <input
                  disabled={lock("rrl_responses_per_second")}
                  type="number"
                  min={1}
                  max={1000}
                  className={inputCls}
                  value={rrlRps}
                  onChange={(e) => {
                    setRrlRps(numOrDefault(e.target.value, 15));
                    setDirty(true);
                  }}
                />
              </Field>
              <Field label="window sec (1–3600)">
                <input
                  disabled={lock("rrl_window")}
                  type="number"
                  min={1}
                  max={3600}
                  className={inputCls}
                  value={rrlWindow}
                  onChange={(e) => {
                    setRrlWindow(numOrDefault(e.target.value, 15));
                    setDirty(true);
                  }}
                />
              </Field>
              <Field label="slip (0–10)">
                <input
                  disabled={lock("rrl_slip")}
                  type="number"
                  min={0}
                  max={10}
                  className={inputCls}
                  value={rrlSlip}
                  onChange={(e) => {
                    setRrlSlip(numOrDefault(e.target.value, 2));
                    setDirty(true);
                  }}
                />
              </Field>
            </div>
            <Field label="qps-scale (optional — tighten limit under load)">
              <input
                disabled={lock("rrl_qps_scale")}
                type="number"
                min={1}
                className={inputCls}
                value={rrlQpsScale}
                onChange={(e) => {
                  setRrlQpsScale(e.target.value);
                  setDirty(true);
                }}
                placeholder="unset"
              />
            </Field>
            <Field label="exempt-clients (comma/newline CIDRs or ACL names)">
              <input
                disabled={lock("rrl_exempt_clients")}
                className={inputCls}
                value={rrlExempt}
                onChange={(e) => {
                  setRrlExempt(e.target.value);
                  setDirty(true);
                }}
                placeholder="10.0.0.0/8, 192.168.0.0/16"
              />
            </Field>
            <label className="flex items-center gap-2 cursor-pointer text-sm">
              <input
                disabled={lock("rrl_log_only")}
                type="checkbox"
                checked={rrlLogOnly}
                onChange={(e) => {
                  setRrlLogOnly(e.target.checked);
                  setDirty(true);
                }}
                className="h-4 w-4"
              />
              log-only (dry run — count would-be drops without dropping)
            </label>
          </>
        )}
        <div className="border-t pt-3 space-y-3">
          {note(
            "minimal_responses",
            "tcp_clients",
            "clients_per_query",
            "max_clients_per_query",
            "recursive_clients",
            "serve_stale_enabled",
            "stale_answer_ttl",
            "max_stale_ttl",
            "stale_refresh_time",
            "max_recursion_queries",
            "max_query_count",
          )}
          <label className="flex items-center gap-2 cursor-pointer text-sm">
            <input
              type="checkbox"
              checked={minimalResponses}
              disabled={lock("minimal_responses")}
              title={lockTitle("minimal_responses")}
              onChange={(e) => {
                setMinimalResponses(e.target.checked);
                setDirty(true);
              }}
              className="h-4 w-4"
            />
            minimal-responses (shrink amplification payload)
          </label>
          <div className="grid grid-cols-3 gap-3">
            <Field label="tcp-clients">
              <input
                type="number"
                min={1}
                className={inputCls}
                value={tcpClients}
                disabled={lock("tcp_clients")}
                title={lockTitle("tcp_clients")}
                onChange={(e) => {
                  setTcpClients(e.target.value);
                  setDirty(true);
                }}
                placeholder="default"
              />
            </Field>
            <Field label="clients-per-query">
              <input
                type="number"
                min={1}
                className={inputCls}
                value={clientsPerQuery}
                disabled={lock("clients_per_query")}
                title={lockTitle("clients_per_query")}
                onChange={(e) => {
                  setClientsPerQuery(e.target.value);
                  setDirty(true);
                }}
                placeholder="default"
              />
            </Field>
            <Field label="max-clients-per-query">
              <input
                type="number"
                min={1}
                className={inputCls}
                value={maxClientsPerQuery}
                disabled={lock("max_clients_per_query")}
                title={lockTitle("max_clients_per_query")}
                onChange={(e) => {
                  setMaxClientsPerQuery(e.target.value);
                  setDirty(true);
                }}
                placeholder="default"
              />
            </Field>
            <Field label="recursive-clients">
              <input
                type="number"
                min={1}
                className={inputCls}
                value={recursiveClients}
                disabled={lock("recursive_clients")}
                title={lockTitle("recursive_clients")}
                onChange={(e) => {
                  setRecursiveClients(e.target.value);
                  setDirty(true);
                }}
                placeholder="default (1000)"
              />
            </Field>
          </div>
          <label className="flex items-center gap-2 cursor-pointer text-sm">
            <input
              type="checkbox"
              checked={serveStale}
              disabled={lock("serve_stale_enabled")}
              title={lockTitle("serve_stale_enabled")}
              onChange={(e) => {
                setServeStale(e.target.checked);
                setDirty(true);
              }}
              className="h-4 w-4"
            />
            serve-stale (answer from an expired cache entry while the upstream
            is unreachable)
          </label>
          {serveStale && (
            <div className="grid grid-cols-2 gap-3">
              <Field label="stale-answer-ttl (seconds)">
                <input
                  type="number"
                  min={1}
                  className={inputCls}
                  value={staleAnswerTtl}
                  disabled={lock("stale_answer_ttl")}
                  title={lockTitle("stale_answer_ttl")}
                  onChange={(e) => {
                    setStaleAnswerTtl(e.target.value);
                    setDirty(true);
                  }}
                  placeholder="default"
                />
              </Field>
              <Field label="max-stale-ttl (seconds)">
                <input
                  type="number"
                  min={1}
                  className={inputCls}
                  value={maxStaleTtl}
                  disabled={lock("max_stale_ttl")}
                  title={lockTitle("max_stale_ttl")}
                  onChange={(e) => {
                    setMaxStaleTtl(e.target.value);
                    setDirty(true);
                  }}
                  placeholder="default"
                />
              </Field>
              <Field label="stale-refresh-time (seconds)">
                <input
                  type="number"
                  min={0}
                  className={inputCls}
                  value={staleRefreshTime}
                  disabled={lock("stale_refresh_time")}
                  title={lockTitle("stale_refresh_time")}
                  onChange={(e) => {
                    setStaleRefreshTime(e.target.value);
                    setDirty(true);
                  }}
                  placeholder="default"
                />
              </Field>
            </div>
          )}
          <div className="grid grid-cols-2 gap-3">
            <Field label="max-recursion-queries">
              <input
                type="number"
                min={1}
                className={inputCls}
                value={maxRecursionQueries}
                disabled={lock("max_recursion_queries")}
                title={lockTitle("max_recursion_queries")}
                onChange={(e) => {
                  setMaxRecursionQueries(e.target.value);
                  setDirty(true);
                }}
                placeholder="BIND default"
              />
            </Field>
            <Field label="max-query-count">
              <input
                type="number"
                min={1}
                className={inputCls}
                value={maxQueryCount}
                disabled={lock("max_query_count")}
                title={lockTitle("max_query_count")}
                onChange={(e) => {
                  setMaxQueryCount(e.target.value);
                  setDirty(true);
                }}
                placeholder="BIND default"
              />
            </Field>
          </div>
        </div>
      </div>

      <div className={card}>
        <h4 className={cardTitle}>
          <Shield className="h-4 w-4 text-muted-foreground" /> Encrypted
          transports (DoT / DoH)
        </h4>
        <p className="text-xs text-muted-foreground">
          Serve DNS-over-TLS and DNS-over-HTTPS to clients, and forward to
          upstream resolvers over TLS instead of plaintext port 53. Listeners
          are <strong>additive</strong> — plain DNS on :53 keeps working.
        </p>
        {noteUnapplied("dot_enabled", "doh_enabled", "doq_enabled")}

        <Field label="TLS certificate (served by both listeners)">
          <select
            disabled={lock("tls_certificate_id")}
            className={selCls}
            value={tlsCertificateId}
            onChange={(e) => {
              setTlsCertificateId(e.target.value);
              setDirty(true);
            }}
          >
            <option value="">— none —</option>
            {/* CSR-pending rows (pending === true, i.e. cert_pem IS NULL)
                are shown but disabled: the server 422s them with "CSR
                pending", so offering them as a live choice would be an
                option that can only ever fail. Rendering them greyed-out
                explains WHY the cert they just generated isn't usable
                yet. */}
            {(certs ?? []).map((c) => (
              <option key={c.id} value={c.id} disabled={c.pending}>
                {c.name} ({c.subject_cn})
                {c.pending ? " — awaiting signed certificate" : ""}
              </option>
            ))}
          </select>
        </Field>
        {isRefused(certsError) && (
          <p className="text-xs text-muted-foreground">
            You don't have permission to see the TLS certificate store, so the
            certificates in it are not listed here. Seeing them takes read on
            the <code>certificate_store</code> permission (the built-in DNS
            Editor role has it); ask an administrator.
          </p>
        )}
        {certs && certs.length === 0 && (
          <p className="text-xs text-muted-foreground">
            The certificate store is empty.{" "}
            {canManageCerts ? (
              <>
                Add a certificate on the Certificates page: upload one
                {acmeOn
                  ? ", generate a CSR, or issue one from Let's Encrypt"
                  : " or generate a CSR"}
                .
              </>
            ) : (
              "A user with write permission on the TLS certificate store can add one."
            )}
          </p>
        )}
        <p className="text-xs text-muted-foreground">
          <Link
            to="/admin/certificates"
            className="text-primary hover:underline"
          >
            Manage certificates
          </Link>{" "}
          —{" "}
          {canManageCerts
            ? "upload one"
            : "a user with write permission on the TLS certificate store can upload one"}
          {acmeOn
            ? ", or issue it from Let's Encrypt with the built-in ACME client"
            : ""}
          . Renewals are picked up automatically. A listener with no usable
          certificate is skipped and the server stays Do53-only rather than
          failing to start.
        </p>

        <div className="flex items-center justify-between border-t pt-3">
          <span className="text-sm">DNS-over-TLS (DoT)</span>
          <label className="flex items-center gap-2 cursor-pointer text-sm">
            <input
              disabled={lock("dot_enabled")}
              type="checkbox"
              checked={dotEnabled}
              onChange={(e) => {
                setDotEnabled(e.target.checked);
                if (!e.target.checked) setAllowTransferTlsOnly(false);
                setDirty(true);
              }}
              className="h-4 w-4"
            />
            Enable
          </label>
        </div>
        {dotEnabled && (
          <Field label="DoT port">
            <input
              disabled={lock("dot_port")}
              type="number"
              min={1}
              max={65535}
              className={inputCls}
              value={dotPort}
              onChange={(e) => {
                setDotPort(numOrDefault(e.target.value, 853));
                setDirty(true);
              }}
            />
          </Field>
        )}
        {dotEnabled && (
          <label className="flex items-start gap-2 cursor-pointer text-sm">
            <input
              type="checkbox"
              checked={allowTransferTlsOnly}
              onChange={(e) => {
                setAllowTransferTlsOnly(e.target.checked);
                setDirty(true);
              }}
              className="mt-0.5 h-4 w-4"
            />
            <span>
              Zone transfers over TLS only (XoT)
              <span className="block text-[11px] text-muted-foreground">
                Renders <code>allow-transfer transport tls</code>: secondaries
                must pull zones through the DoT listener. BIND9 only. Transfers
                over plain TCP (including the control plane&apos;s own drift and
                ingest reads) stop matching, so enable it only when every
                consumer speaks XoT.
              </span>
            </span>
          </label>
        )}

        <div className="flex items-center justify-between border-t pt-3">
          <span className="text-sm">DNS-over-HTTPS (DoH)</span>
          <label className="flex items-center gap-2 cursor-pointer text-sm">
            <input
              disabled={lock("doh_enabled")}
              type="checkbox"
              checked={dohEnabled}
              onChange={(e) => {
                setDohEnabled(e.target.checked);
                setDirty(true);
              }}
              className="h-4 w-4"
            />
            Enable
          </label>
        </div>
        {dohEnabled && (
          <>
            <div className="grid grid-cols-2 gap-3">
              <Field label="DoH port">
                <input
                  disabled={lock("doh_port")}
                  type="number"
                  min={1}
                  max={65535}
                  className={inputCls}
                  value={dohPort}
                  onChange={(e) => {
                    setDohPort(numOrDefault(e.target.value, 443));
                    setDirty(true);
                  }}
                />
              </Field>
              <Field label="URL path">
                <input
                  disabled={lock("doh_path")}
                  className={inputCls}
                  value={dohPath}
                  placeholder="/dns-query"
                  onChange={(e) => {
                    setDohPath(e.target.value);
                    setDirty(true);
                  }}
                />
              </Field>
            </div>
            {dohPort === 443 && (
              <p className="text-xs text-amber-600">
                Port 443 is the RFC 8484 default but collides with the web UI on
                an appliance install, where it will be rejected. Use 8443 and
                publish it to clients in their DoH URL.
              </p>
            )}
          </>
        )}
        <div className="flex items-center justify-between">
          <div>
            <div className="text-sm font-medium">DNS-over-QUIC (DoQ)</div>
            <div className="text-xs text-muted-foreground">
              RFC 9250. Technitium groups only today — BIND9 has no DoQ
              listener, and PowerDNS serves DoT and DoH through its dnsdist
              front but has no DoQ (tracked in #2886).
            </div>
          </div>
          <label className="flex items-center gap-2 cursor-pointer text-sm">
            <input
              disabled={lock("doq_enabled")}
              type="checkbox"
              checked={doqEnabled}
              onChange={(e) => {
                setDoqEnabled(e.target.checked);
                setDirty(true);
              }}
              className="h-4 w-4"
            />
            Enable
          </label>
        </div>
        {doqEnabled && (
          <>
            <Field label="DoQ port">
              <input
                disabled={lock("doq_port")}
                type="number"
                min={1}
                max={65535}
                className={inputCls}
                value={doqPort}
                onChange={(e) => {
                  setDoqPort(numOrDefault(e.target.value, 853));
                  setDirty(true);
                }}
              />
            </Field>
            <p className="text-xs text-muted-foreground">
              DoQ is UDP where DoT is TCP, so sharing port 853 with DoT is
              expected and does not collide.
            </p>
          </>
        )}
        <p className="text-xs text-muted-foreground">
          On PowerDNS groups the listeners run on the dnsdist front below (pdns
          speaks neither protocol), so DoT/DoH there needs that front deployed.
          BIND9 serves both natively.
        </p>

        <div className="border-t pt-3 space-y-3">
          <Field label="Upstream forwarding transport">
            <select
              className={selCls}
              value={forwardTransport}
              onChange={(e) => {
                setForwardTransport(e.target.value);
                setDirty(true);
              }}
            >
              <option value="do53">
                do53 — plaintext UDP/TCP port 53 (default)
              </option>
              <option value="tls">
                tls — DNS-over-TLS to the forwarders above
              </option>
              <option value="https">
                https — DNS-over-HTTPS (Technitium groups only)
              </option>
              <option value="quic">
                quic — DNS-over-QUIC (Technitium groups only)
              </option>
            </select>
          </Field>
          {forwardTransport !== "do53" && (
            <>
              <p className="text-xs text-muted-foreground">
                Applies to the forwarders configured above only. A conditional
                forward zone has its own transport, set on the zone. Forwarders
                default to port 853 unless one pins its own. BIND has no
                client-side HTTP or QUIC transport, so the https and quic
                options are rejected for a group containing a BIND9 server — use
                a Technitium-only group for those.
              </p>
              {forwardTransport === "tls" && (
                <label className="flex items-center gap-2 cursor-pointer text-sm">
                  <input
                    type="checkbox"
                    checked={forwardTlsVerify}
                    disabled={lock("forward_tls_verify")}
                    title={
                      lock("forward_tls_verify")
                        ? "Not supported by Technitium: it always validates the upstream certificate."
                        : undefined
                    }
                    onChange={(e) => {
                      setForwardTlsVerify(e.target.checked);
                      setDirty(true);
                    }}
                    className="h-4 w-4"
                  />
                  Verify the upstream certificate
                </label>
              )}
              {techUnsupported && (
                <p className="text-xs text-muted-foreground">
                  Technitium always validates the upstream certificate against
                  the hostname below, so verification cannot be turned off and
                  the hostname is required for this group.
                </p>
              )}
              {forwardTransport !== "tls" ||
              forwardTlsVerify ||
              techUnsupported ? (
                <Field label="Upstream TLS hostname (required)">
                  <input
                    disabled={lock("forward_tls_hostname")}
                    className={inputCls}
                    value={forwardTlsHostname}
                    placeholder="cloudflare-dns.com"
                    onChange={(e) => {
                      setForwardTlsHostname(e.target.value);
                      setDirty(true);
                    }}
                  />
                </Field>
              ) : (
                <p className="text-xs text-amber-600">
                  Opportunistic DoT: traffic is encrypted but the upstream isn't
                  authenticated, so an active on-path attacker can still
                  impersonate it. Prefer verification wherever the provider
                  publishes a DoT hostname.
                </p>
              )}
              <p className="text-xs text-muted-foreground">
                One hostname applies to every forwarder, so all of them must
                present it (e.g. 1.1.1.1 + 1.0.0.1 both serve
                cloudflare-dns.com). Mixing providers needs one group per
                provider.
              </p>
            </>
          )}
        </div>
      </div>

      <div className={card}>
        <div className="flex items-center justify-between">
          <h4 className={cardTitle}>
            <Shield className="h-4 w-4 text-muted-foreground" /> dnsdist front
            (PowerDNS)
          </h4>
          <label className="flex items-center gap-2 cursor-pointer text-sm">
            <input
              disabled={lock("dnsdist_enabled")}
              type="checkbox"
              checked={dnsdistEnabled}
              onChange={(e) => {
                setDnsdistEnabled(e.target.checked);
                setDirty(true);
              }}
              className="h-4 w-4"
            />
            Enable
          </label>
        </div>
        <p className="text-xs text-muted-foreground">
          PowerDNS Authoritative has no built-in rate limiting, so a dnsdist
          front (a separate container) forwards to pdns and applies these rules.
          Applies to PowerDNS server groups, and requires the dnsdist front
          deployed (compose <code>dns-powerdns-with-dnsdist</code> profile —
          docker-compose only for now). pdns is unaffected; with the front off
          it's a plain pass-through. Point DNS clients at the front.
        </p>
        {note("dnsdist_enabled")}
        {dnsdistEnabled && (
          <>
            <div className="grid grid-cols-2 gap-3">
              <Field label="Max QPS per client IP (blank = none)">
                <input
                  disabled={lock("dnsdist_max_qps_per_client")}
                  type="number"
                  min={1}
                  className={inputCls}
                  value={dnsdistMaxQps}
                  onChange={(e) => {
                    setDnsdistMaxQps(e.target.value);
                    setDirty(true);
                  }}
                  placeholder="e.g. 50"
                />
              </Field>
              <Field label="Over-limit action">
                <select
                  disabled={lock("dnsdist_action")}
                  className={selCls}
                  value={dnsdistAction}
                  onChange={(e) => {
                    setDnsdistAction(e.target.value);
                    setDirty(true);
                  }}
                >
                  <option value="truncate">
                    truncate (TC=1 — client retries over TCP)
                  </option>
                  <option value="drop">drop (no response)</option>
                </select>
              </Field>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <Field label="Dynamic-block QPS (blank = off)">
                <input
                  disabled={lock("dnsdist_dynblock_qps")}
                  type="number"
                  min={1}
                  className={inputCls}
                  value={dnsdistDynblockQps}
                  onChange={(e) => {
                    setDnsdistDynblockQps(e.target.value);
                    setDirty(true);
                  }}
                  placeholder="e.g. 200"
                />
              </Field>
              <Field label="Dynamic-block duration (s)">
                <input
                  disabled={lock("dnsdist_dynblock_seconds")}
                  type="number"
                  min={1}
                  max={86400}
                  className={inputCls}
                  value={dnsdistDynblockSeconds}
                  onChange={(e) => {
                    setDnsdistDynblockSeconds(numOrDefault(e.target.value, 60));
                    setDirty(true);
                  }}
                />
              </Field>
            </div>
          </>
        )}
      </div>

      <div className={card}>
        <h4 className={cardTitle}>Notify</h4>
        <Field label="Notify mode">
          <select
            disabled={lock("notify_enabled")}
            className={selCls}
            value={notifyEnabled}
            onChange={(e) => {
              setNotifyEnabled(e.target.value);
              setDirty(true);
            }}
          >
            <option value="yes">
              yes — notify all servers listed in NS records
            </option>
            <option value="explicit">
              explicit — only notify servers in also-notify list
            </option>
            <option value="master-only">
              master-only — only send notifies from primary
            </option>
            <option value="no">no — disable zone change notifications</option>
            {/* #4841: the API also stores primary-only; a stored value the
                list lacks must show as itself, not as the first choice. */}
            {!["yes", "explicit", "master-only", "no"].includes(
              notifyEnabled,
            ) && (
              <option value={notifyEnabled}>
                {notifyEnabled === "primary-only"
                  ? "primary-only — only send notifies from primary"
                  : notifyEnabled}
              </option>
            )}
          </select>
        </Field>
        <Field label="also-notify (comma-separated addresses, optional port)">
          <input
            className={inputCls}
            value={alsoNotify}
            onChange={(e) => {
              setAlsoNotify(e.target.value);
              setDirty(true);
            }}
            placeholder="192.0.2.10, 192.0.2.11 port 5353"
          />
          <p className="text-xs text-muted-foreground">
            Extra servers sent a NOTIFY for every zone in this group, on top of
            the zone&apos;s NS records. A zone can add its own list. Blank =
            none.
          </p>
        </Field>
        <Field label="allow-notify (comma-separated CIDRs / ACL names)">
          <input
            className={inputCls}
            value={allowNotify}
            disabled={lock("allow_notify")}
            title={lockTitle("allow_notify")}
            onChange={(e) => {
              setAllowNotify(e.target.value);
              setDirty(true);
            }}
            placeholder="blank = only the zone's primaries"
          />
          <p className="text-xs text-muted-foreground">
            Senders a secondary zone accepts NOTIFY from besides its configured
            primaries. Blank = primaries only.
          </p>
        </Field>
        <Field label="notify-defer (seconds, BIND 9.20.10+)">
          <input
            type="number"
            min={1}
            className={inputCls}
            value={notifyDefer}
            disabled={lock("notify_defer")}
            title={lockTitle("notify_defer")}
            onChange={(e) => {
              setNotifyDefer(e.target.value);
              setDirty(true);
            }}
            placeholder="default (no delay)"
          />
          <p className="text-xs text-muted-foreground">
            Hold NOTIFY back this long after a zone change so a bulk import
            sends one. Blank = BIND default.
          </p>
        </Field>
        <Field label="ixfr-from-differences">
          <select
            className={selCls}
            value={ixfrFromDifferences}
            disabled={lock("ixfr_from_differences")}
            title={lockTitle("ixfr_from_differences")}
            onChange={(e) => {
              setIxfrFromDifferences(e.target.value);
              setDirty(true);
            }}
          >
            <option value="">default (BIND default)</option>
            <option value="yes">
              yes — build IXFR journals from reload diffs
            </option>
            <option value="primary">primary — primary zones only</option>
            <option value="secondary">secondary — secondary zones only</option>
            <option value="no">no — never</option>
          </select>
          <p className="text-xs text-muted-foreground">
            Lets external secondaries receive IXFR instead of AXFR after a zone
            file reload.
          </p>
        </Field>
        <Field label="max-journal-size (bytes, 4096 to 1 TiB)">
          <input
            type="number"
            min={4096}
            className={inputCls}
            value={maxJournalSize}
            disabled={lock("max_journal_size")}
            title={lockTitle("max_journal_size")}
            onChange={(e) => {
              setMaxJournalSize(e.target.value);
              setDirty(true);
            }}
            placeholder="default (unlimited)"
          />
          <p className="text-xs text-muted-foreground">
            Caps each zone&apos;s journal; useful for DDNS-heavy zones.
          </p>
        </Field>
      </div>

      <div className={card}>
        <h4 className={cardTitle}>Query &amp; Transfer ACLs</h4>
        {noteUnapplied("allow_query", "allow_transfer")}
        {techUnsupported && (
          <p className="text-xs text-muted-foreground">
            Technitium applies allow-query to each zone it serves as a network
            ACL: addresses and CIDRs (optionally prefixed with !), or any /
            none. localhost, localnets, key and ACL names are refused for this
            group.
          </p>
        )}
        <Field label="allow-query (comma-separated CIDRs / ACL names)">
          <input
            disabled={lock("allow_query")}
            className={inputCls}
            value={allowQuery}
            onChange={(e) => {
              setAllowQuery(e.target.value);
              setDirty(true);
            }}
            placeholder="any"
          />
        </Field>
        <Field label="allow-transfer (comma-separated CIDRs / ACL names)">
          <input
            disabled={lock("allow_transfer")}
            className={inputCls}
            value={allowTransfer}
            onChange={(e) => {
              setAllowTransfer(e.target.value);
              setDirty(true);
            }}
            placeholder="none"
          />
        </Field>
        <Field label="allow-query-cache (comma-separated CIDRs / ACL names)">
          <input
            className={inputCls}
            value={allowQueryCache}
            disabled={lock("allow_query_cache")}
            title={lockTitle("allow_query_cache")}
            onChange={(e) => {
              setAllowQueryCache(e.target.value);
              setDirty(true);
            }}
            placeholder="localhost, localnets"
          />
          <p className="text-xs text-muted-foreground">
            Who may read answers out of the resolver cache (BIND9). Left at the
            default (localhost, localnets) nothing is written and BIND applies
            the allow-recursion list above to the cache; only a different list
            here is written and replaces it.
          </p>
        </Field>
        <Field label="blackhole (comma-separated CIDRs / ACL names)">
          <input
            className={inputCls}
            value={blackhole}
            disabled={lock("blackhole")}
            title={lockTitle("blackhole")}
            onChange={(e) => {
              setBlackhole(e.target.value);
              setDirty(true);
            }}
            placeholder="none"
          />
          <p className="text-xs text-muted-foreground">
            Clients whose queries are dropped without any answer, and which this
            server never queries. BIND9 only. Blank = none.
          </p>
        </Field>
        <Field label="allow-update-forwarding (comma-separated CIDRs / ACL names)">
          <input
            className={inputCls}
            value={updateForwarding}
            disabled={lock("allow_update_forwarding")}
            title={lockTitle("allow_update_forwarding")}
            onChange={(e) => {
              setUpdateForwarding(e.target.value);
              setDirty(true);
            }}
            placeholder="none"
          />
          <p className="text-xs text-muted-foreground">
            Clients whose dynamic updates a secondary forwards to its primary
            (BIND9 only). A grant: blank = none, the default. The primary sees
            the forwarded update as coming from this secondary, so listing{" "}
            <code>any</code> or a wide range lets those clients through any
            address-based allow-update on the primary; prefer a narrow range or{" "}
            <code>key &lt;name&gt;</code>. A secondary zone can set its own list
            through the API.
          </p>
        </Field>
      </div>

      <DnstapCard
        form={dnstap}
        onChange={(next) => {
          setDnstap(next);
          setDirty(true);
        }}
        disabled={lock("dnstap")}
        lockTitle={lockTitle("dnstap")}
        note={note("dnstap")}
      />

      <div className={card}>
        <div className="flex items-center justify-between">
          <h4 className={cardTitle}>
            <FileText className="h-4 w-4 text-muted-foreground" /> Query Logging
          </h4>
          <label className="flex items-center gap-2 cursor-pointer text-sm">
            <input
              disabled={lock("query_log_enabled")}
              type="checkbox"
              checked={queryLogEnabled}
              onChange={(e) => {
                setQueryLogEnabled(e.target.checked);
                setDirty(true);
              }}
              className="h-4 w-4"
            />
            Enable
          </label>
        </div>
        {!queryLogEnabled && (
          <p className="text-xs text-muted-foreground">
            DNS query logs are disabled. Enable to record every query the DNS
            server receives, for debugging or audit purposes (high volume —
            large file growth).
          </p>
        )}
        {note("query_log_enabled", "response_log_enabled")}
        {queryLogEnabled && (
          <>
            {/* Response logging (#914). Nested inside the query-log gate
                because the response lines are written to the same
                channel — the API refuses the other combination rather
                than accepting a toggle that produces nothing. */}
            <label className="flex cursor-pointer items-start gap-2 rounded border bg-muted/20 p-2 text-sm">
              <input
                disabled={lock("response_log_enabled")}
                type="checkbox"
                checked={responseLogEnabled}
                onChange={(e) => {
                  setResponseLogEnabled(e.target.checked);
                  setDirty(true);
                }}
                className="mt-0.5 h-4 w-4"
              />
              <span>
                Record the outcome of each query
                <span className="mt-0.5 block text-xs text-muted-foreground">
                  Adds the RCODE (NOERROR / NXDOMAIN / REFUSED / SERVFAIL) and
                  answer count to every row in the Logs page, which is what
                  separates &ldquo;it is not DNS&rdquo; from &ldquo;an ACL is
                  rejecting this client&rdquo;. BIND9 only, and it roughly
                  doubles query-log volume — named writes a second line per
                  query.
                </span>
              </span>
            </label>
            {/* Sampling (#4730): the agent ships one query in N and keeps
                exact counters for all of them. */}
            <Field label="Sample 1 in N queries">
              <input
                type="number"
                min={1}
                step={1}
                disabled={lock("query_log_sample_rate")}
                className={selCls}
                value={queryLogSampleRate}
                aria-label="Query log sample rate"
                onChange={(e) => {
                  setQueryLogSampleRate(e.target.value);
                  setDirty(true);
                }}
              />
              <span className="mt-0.5 block text-xs text-muted-foreground">
                1 logs every query. At N above 1 the agent ships one query in N
                (plus every SERVFAIL and REFUSED when response logging is on)
                and keeps exact counters for the rest: totals, query types and
                response codes stay exact, top names and clients approximate.
              </span>
            </Field>
            <Field label="Severity">
              <select
                disabled={lock("query_log_severity")}
                className={selCls}
                value={queryLogSeverity}
                onChange={(e) => {
                  setQueryLogSeverity(e.target.value);
                  setDirty(true);
                }}
              >
                <option value="info">
                  info — normal queries (recommended)
                </option>
                <option value="debug">
                  debug — very verbose; for troubleshooting only
                </option>
                {/* #4841: the API also stores dynamic and "debug N". */}
                {!["info", "debug"].includes(queryLogSeverity) && (
                  <option value={queryLogSeverity}>{queryLogSeverity}</option>
                )}
              </select>
            </Field>
            <p className="text-xs text-muted-foreground">
              Logs the <code>queries</code> and <code>query-errors</code>{" "}
              categories to <code className="font-mono">{queryLogFile}</code>{" "}
              inside the DNS container, which is the file the Logs page&apos;s
              DNS Queries tab reads. The channel and path are fixed for that
              reason, and so is the severity floor: named logs queries at{" "}
              <code>info</code>, so anything quieter would empty the tab. View
              raw with{" "}
              <code className="font-mono">
                docker exec &lt;dns-container&gt; tail -f {queryLogFile}
              </code>
              .
            </p>
          </>
        )}
      </div>
    </fieldset>
  );
}

// ── Records Tab ───────────────────────────────────────────────────────────────
// Group-wide view of every record across every zone. Mirrors the IPAM subnet
// address-table filter pattern: per-column inputs with a contains/begins/ends
// /regex mode picker for text columns, dropdowns for Type / Zone / View /
// Source, click-to-sort on every header.

type RecordFilterMode = "contains" | "begins" | "ends" | "regex";

function applyTextFilter(
  value: string | null | undefined,
  filter: string,
  mode: RecordFilterMode,
): boolean {
  if (!filter) return true;
  const v = (value ?? "").toLowerCase();
  const f = filter.toLowerCase();
  if (mode === "begins") return v.startsWith(f);
  if (mode === "ends") return v.endsWith(f);
  if (mode === "regex") {
    try {
      return new RegExp(filter, "i").test(value ?? "");
    } catch {
      return true;
    }
  }
  return v.includes(f);
}

export function RecordsTab({
  group,
  onSelectZone,
}: {
  group: DNSServerGroup;
  onSelectZone: (z: DNSZone) => void;
}) {
  const qc = useQueryClient();
  const { canWriteRecords, canDeleteRecords, isSuperadmin } = useDnsGrants();
  // Server-side pagination + search (#455). `groupRecordSearch` matches
  // name / fqdn / value / type / zone on the server; the per-column filters
  // below stay client-side refinements over the current page.
  const [groupRecordSearch, setGroupRecordSearch] = useState("");
  // The box edits `groupRecordSearch` at once; the query follows 300 ms later
  // (#4077).
  const debouncedGroupRecordSearch = useDebouncedValue(groupRecordSearch);
  const [groupRecordPage, setGroupRecordPage] = useState(1);
  const groupRecordPageSize = 100;
  const groupRecordParams = useMemo(() => {
    const p: { page: number; page_size: number; search?: string } = {
      page: groupRecordPage,
      page_size: groupRecordPageSize,
    };
    if (debouncedGroupRecordSearch.trim())
      p.search = debouncedGroupRecordSearch.trim();
    return p;
  }, [groupRecordPage, debouncedGroupRecordSearch]);
  const {
    data: groupRecordsPage,
    isLoading,
    isFetching: groupRecordsFetching,
    error: groupRecordsError,
  } = useQuery({
    queryKey: ["dns-group-records", group.id, groupRecordParams],
    queryFn: () => dnsApi.listGroupRecords(group.id, groupRecordParams),
    // A new search keeps the previous rows (of this group) until it answers,
    // so the page below — and the search box in it — is never unmounted (#4077).
    placeholderData: (prev, prevQuery) =>
      prevQuery?.queryKey[1] === group.id ? prev : undefined,
  });
  const records = groupRecordsPage?.items ?? [];
  const recordsTotal = groupRecordsPage?.total ?? 0;
  const { data: zones = [] } = useQuery({
    queryKey: ["dns-zones", group.id],
    queryFn: () => dnsApi.listZones(group.id),
  });
  const { data: views = [] } = useQuery({
    queryKey: ["dns-views", group.id],
    queryFn: () => dnsApi.listViews(group.id),
  });

  type ColKey = "name" | "type" | "zone" | "value" | "ttl" | "view" | "source";

  const [colFilters, setColFilters] = useState<Record<ColKey, string>>({
    name: "",
    type: "",
    zone: "",
    value: "",
    ttl: "",
    view: "",
    source: "",
  });
  const [filterModes, setFilterModes] = useState<
    Partial<Record<ColKey, RecordFilterMode>>
  >({});
  const [editing, setEditing] = useState<DNSGroupRecord | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<DNSGroupRecord | null>(
    null,
  );

  const uniqueTypes = Array.from(
    new Set(records.map((r) => r.record_type)),
  ).sort();

  const filtered = records.filter((r) => {
    if (
      !applyTextFilter(
        r.name || "@",
        colFilters.name,
        filterModes.name ?? "contains",
      )
    )
      return false;
    if (colFilters.type && r.record_type !== colFilters.type) return false;
    if (
      !applyTextFilter(
        r.zone_name,
        colFilters.zone,
        filterModes.zone ?? "contains",
      )
    )
      return false;
    if (
      !applyTextFilter(
        r.value,
        colFilters.value,
        filterModes.value ?? "contains",
      )
    )
      return false;
    if (colFilters.ttl) {
      const ttlStr = r.ttl === null ? "" : String(r.ttl);
      if (!ttlStr.includes(colFilters.ttl)) return false;
    }
    if (colFilters.view) {
      if (colFilters.view === "__none__") {
        if (r.view_id) return false;
      } else if (r.view_id !== colFilters.view) {
        return false;
      }
    }
    if (colFilters.source) {
      const src = recordSource(r);
      if (src !== colFilters.source) return false;
    }
    return true;
  });

  const { sorted, sort, toggle } = useTableSort<DNSGroupRecord, ColKey>(
    filtered,
    { key: "name", dir: "asc" },
    (row, key) => {
      if (key === "name") return row.fqdn;
      if (key === "type") return row.record_type;
      if (key === "zone") return row.zone_name;
      if (key === "value") return row.value;
      if (key === "ttl") return row.ttl ?? -1;
      if (key === "view") return row.view_name ?? "";
      if (key === "source") return recordSource(row);
      return "";
    },
  );

  const deleteMut = useMutation({
    mutationFn: ({
      rec,
      permanent,
    }: {
      rec: DNSGroupRecord;
      permanent: boolean;
    }) => dnsApi.deleteRecord(group.id, rec.zone_id, rec.id, { permanent }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["dns-group-records", group.id] });
      qc.invalidateQueries({ queryKey: ["dns-records"] });
      setConfirmDelete(null);
    },
  });

  const hasActiveFilter = Object.values(colFilters).some(Boolean);
  function clearFilters() {
    setColFilters({
      name: "",
      type: "",
      zone: "",
      value: "",
      ttl: "",
      view: "",
      source: "",
    });
    setFilterModes({});
  }

  const TEXT_COLS: ColKey[] = ["name", "zone", "value", "ttl"];

  function renderFilterCell(col: ColKey) {
    if (col === "type") {
      return (
        <select
          value={colFilters.type}
          onChange={(e) =>
            setColFilters((p) => ({ ...p, type: e.target.value }))
          }
          className="w-full rounded border bg-background px-1.5 py-0.5 text-xs focus:outline-none focus:ring-1 focus:ring-ring"
        >
          <option value="">All</option>
          {uniqueTypes.map((t) => (
            <option key={t} value={t}>
              {t}
            </option>
          ))}
        </select>
      );
    }
    if (col === "view") {
      return (
        <select
          value={colFilters.view}
          onChange={(e) =>
            setColFilters((p) => ({ ...p, view: e.target.value }))
          }
          className="w-full rounded border bg-background px-1.5 py-0.5 text-xs focus:outline-none focus:ring-1 focus:ring-ring"
        >
          <option value="">All</option>
          <option value="__none__">— none —</option>
          {views.map((v) => (
            <option key={v.id} value={v.id}>
              {v.name}
            </option>
          ))}
        </select>
      );
    }
    if (col === "source") {
      return (
        <select
          value={colFilters.source}
          onChange={(e) =>
            setColFilters((p) => ({ ...p, source: e.target.value }))
          }
          className="w-full rounded border bg-background px-1.5 py-0.5 text-xs focus:outline-none focus:ring-1 focus:ring-ring"
        >
          <option value="">All</option>
          <option value="user">User</option>
          <option value="auto">Auto (IPAM/DHCP)</option>
          <option value="pool">DNS pool</option>
        </select>
      );
    }
    if (!TEXT_COLS.includes(col)) return null;
    const mode = filterModes[col] ?? "contains";
    return (
      <div className="flex items-center">
        <input
          type="text"
          value={colFilters[col]}
          onChange={(e) =>
            setColFilters((p) => ({ ...p, [col]: e.target.value }))
          }
          placeholder="Filter…"
          className="w-full min-w-0 rounded-l border border-r-0 bg-background px-1.5 py-0.5 text-xs focus:outline-none focus:ring-1 focus:ring-ring"
        />
        <FilterModePicker
          value={mode}
          onChange={(m) => setFilterModes((p) => ({ ...p, [col]: m }))}
        />
      </div>
    );
  }

  if (isLoading) {
    return <p className="text-sm text-muted-foreground">Loading records…</p>;
  }

  return (
    <div className="space-y-3">
      <div className="flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <input
            className="w-72 rounded-md border bg-background px-2 py-1 text-xs"
            placeholder="Search name / value / type / zone…"
            value={groupRecordSearch}
            onChange={(e) => {
              setGroupRecordSearch(e.target.value);
              setGroupRecordPage(1);
            }}
          />
          {/* A refused, failed or unanswered read has no count (#3385). */}
          {groupRecordsPage !== undefined && (
            <p className="text-xs text-muted-foreground">
              {filtered.length.toLocaleString()} of{" "}
              {recordsTotal.toLocaleString()}{" "}
              {recordsTotal === 1 ? "record" : "records"}
              {(groupRecordsFetching ||
                groupRecordSearch !== debouncedGroupRecordSearch) &&
                " · searching…"}
            </p>
          )}
        </div>
        <div className="flex items-center gap-2">
          <Pager
            page={groupRecordPage}
            total={recordsTotal}
            answered={groupRecordsPage !== undefined && !groupRecordsFetching}
            pageSize={groupRecordPageSize}
            onChange={setGroupRecordPage}
          />
          {hasActiveFilter && (
            <button
              onClick={(e) => {
                handOffFocusOnRemove(e.currentTarget);
                clearFilters();
              }}
              className="flex items-center gap-1 rounded-md border px-2 py-1 text-xs text-muted-foreground hover:bg-accent"
            >
              <X className="h-3 w-3" />
              Clear filters
            </button>
          )}
        </div>
      </div>

      <div className="overflow-hidden rounded-lg border max-md:overflow-x-auto">
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b bg-muted/40 text-xs">
              <SortableTh sortKey="name" sort={sort} onSort={toggle}>
                Name
              </SortableTh>
              <SortableTh sortKey="type" sort={sort} onSort={toggle}>
                Type
              </SortableTh>
              <SortableTh sortKey="zone" sort={sort} onSort={toggle}>
                Zone
              </SortableTh>
              <SortableTh sortKey="value" sort={sort} onSort={toggle}>
                Value
              </SortableTh>
              <SortableTh
                sortKey="ttl"
                sort={sort}
                onSort={toggle}
                align="right"
              >
                TTL
              </SortableTh>
              <SortableTh sortKey="view" sort={sort} onSort={toggle}>
                View
              </SortableTh>
              <SortableTh sortKey="source" sort={sort} onSort={toggle}>
                Source
              </SortableTh>
              <th className="px-2 py-2 text-right" />
            </tr>
            <tr className="border-b bg-muted/10 text-xs">
              {(
                [
                  "name",
                  "type",
                  "zone",
                  "value",
                  "ttl",
                  "view",
                  "source",
                ] as ColKey[]
              ).map((col) => (
                <td key={col} className="px-2 py-1">
                  {renderFilterCell(col)}
                </td>
              ))}
              <td />
            </tr>
          </thead>
          <tbody className={zebraBodyCls}>
            {sorted.length === 0 ? (
              <tr>
                <td
                  colSpan={8}
                  className="px-4 py-8 text-center text-sm text-muted-foreground"
                >
                  {groupRecordsError != null ? (
                    <ListReadError
                      error={groupRecordsError}
                      what="this group's records"
                    />
                  ) : recordsTotal === 0 &&
                    (groupRecordSearch.trim() ||
                      debouncedGroupRecordSearch.trim()) ? (
                    "No records match the search."
                  ) : recordsTotal === 0 ? (
                    "No records in this group yet."
                  ) : (
                    "No records match the active filters."
                  )}
                </td>
              </tr>
            ) : (
              sorted.map((rec) => {
                const zone = zones.find((z) => z.id === rec.zone_id);
                return (
                  <tr
                    key={rec.id}
                    className="border-b last:border-0 hover:bg-muted/20"
                  >
                    <td className="px-4 py-2 font-mono text-xs">
                      <button
                        onClick={() => zone && onSelectZone(zone)}
                        className="hover:underline"
                        title="Open zone"
                      >
                        {rec.fqdn}
                      </button>
                    </td>
                    <td className="px-4 py-2">
                      <span
                        className={`inline-flex items-center rounded px-1.5 py-0.5 text-[10px] font-medium ${RECORD_TYPE_BADGE[rec.record_type] ?? RECORD_TYPE_BADGE_FALLBACK}`}
                      >
                        {rec.record_type}
                      </span>
                    </td>
                    <td className="px-4 py-2 font-mono text-xs text-muted-foreground">
                      {rec.zone_name}
                    </td>
                    <td className="px-4 py-2 font-mono text-xs text-muted-foreground">
                      {rec.value}
                    </td>
                    <td className="px-4 py-2 text-right text-xs tabular-nums text-muted-foreground">
                      {rec.ttl ?? (
                        <span className="text-muted-foreground/40">—</span>
                      )}
                    </td>
                    <td className="px-4 py-2 text-xs text-muted-foreground">
                      {rec.view_name ?? (
                        <span className="text-muted-foreground/40">—</span>
                      )}
                    </td>
                    <td className="px-4 py-2">
                      {isPoolManagedRecord(rec) ? (
                        <span
                          className="inline-flex items-center rounded bg-sky-100 px-1.5 py-0.5 text-[10px] font-medium text-sky-700 dark:bg-sky-900/30 dark:text-sky-400"
                          title="Managed by a DNS pool"
                        >
                          pool
                        </span>
                      ) : rec.auto_generated ? (
                        <span
                          className="inline-flex items-center rounded bg-amber-100 px-1.5 py-0.5 text-[10px] font-medium text-amber-700 dark:bg-amber-900/30 dark:text-amber-400"
                          title="Auto-managed by IPAM or DHCP"
                        >
                          auto
                        </span>
                      ) : (
                        <span className="inline-flex items-center rounded bg-muted px-1.5 py-0.5 text-[10px] font-medium text-muted-foreground">
                          user
                        </span>
                      )}
                    </td>
                    <td className="px-2 py-2 text-right">
                      <div className="flex items-center justify-end gap-1">
                        {(() => {
                          // A disabled button takes no pointer events, so its
                          // own title never shows (#4820): the reason also
                          // rides a wrapping span that does.
                          const locked =
                            rec.auto_generated || isPoolManagedRecord(rec);
                          const editGate = permissionGate(
                            canWriteRecords,
                            NEEDS_DNS_WRITE,
                          );
                          const delGate = permissionGate(
                            canDeleteRecords,
                            NEEDS_DNS_DELETE,
                          );
                          const editTitle =
                            editGate.title ??
                            (isPoolManagedRecord(rec)
                              ? poolManagedReason(isSuperadmin)
                              : rec.auto_generated
                                ? "Auto-managed — edit the source IP/lease"
                                : "Edit");
                          const delTitle =
                            delGate.title ??
                            (isPoolManagedRecord(rec)
                              ? poolManagedReason(isSuperadmin)
                              : rec.auto_generated
                                ? "Auto-managed — delete the source IP/lease"
                                : "Delete");
                          return (
                            <>
                              <span
                                data-testid="rec-edit-reason"
                                title={
                                  locked || editGate.disabled
                                    ? editTitle
                                    : undefined
                                }
                                className="inline-flex"
                              >
                                <button
                                  onClick={() => setEditing(rec)}
                                  disabled={locked}
                                  className="rounded p-1 text-muted-foreground hover:text-foreground disabled:opacity-30 disabled:pointer-events-none"
                                  title={editTitle}
                                  aria-label="Edit"
                                  {...editGate}
                                >
                                  <Pencil className="h-3.5 w-3.5" />
                                </button>
                              </span>
                              <span
                                data-testid="rec-delete-reason"
                                title={
                                  locked || delGate.disabled
                                    ? delTitle
                                    : undefined
                                }
                                className="inline-flex"
                              >
                                <button
                                  onClick={() => setConfirmDelete(rec)}
                                  disabled={locked}
                                  className="rounded p-1 text-muted-foreground hover:text-destructive disabled:opacity-30 disabled:pointer-events-none"
                                  title={delTitle}
                                  aria-label="Delete"
                                  {...delGate}
                                >
                                  <Trash2 className="h-3.5 w-3.5" />
                                </button>
                              </span>
                            </>
                          );
                        })()}
                      </div>
                    </td>
                  </tr>
                );
              })
            )}
          </tbody>
        </table>
      </div>
      <Pager
        page={groupRecordPage}
        total={recordsTotal}
        answered={groupRecordsPage !== undefined && !groupRecordsFetching}
        pageSize={groupRecordPageSize}
        onChange={setGroupRecordPage}
      />

      {editing && (
        <RecordModal
          groupId={group.id}
          zoneId={editing.zone_id}
          zoneName={editing.zone_name}
          record={{
            id: editing.id,
            zone_id: editing.zone_id,
            view_id: editing.view_id,
            name: editing.name,
            fqdn: editing.fqdn,
            record_type: editing.record_type,
            value: editing.value,
            ttl: editing.ttl,
            priority: editing.priority,
            weight: editing.weight,
            port: editing.port,
            auto_generated: editing.auto_generated,
            tailscale_tenant_id: editing.tailscale_tenant_id ?? null,
            pool_member_id: editing.pool_member_id ?? null,
            created_at: editing.created_at,
            modified_at: editing.modified_at,
          }}
          onClose={() => {
            setEditing(null);
            qc.invalidateQueries({
              queryKey: ["dns-group-records", group.id],
            });
          }}
        />
      )}

      {confirmDelete && (
        <RecordDeleteModal
          label={
            <>
              <span className="font-mono font-medium">
                {confirmDelete.fqdn}
              </span>{" "}
              <span className="inline-flex items-center rounded bg-muted px-1.5 py-0.5 text-[10px] font-medium">
                {confirmDelete.record_type}
              </span>
            </>
          }
          isSuperadmin={isSuperadmin}
          mutation={deleteMut}
          onDelete={(permanent) =>
            deleteMut.mutate({ rec: confirmDelete, permanent })
          }
          onClose={() => {
            deleteMut.reset();
            setConfirmDelete(null);
          }}
        />
      )}
    </div>
  );
}

// ── Zones Tab ─────────────────────────────────────────────────────────────────

export function ZonesTab({
  group,
  onSelectZone,
}: {
  group: DNSServerGroup;
  onSelectZone: (z: DNSZone) => void;
}) {
  const { can } = useDnsGrants();
  const qc = useQueryClient();
  const [showAdd, setShowAdd] = useState(false);
  const [showFromTemplate, setShowFromTemplate] = useState(false);
  const [showZoneFilters, setShowZoneFilters] = useState(false);
  const [zoneNameFilter, setZoneNameFilter] = useState("");
  const [zoneTypeFilter, setZoneTypeFilter] = useState("");
  // #986 — "" is all scopes.
  const [zoneScopeFilter, setZoneScopeFilter] = useState<"" | ZoneNameScope>(
    "",
  );
  const [tagFilters, setTagFilters] = useState<string[]>([]);
  // The tag filter's textbox: where the empty state's Clear filters hands
  // focus, since no zones table is drawn while that empty state is (#5263).
  const tagFilterRef = useRef<HTMLDivElement | null>(null);
  const [selected, setSelected] = useState<Set<string>>(new Set());
  const [confirmBulkDelete, setConfirmBulkDelete] = useState(false);
  // Grouping-row collapse (#4203). The reverse folders share the sidebar's
  // set (present = open); every other group is open unless toggled here.
  const [sidebarOpen, setSidebarOpen] = useSharedSessionSet(
    `spatium.dns.expandedZones.${group.id}`,
  );
  const [rowToggled, setRowToggled] = useSharedSessionSet(
    `spatium.dns.zoneRowsToggled.${group.id}`,
  );

  const {
    data: zonesData,
    isFetching,
    error: zonesError,
  } = useQuery({
    queryKey: ["dns-zones", group.id, tagFilters],
    queryFn: () =>
      dnsApi.listZones(
        group.id,
        tagFilters.length > 0 ? { tag: tagFilters } : undefined,
      ),
  });
  const zones = zonesData ?? [];

  const { data: views = [] } = useQuery({
    queryKey: ["dns-views", group.id],
    queryFn: () => dnsApi.listViews(group.id),
  });

  const hasZoneFilter = !!(zoneNameFilter || zoneTypeFilter || zoneScopeFilter);
  const filteredZones = hasZoneFilter
    ? zones.filter((z) => {
        if (
          zoneNameFilter &&
          !z.name.toLowerCase().includes(zoneNameFilter.toLowerCase())
        )
          return false;
        if (zoneTypeFilter && z.zone_type !== zoneTypeFilter) return false;
        if (zoneScopeFilter && z.name_scope !== zoneScopeFilter) return false;
        return true;
      })
    : zones;
  const tree = buildDnsTree(filteredZones);
  // A tag or column filter leaves only matches in the list, so every group is
  // held open while one is active rather than hiding what was searched for.
  const filterActive = hasZoneFilter || tagFilters.length > 0;

  function groupFlag(domain: string): {
    open: boolean;
    toggle: () => void;
  } {
    const shared =
      domain === "in-addr.arpa"
        ? REVERSE_V4_KEY
        : domain === "ip6.arpa"
          ? REVERSE_V6_KEY
          : null;
    if (shared) {
      return {
        open: sidebarOpen.has(shared),
        toggle: () =>
          setSidebarOpen((prev) => {
            const n = new Set(prev);
            if (n.has(shared)) n.delete(shared);
            else n.add(shared);
            return n;
          }),
      };
    }
    const toggled = rowToggled.has(domain);
    return {
      open: (domain !== "arpa") !== toggled,
      toggle: () =>
        setRowToggled((prev) => {
          const n = new Set(prev);
          if (n.has(domain)) n.delete(domain);
          else n.add(domain);
          return n;
        }),
    };
  }
  function countZones(n: DnsTreeNode): number {
    return (
      (n.zone ? 1 : 0) +
      (n.twins?.length ?? 0) +
      n.children.reduce((a, c) => a + countZones(c), 0)
    );
  }

  const typeBadge: Record<string, string> = {
    primary: "bg-blue-500/15 text-blue-600",
    secondary: "bg-violet-500/15 text-violet-600",
    stub: "bg-amber-500/15 text-amber-600",
    forward: "bg-muted text-muted-foreground",
  };

  const filteredIds = filteredZones.map((z) => z.id);
  const allFilteredSelected =
    filteredIds.length > 0 && filteredIds.every((id) => selected.has(id));
  const someFilteredSelected =
    !allFilteredSelected && filteredIds.some((id) => selected.has(id));

  function toggleAll() {
    if (allFilteredSelected) {
      setSelected((prev) => {
        const next = new Set(prev);
        for (const id of filteredIds) next.delete(id);
        return next;
      });
    } else {
      setSelected((prev) => {
        const next = new Set(prev);
        for (const id of filteredIds) next.add(id);
        return next;
      });
    }
  }
  function toggleOne(id: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  // #1344 — every zone is its own DELETE, so every result is read. A
  // refused or failed delete leaves its zone in place: the dialog stays
  // open and says why, with only those zones still selected. A delete the
  // two-person approval queue took (#62) has not happened yet either; that
  // is said above the zones once the dialog closes.
  const [bulkDeleteError, setBulkDeleteError] = useState<string | null>(null);
  const [bulkDeleteNotice, setBulkDeleteNotice] = useState<string | null>(null);
  const bulkDeleteZones = useMutation({
    // #5264 — a repeat notice is a fresh live region, so it is announced.
    onMutate: () => setBulkDeleteNotice(null),
    mutationFn: (ids: string[]) =>
      Promise.allSettled(ids.map((id) => dnsApi.deleteZone(group.id, id))),
    onSuccess: (results, ids) => {
      qc.invalidateQueries({ queryKey: ["dns-zones", group.id] });
      const failed = ids.filter((_, i) => results[i].status === "rejected");
      const queued = results.filter(
        (r) => r.status === "fulfilled" && handleApprovalQueued(r.value),
      ).length;
      if (queued > 0) {
        qc.invalidateQueries({ queryKey: CHANGE_REQUEST_QUERY_KEY });
        setBulkDeleteNotice(
          queued === ids.length
            ? APPROVAL_QUEUED_MESSAGE
            : `${queued} of ${ids.length} zones: ${APPROVAL_QUEUED_MESSAGE}`,
        );
      }
      setSelected(new Set(failed));
      if (failed.length === 0) {
        setConfirmBulkDelete(false);
        return;
      }
      const reasons = [
        ...new Set(
          results.flatMap((r) =>
            r.status === "rejected" ? [formatApiError(r.reason)] : [],
          ),
        ),
      ];
      const what =
        failed.length < ids.length
          ? `${failed.length} of ${ids.length} zones were not deleted`
          : ids.length === 1
            ? "The zone was not deleted"
            : `None of the ${ids.length} zones were deleted`;
      setBulkDeleteError(`${what}: ${reasons.join("; ")}`);
    },
  });

  function renderZoneRows(node: DnsTreeNode, depth: number): React.ReactNode[] {
    const rows: React.ReactNode[] = [];
    const indent = depth * 14;
    const nodeZones = node.zone ? [node.zone, ...(node.twins ?? [])] : [];
    if (nodeZones.length > 0) {
      for (const z of nodeZones) {
        const sel = selected.has(z.id);
        rows.push(
          <ContextMenu key={z.id}>
            <ContextMenuTrigger asChild>
              <tr
                className={cn(
                  "border-b last:border-0 hover:bg-muted/30",
                  sel && "bg-primary/5",
                )}
              >
                <td className="w-8 px-2 py-1">
                  <input
                    type="checkbox"
                    checked={sel}
                    onChange={() => toggleOne(z.id)}
                    onClick={(e) => e.stopPropagation()}
                  />
                </td>
                <td
                  className="py-1 pr-2 cursor-pointer"
                  onClick={() => onSelectZone(z)}
                >
                  <span
                    className="inline-flex items-center gap-1.5"
                    style={{ paddingLeft: indent }}
                  >
                    {swatchCls(z.color) ? (
                      <span
                        className={cn(
                          "h-2 w-2 rounded-full flex-shrink-0",
                          swatchCls(z.color)!,
                        )}
                      />
                    ) : (
                      <FileText className="h-3 w-3 text-muted-foreground flex-shrink-0" />
                    )}
                    <span className="font-mono text-xs">
                      {z.name.replace(/\.$/, "")}
                    </span>
                    {node.twins && z.view_id && (
                      <span
                        className="rounded bg-muted px-1 py-0.5 text-[10px] text-muted-foreground"
                        data-testid="zone-view-chip"
                      >
                        view:{" "}
                        {views.find((v) => v.id === z.view_id)?.name ?? "?"}
                      </span>
                    )}
                    <CustomerChip customerId={z.customer_id} />
                  </span>
                </td>
                <td className="py-1 pr-2">
                  <ZoneScopePill
                    scope={z.name_scope}
                    detail={z.name_scope_detail}
                  />
                </td>
                <td className="py-1">
                  <span
                    className={`inline-flex items-center rounded px-1.5 py-0.5 text-[10px] font-medium ${typeBadge[z.zone_type] ?? "bg-muted text-muted-foreground"}`}
                  >
                    {z.zone_type}
                  </span>
                </td>
                <td className="py-1 tabular-nums text-xs text-muted-foreground">
                  {z.ttl}
                </td>
                <td className="py-1 text-xs">
                  {z.dnssec_enabled ? (
                    <span className="inline-flex items-center gap-1 text-emerald-600">
                      <Shield className="h-3 w-3" /> on
                    </span>
                  ) : (
                    <span className="text-muted-foreground/50">—</span>
                  )}
                </td>
                <td className="py-1 text-xs text-muted-foreground">
                  {z.last_pushed_at
                    ? new Date(z.last_pushed_at).toLocaleString()
                    : "—"}
                </td>
                <td className="py-1 pr-2 text-right">
                  <button
                    onClick={(e) => {
                      e.stopPropagation();
                      onSelectZone(z);
                    }}
                    className="inline-flex h-5 w-5 items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground"
                    title="Open zone"
                  >
                    <Pencil className="h-3 w-3" />
                  </button>
                </td>
              </tr>
            </ContextMenuTrigger>
            <ContextMenuContent>
              <ContextMenuLabel>{z.name.replace(/\.$/, "")}</ContextMenuLabel>
              <ContextMenuSeparator />
              <ContextMenuItem onSelect={() => onSelectZone(z)}>
                Open Zone
              </ContextMenuItem>
              <ContextMenuItem
                onSelect={() => void copyOrAlert(z.name.replace(/\.$/, ""))}
              >
                Copy Name
              </ContextMenuItem>
              <ContextMenuItem
                onSelect={async () => {
                  const { data, filename } = await dnsApi.exportZone(
                    group.id,
                    z.id,
                  );
                  const name =
                    filename ??
                    `${z.name.replace(/\.$/, "")}-${_utcTimestampSuffix()}.zone`;
                  downloadBlob(data, name, "text/dns");
                }}
              >
                Export Zone File
              </ContextMenuItem>
            </ContextMenuContent>
          </ContextMenu>,
        );
      }
    } else {
      const flag = groupFlag(node.domain);
      const open = filterActive || flag.open;
      rows.push(
        <tr
          key={`folder:${node.domain}`}
          className="bg-muted/10 border-b last:border-0"
        >
          <td />
          <td colSpan={7} className="py-0.5">
            <button
              type="button"
              className="inline-flex items-center gap-1.5 text-[11px] text-muted-foreground/70 hover:text-foreground disabled:cursor-default disabled:opacity-100 disabled:hover:text-muted-foreground/70"
              style={{ paddingLeft: indent }}
              aria-expanded={open}
              disabled={filterActive}
              title={
                filterActive
                  ? "Clear the filter to collapse"
                  : open
                    ? "Collapse"
                    : "Expand"
              }
              onClick={flag.toggle}
            >
              {open ? (
                <ChevronDown className="h-3 w-3" />
              ) : (
                <ChevronRight className="h-3 w-3" />
              )}
              <Folder className="h-3 w-3" />.{node.domain}
              {!open && (
                <span className="tabular-nums">({countZones(node)})</span>
              )}
            </button>
          </td>
        </tr>,
      );
      if (!open) return rows;
    }
    for (const child of node.children) {
      rows.push(...renderZoneRows(child, depth + 1));
    }
    return rows;
  }

  return (
    <div>
      <div className="flex items-center justify-between mb-2 gap-2 flex-wrap">
        <span className="text-xs font-medium text-muted-foreground uppercase tracking-wider">
          {/* The count is the length of the list below it, so a read that was
              refused, failed or has not answered yet draws none (#3385). */}
          {zonesData !== undefined && (
            <>
              {hasZoneFilter
                ? `${filteredZones.length} / ${zones.length}`
                : zones.length}{" "}
              zone{zones.length !== 1 ? "s" : ""}
            </>
          )}
          {selected.size > 0 && (
            <span className="ml-2 text-primary normal-case tracking-normal">
              {selected.size} selected
            </span>
          )}
        </span>
        <div className="flex items-center gap-2 flex-wrap">
          {selected.size > 0 && (
            <>
              <button
                onClick={() => setConfirmBulkDelete(true)}
                className="flex items-center gap-1 rounded-md bg-destructive px-2 py-1 text-xs text-destructive-foreground hover:bg-destructive/90 disabled:cursor-not-allowed disabled:opacity-50"
                {...permissionGate(
                  can("delete", "dns_zone"),
                  NEEDS_ZONE_DELETE,
                )}
              >
                <Trash2 className="h-3 w-3" /> Delete {selected.size}
              </button>
              <button
                onClick={(e) => {
                  handOffFocusOnRemove(e.currentTarget);
                  setSelected(new Set());
                }}
                className="rounded-md border px-2 py-1 text-xs hover:bg-accent"
              >
                Clear
              </button>
              <span className="h-4 w-px bg-border" />
            </>
          )}
          <button
            onClick={() => setShowZoneFilters((v) => !v)}
            title="Toggle filters"
            className={`flex items-center gap-1 rounded-md border px-2 py-1 text-xs hover:bg-accent ${showZoneFilters ? "bg-muted" : ""}`}
          >
            <Filter className="h-3 w-3" />
            {hasZoneFilter && (
              <span className="h-1.5 w-1.5 rounded-full bg-primary" />
            )}
          </button>
          <button
            className="flex items-center gap-1 rounded-md border px-2 py-1 text-xs hover:bg-muted disabled:opacity-50"
            disabled={zones.length === 0}
            onClick={async () => {
              const { data, filename } = await dnsApi.exportAllZones(group.id);
              const name =
                filename ??
                `dns-zones-${group.id}-${_utcTimestampSuffix()}.zip`;
              downloadBlob(data, name, "application/zip");
            }}
          >
            <Download className="h-3.5 w-3.5" /> Export All
          </button>
          <button
            className="flex items-center gap-1 rounded-md border px-2 py-1 text-xs hover:bg-muted/50 disabled:cursor-not-allowed disabled:opacity-50"
            onClick={() => setShowFromTemplate(true)}
            title="Stamp a starter zone from a curated template (mail, AD, web, k8s)"
            {...permissionGate(can("write", "dns_zone"), NEEDS_ZONE_WRITE)}
          >
            <Sparkles className="h-3 w-3" /> From Template
          </button>
          <button
            className="flex items-center gap-1 rounded-md bg-primary px-2 py-1 text-xs text-primary-foreground hover:bg-primary/90 disabled:cursor-not-allowed disabled:opacity-50"
            onClick={() => setShowAdd(true)}
            {...permissionGate(can("write", "dns_zone"), NEEDS_ZONE_WRITE)}
          >
            <Plus className="h-3 w-3" /> Add Zone
          </button>
        </div>
      </div>

      <div className="mb-3" ref={tagFilterRef}>
        <TagFilterChips
          value={tagFilters}
          onChange={setTagFilters}
          placeholder="Filter zones by tag — try env or env:prod…"
        />
      </div>

      {showZoneFilters && (
        <div className="mb-3 flex items-center gap-2 rounded-md border bg-muted/10 px-3 py-2">
          <input
            type="text"
            value={zoneNameFilter}
            onChange={(e) => setZoneNameFilter(e.target.value)}
            placeholder="Filter by name…"
            className="flex-1 rounded border border-border bg-background px-2 py-1 text-xs focus:outline-none focus:ring-1 focus:ring-ring"
          />
          <select
            value={zoneTypeFilter}
            onChange={(e) => setZoneTypeFilter(e.target.value)}
            className="rounded border border-border bg-background px-2 py-1 text-xs focus:outline-none focus:ring-1 focus:ring-ring"
          >
            <option value="">All types</option>
            {["primary", "secondary", "stub", "forward"].map((t) => (
              <option key={t} value={t}>
                {t}
              </option>
            ))}
          </select>
          <select
            value={zoneScopeFilter}
            onChange={(e) =>
              setZoneScopeFilter(e.target.value as "" | ZoneNameScope)
            }
            title="Filter by the TLD scope of the zone name (#986)"
            className="rounded border border-border bg-background px-2 py-1 text-xs focus:outline-none focus:ring-1 focus:ring-ring"
          >
            <option value="">All scopes</option>
            <option value="public">Public</option>
            <option value="reserved">Private (reserved)</option>
            <option value="undelegated">Undelegated</option>
            <option value="reverse">Reverse</option>
          </select>
          {hasZoneFilter && (
            <button
              onClick={(e) => {
                handOffFocusOnRemove(e.currentTarget);
                setZoneNameFilter("");
                setZoneTypeFilter("");
                setZoneScopeFilter("");
              }}
              className="text-xs text-muted-foreground hover:text-foreground"
              title="Clear filters"
            >
              <X className="h-3.5 w-3.5" />
            </button>
          )}
        </div>
      )}

      {bulkDeleteNotice && (
        <div
          role="status"
          className="mb-2 flex items-center justify-between rounded-md border bg-amber-50 px-3 py-1.5 text-xs dark:bg-amber-900/10"
        >
          <span>{bulkDeleteNotice}</span>
          <button
            onClick={(e) => {
              handOffFocusOnRemove(e.currentTarget);
              setBulkDeleteNotice(null);
            }}
            className="rounded-md border px-2 py-1 hover:bg-muted"
          >
            Dismiss
          </button>
        </div>
      )}
      {isFetching && zones.length === 0 && (
        <p className="text-sm text-muted-foreground">Loading…</p>
      )}
      {zones.length === 0 && !isFetching && (
        <p className="text-sm text-muted-foreground italic">
          {zonesError != null ? (
            <ListReadError error={zonesError} what="this group's zones" />
          ) : tagFilters.length > 0 ? (
            <>
              No zones match the selected tags.{" "}
              <button
                type="button"
                onClick={(e) => {
                  handOffFocusOnRemove(
                    e.currentTarget,
                    () => tagFilterRef.current?.querySelector("input") ?? null,
                  );
                  setTagFilters([]);
                }}
                className="not-italic text-primary underline hover:no-underline"
              >
                Clear filters
              </button>
            </>
          ) : (
            `No zones yet.${can("write", "dns_zone") ? ' Click "Add Zone" to create one.' : ""}`
          )}
        </p>
      )}
      {hasZoneFilter && filteredZones.length === 0 && zones.length > 0 && (
        <p className="text-sm text-muted-foreground italic">
          No zones match the current filter.
        </p>
      )}

      {zones.length > 0 && (
        <div className="rounded-md border overflow-x-auto">
          <table className="w-full text-sm">
            <thead>
              <tr className="border-b bg-muted/30 text-left text-[10px] uppercase tracking-wider text-muted-foreground">
                <th className="w-8 px-2 py-1.5">
                  <input
                    type="checkbox"
                    checked={allFilteredSelected}
                    ref={(el) => {
                      if (el) el.indeterminate = someFilteredSelected;
                    }}
                    onChange={toggleAll}
                    aria-label="Select all filtered zones"
                  />
                </th>
                <th className="py-1.5 font-medium">Name</th>
                <th className="py-1.5 font-medium">Scope</th>
                <th className="py-1.5 font-medium">Type</th>
                <th className="py-1.5 font-medium">TTL</th>
                <th className="py-1.5 font-medium">DNSSEC</th>
                <th className="py-1.5 font-medium">Last Push</th>
                <th className="py-1.5" />
              </tr>
            </thead>
            <tbody className={zebraBodyCls}>
              {tree.flatMap((root) => renderZoneRows(root, 0))}
            </tbody>
          </table>
        </div>
      )}

      {showAdd && (
        <ZoneModal
          groupId={group.id}
          views={views}
          onClose={() => setShowAdd(false)}
        />
      )}
      {showFromTemplate && (
        <ZoneTemplateModal
          groupId={group.id}
          views={views}
          onClose={() => setShowFromTemplate(false)}
          onCreated={(zone) => {
            setShowFromTemplate(false);
            // Navigate the operator straight into the freshly-created zone.
            onSelectZone(zone);
          }}
        />
      )}

      {confirmBulkDelete && (
        <BulkDeleteZonesDialog
          count={selected.size}
          isPending={bulkDeleteZones.isPending}
          error={bulkDeleteError}
          onClose={() => {
            setConfirmBulkDelete(false);
            setBulkDeleteError(null);
          }}
          onConfirm={() => {
            setBulkDeleteError(null);
            setBulkDeleteNotice(null);
            bulkDeleteZones.mutate(Array.from(selected));
          }}
        />
      )}
    </div>
  );
}

// ── Blocklists Tab ────────────────────────────────────────────────────────────

/**
 * Choose where a blocking list applies (#876), as a section of the Edit
 * dialog (#4182) — it was a separate funnel button and dialog before.
 *
 * The backend has carried two independent relationships since #24 —
 * ``server_groups`` (every client of the group) and ``views`` (only
 * clients matching that view's address list) — but the UI only ever wrote
 * the first, so per-subnet filtering was unreachable from the product
 * despite being fully rendered by the agent.
 *
 * Both are written in one PUT so the two halves can't diverge, and so the
 * de-assigned groups get woken too (the endpoint unions old and new
 * affected groups before publishing the config wake).
 */
type BlocklistScopeCtx = { group: DNSServerGroup; views: DNSView[] };

function useBlocklistScope(list: DNSBlockList, ctx: BlocklistScopeCtx) {
  const { group, views } = ctx;
  // What the dialog opened with: save sends only the DIFFERENCE from this,
  // as add / remove deltas, so a group or view another client attached since
  // the tab loaded is never dropped by a replace-the-set write (#3737).
  const [initialWhole] = useState(list.applied_group_ids.includes(group.id));
  const [wholeGroup, setWholeGroup] = useState(initialWhole);
  // Only THIS group's views — the checkbox list renders no others, so
  // seeding from the raw ``applied_view_ids`` would park an un-unpickable
  // id in the state that the footer then counts ("Applies to 1 view" about a
  // view of some other group) and that ships duplicated in the PUT alongside
  // ``otherViews``.
  const [initialPicked] = useState<Set<string>>(() => {
    const thisGroups = new Set(views.map((v) => v.id));
    return new Set(
      (list.applied_view_ids ?? []).filter((v) => thisGroups.has(v)),
    );
  });
  const [picked, setPicked] = useState<Set<string>>(
    () => new Set(initialPicked),
  );
  // Deltas only: this section speaks for THIS group and its views, and
  // the server applies them to the stored sets, so assignments made
  // elsewhere since the tab loaded survive.
  const delta = () => {
    const addViews = Array.from(picked).filter((v) => !initialPicked.has(v));
    const removeViews = Array.from(initialPicked).filter((v) => !picked.has(v));
    return {
      ...(wholeGroup && !initialWhole
        ? { add_server_group_ids: [group.id] }
        : {}),
      ...(!wholeGroup && initialWhole
        ? { remove_server_group_ids: [group.id] }
        : {}),
      ...(addViews.length ? { add_view_ids: addViews } : {}),
      ...(removeViews.length ? { remove_view_ids: removeViews } : {}),
    };
  };
  return { wholeGroup, setWholeGroup, picked, setPicked, delta };
}

function BlocklistScopeFields({
  ctx,
  scope,
}: {
  ctx: BlocklistScopeCtx;
  scope: ReturnType<typeof useBlocklistScope>;
}) {
  const { group, views } = ctx;
  const { wholeGroup, setWholeGroup, picked, setPicked } = scope;
  const { data: servers = [] } = useQuery({
    queryKey: ["dns-servers", group.id],
    queryFn: () => dnsApi.listServers(group.id),
  });
  const nonBind = Array.from(
    new Set(servers.filter((s) => s.driver !== "bind9").map((s) => s.driver)),
  );
  const nothingSelected = !wholeGroup && picked.size === 0;
  // #4608 — only BIND9 (RPZ) and agent-managed Technitium render a blocklist
  // (the backend's `blocklist` driver capability). A group with servers and
  // none of those applies nothing, and the server refuses a NEW assignment to
  // it, so the unchecked boxes are disabled (a stored one can be unchecked).
  const inert =
    servers.length > 0 &&
    !servers.some((s) => s.driver === "bind9" || s.driver === "technitium");

  return (
    <fieldset className="space-y-3 rounded-md border p-3">
      <legend className="px-1 text-xs font-medium text-muted-foreground">
        Applies to
      </legend>
      {inert && (
        <div className="rounded-md border border-red-500/40 bg-red-500/5 p-2 text-xs text-red-700 dark:text-red-400">
          This group runs {nonBind.join(" / ")}, which renders no blocklist, so
          a blocklist here blocks nothing. Assign the list to a BIND9 group
          instead.
        </div>
      )}
      {nonBind.length > 0 && !inert && (
        <div className="rounded-md border border-amber-500/40 bg-amber-500/5 p-2 text-xs text-amber-700 dark:text-amber-400">
          This group also runs {nonBind.join(" / ")}, which
          {nonBind.length === 1 ? " does" : " do"} not render RPZ blocking.
          Scoping affects the BIND9 servers only.
        </div>
      )}

      <label className="flex cursor-pointer items-start gap-2 rounded-md border p-2.5 hover:bg-accent/30">
        <input
          type="checkbox"
          className="mt-0.5"
          checked={wholeGroup}
          disabled={inert && !wholeGroup}
          onChange={(e) => setWholeGroup(e.target.checked)}
        />
        <span className="text-sm">
          <span className="font-medium">Whole group</span>
          <span className="block text-xs text-muted-foreground">
            Every client {group.name} answers, including clients of every view.
          </span>
        </span>
      </label>

      <div>
        <p className="mb-1 text-xs font-medium text-muted-foreground">
          Specific views
        </p>
        {views.length === 0 ? (
          <p className="rounded-md border border-dashed p-3 text-xs text-muted-foreground">
            No views defined in this group. Create one on the Views tab to apply
            a list to a subset of clients — that is how "adult lists on the
            guest VLAN only" is expressed.
          </p>
        ) : (
          <div className="space-y-1">
            {views.map((v) => (
              <label
                key={v.id}
                className={cn(
                  "flex cursor-pointer items-start gap-2 rounded-md border p-2 hover:bg-accent/30",
                  wholeGroup && "opacity-50",
                )}
              >
                <input
                  type="checkbox"
                  className="mt-0.5"
                  checked={picked.has(v.id)}
                  disabled={inert && !picked.has(v.id)}
                  onChange={() =>
                    setPicked((prev) => {
                      const next = new Set(prev);
                      if (next.has(v.id)) next.delete(v.id);
                      else next.add(v.id);
                      return next;
                    })
                  }
                />
                <span className="min-w-0 text-sm">
                  <span className="font-mono">{v.name}</span>
                  <span className="mt-0.5 flex flex-wrap gap-1">
                    {v.match_clients.map((c) => (
                      <span
                        key={c}
                        className="inline-flex items-center rounded bg-muted px-1.5 py-0.5 text-[11px] font-mono"
                      >
                        {c}
                      </span>
                    ))}
                  </span>
                </span>
              </label>
            ))}
          </div>
        )}
        {wholeGroup && picked.size > 0 && (
          <p className="mt-1 text-[11px] text-muted-foreground">
            The group-wide assignment already covers every view, so these
            per-view selections add nothing while it is on. They are kept so
            unchecking "Whole group" narrows the list rather than removing it
            everywhere.
          </p>
        )}
      </div>

      <p className="text-xs text-muted-foreground">
        {nothingSelected
          ? "Not applied anywhere in this group."
          : wholeGroup
            ? "Applies to every client of this group."
            : `Applies to ${picked.size} view${picked.size === 1 ? "" : "s"}.`}
      </p>
    </fieldset>
  );
}

export function BlocklistsTab({ group }: { group: DNSServerGroup }) {
  const qc = useQueryClient();
  const { isSuperadmin } = useDnsGrants();
  const [selected, setSelected] = useState<DNSBlockList | null>(null);
  const [showCreate, setShowCreate] = useState(false);
  const [showCatalog, setShowCatalog] = useState(false);
  const [showServices, setShowServices] = useState(false);
  const { enabled: moduleOn } = useFeatureModules();
  const contentFilterOn = moduleOn("dns.content_filtering");
  const [editList, setEditList] = useState<DNSBlockList | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<DNSBlockList | null>(null);
  // #876 — per-view scoping. Editing which views a list applies to is a
  // separate action from the group-wide Apply/Detach toggle, because they
  // write two different relationships.
  // Bulk-select state. Keyed by blocklist id; spans both sections so the
  // operator can apply / detach / refresh / delete a mixed selection.
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set());
  const [confirmBulkDelete, setConfirmBulkDelete] = useState(false);

  // Track baselines so we can detect when an in-flight refresh has actually
  // finished writing rows. Stamping `last_synced_at` is the proxy.
  const refreshBaselineRef = useRef<Map<string, string | null>>(new Map());
  // Per-row in-flight set; the refresh task takes 10–60s, far longer than
  // the API call to enqueue it. Driven by onMutate / onError plus an
  // effect that clears entries once the row's last_synced_at advances.
  const [refreshing, setRefreshing] = useState<Set<string>>(new Set());

  const {
    data: listsData,
    isFetching,
    error: listError,
  } = useQuery({
    queryKey: ["dns-blocklists"],
    queryFn: () => dnsBlocklistApi.list(),
    // While any row is mid-refresh, poll every 3s so the entry_count
    // updates without the operator having to refresh the page. The
    // task itself takes 10–60s; the refetch interval clears once
    // every pending row's last_synced_at has advanced past its baseline.
    refetchInterval: refreshing.size > 0 ? 3000 : false,
  });
  const lists = listsData ?? [];

  // Clear the per-row pending flag as soon as the row's last_synced_at
  // advances past the value it had when the refresh was kicked off.
  useEffect(() => {
    if (refreshing.size === 0) return;
    setRefreshing((prev) => {
      const next = new Set(prev);
      for (const id of prev) {
        const baseline = refreshBaselineRef.current.get(id) ?? null;
        const row = lists.find((l) => l.id === id);
        if (row && row.last_synced_at && row.last_synced_at !== baseline) {
          next.delete(id);
          refreshBaselineRef.current.delete(id);
        }
      }
      return next.size === prev.size ? prev : next;
    });
  }, [lists, refreshing]);

  const { data: views = [] } = useQuery({
    queryKey: ["dns-views", group.id],
    queryFn: () => dnsApi.listViews(group.id),
  });
  const { data: servers = [] } = useQuery({
    queryKey: ["dns-servers", group.id],
    queryFn: () => dnsApi.listServers(group.id),
  });
  const nonApplying = servers.filter((s) => s.applies_blocklists === false);
  const viewIds = useMemo(() => new Set(views.map((v) => v.id)), [views]);
  const viewName = useMemo(
    () => new Map(views.map((v) => [v.id, v.name])),
    [views],
  );

  /** Views of THIS group that ``l`` is scoped to. */
  const scopedViews = (l: DNSBlockList) =>
    (l.applied_view_ids ?? []).filter((id) => viewIds.has(id));

  // A list scoped to a view of this group IS applied here — the bundle
  // renders it inside that view's ``response-policy``. Classifying purely
  // on ``applied_group_ids`` (as this did before #876 surfaced view
  // scoping) filed those lists under "Available (not applied)", which
  // reads as "this list is doing nothing" about a list that is actively
  // filtering a VLAN.
  const groupAssigned = (l: DNSBlockList) =>
    l.applied_group_ids.includes(group.id);
  const appliesHere = (l: DNSBlockList) =>
    l.applied_group_ids.includes(group.id) || scopedViews(l).length > 0;
  const applied = lists.filter(appliesHere);
  const other = lists.filter((l) => !appliesHere(l));

  // Selection helpers — both per-row and per-section.
  function toggleOne(id: string) {
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }
  function toggleSection(rows: DNSBlockList[]) {
    const ids = rows.map((r) => r.id);
    const allSel = ids.length > 0 && ids.every((id) => selectedIds.has(id));
    setSelectedIds((prev) => {
      const next = new Set(prev);
      if (allSel) ids.forEach((id) => next.delete(id));
      else ids.forEach((id) => next.add(id));
      return next;
    });
  }
  const selectedRows = lists.filter((l) => selectedIds.has(l.id));
  const selCount = selectedRows.length;
  const selAppliedCount = selectedRows.filter((l) =>
    l.applied_group_ids.includes(group.id),
  ).length;
  const selDetachedCount = selCount - selAppliedCount;
  const selRefreshableCount = selectedRows.filter(
    (l) => l.source_type === "url" && l.feed_url,
  ).length;

  const deleteMut = useMutation({
    mutationFn: (id: string) => dnsBlocklistApi.delete(id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["dns-blocklists"] });
      setConfirmDelete(null);
      if (selected && confirmDelete && selected.id === confirmDelete.id)
        setSelected(null);
    },
  });

  // #4624 — why the last Apply (row or bulk) was refused, shown above the lists.
  const [applyError, setApplyError] = useState<string | null>(null);
  const toggleAssignment = useMutation({
    mutationFn: async ({
      list,
      assign,
    }: {
      list: DNSBlockList;
      assign: boolean;
    }) => {
      return dnsBlocklistApi.updateAssignments(
        list.id,
        assign
          ? { add_server_group_ids: [group.id] }
          : { remove_server_group_ids: [group.id] },
      );
    },
    onMutate: () => setApplyError(null),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["dns-blocklists"] }),
    // #4624 — a refused assignment (a group that cannot apply a blocklist is
    // a 422) says why; the list stays where it was.
    onError: (e, { list }) =>
      setApplyError(`${list.name}: ${formatApiError(e, "Update failed")}`),
  });

  const refreshMut = useMutation({
    mutationFn: (id: string) => dnsBlocklistApi.refresh(id),
    onMutate: (id) => {
      const row = lists.find((l) => l.id === id);
      refreshBaselineRef.current.set(id, row?.last_synced_at ?? null);
      setRefreshing((prev) => new Set(prev).add(id));
    },
    onSuccess: () => qc.invalidateQueries({ queryKey: ["dns-blocklists"] }),
    onError: (_e, id) => {
      setRefreshing((prev) => {
        const next = new Set(prev);
        next.delete(id);
        return next;
      });
      refreshBaselineRef.current.delete(id);
    },
  });

  // Bulk mutations — fan out via Promise.allSettled. Per-list scale is
  // small (a few dozen at most), so client-side fan-out beats adding a
  // bulk endpoint for now.
  const bulkApply = useMutation({
    mutationFn: async (ids: string[]) => {
      const targets = lists.filter(
        (l) => ids.includes(l.id) && !l.applied_group_ids.includes(group.id),
      );
      const results = await Promise.allSettled(
        targets.map((l) =>
          dnsBlocklistApi.updateAssignments(l.id, {
            add_server_group_ids: [group.id],
          }),
        ),
      );
      return { targets, results };
    },
    onMutate: () => setApplyError(null),
    onSuccess: ({ targets, results }) => {
      qc.invalidateQueries({ queryKey: ["dns-blocklists"] });
      // #4624 — every result is read: a refused list (name + reason) is
      // reported and stays selected; the lists that did apply are counted.
      const refused = targets.flatMap((l, i) => {
        const r = results[i];
        return r.status === "rejected"
          ? [`${l.name}: ${formatApiError(r.reason, "Update failed")}`]
          : [];
      });
      const applied = targets.length - refused.length;
      setSelectedIds(
        new Set(
          targets
            .filter((_, i) => results[i].status === "rejected")
            .map((l) => l.id),
        ),
      );
      if (refused.length > 0) {
        setApplyError(
          `${applied} applied, ${refused.length} refused. ${refused.join("; ")}`,
        );
      }
    },
  });
  const bulkDetach = useMutation({
    mutationFn: async (ids: string[]) => {
      const targets = lists.filter(
        (l) => ids.includes(l.id) && l.applied_group_ids.includes(group.id),
      );
      await Promise.allSettled(
        targets.map((l) =>
          dnsBlocklistApi.updateAssignments(l.id, {
            remove_server_group_ids: [group.id],
          }),
        ),
      );
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["dns-blocklists"] });
      setSelectedIds(new Set());
    },
  });
  const bulkRefresh = useMutation({
    mutationFn: async (ids: string[]) => {
      const targets = lists.filter(
        (l) => ids.includes(l.id) && l.source_type === "url" && l.feed_url,
      );
      // Stamp baselines + flip per-row spinners up-front so the existing
      // single-row polling logic clears them once last_synced_at advances.
      for (const l of targets) {
        refreshBaselineRef.current.set(l.id, l.last_synced_at ?? null);
      }
      setRefreshing((prev) => {
        const next = new Set(prev);
        for (const l of targets) next.add(l.id);
        return next;
      });
      const results = await Promise.allSettled(
        targets.map((l) => dnsBlocklistApi.refresh(l.id)),
      );
      // Roll back spinners for any failed enqueue. Successes stay spinning
      // until last_synced_at moves.
      const failedIds = targets
        .filter((_, i) => results[i].status === "rejected")
        .map((l) => l.id);
      if (failedIds.length > 0) {
        setRefreshing((prev) => {
          const next = new Set(prev);
          for (const id of failedIds) next.delete(id);
          return next;
        });
        for (const id of failedIds) refreshBaselineRef.current.delete(id);
      }
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["dns-blocklists"] });
      setSelectedIds(new Set());
    },
  });
  // Every list is its own DELETE, so every result is read (#3822): a refused
  // delete leaves its list in place, the dialog stays open and says why, and
  // only the lists that were not deleted stay selected.
  const [bulkDeleteError, setBulkDeleteError] = useState<string | null>(null);
  const bulkDelete = useMutation({
    mutationFn: (ids: string[]) =>
      Promise.allSettled(ids.map((id) => dnsBlocklistApi.delete(id))),
    onSuccess: (results, ids) => {
      qc.invalidateQueries({ queryKey: ["dns-blocklists"] });
      const failed = ids.filter((_, i) => results[i].status === "rejected");
      setSelectedIds(new Set(failed));
      if (failed.length === 0) {
        setConfirmBulkDelete(false);
        return;
      }
      const reasons = [
        ...new Set(
          results.flatMap((r) =>
            r.status === "rejected" ? [formatApiError(r.reason)] : [],
          ),
        ),
      ];
      const what =
        failed.length < ids.length
          ? `${failed.length} of ${ids.length} blocking lists were not deleted`
          : ids.length === 1
            ? "The blocking list was not deleted"
            : `None of the ${ids.length} blocking lists were deleted`;
      setBulkDeleteError(`${what}: ${reasons.join("; ")}`);
    },
  });

  if (selected) {
    return (
      <BlocklistDetail
        list={selected}
        onBack={() => {
          setSelected(null);
          qc.invalidateQueries({ queryKey: ["dns-blocklists"] });
        }}
      />
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <span className="text-xs font-medium text-muted-foreground uppercase tracking-wider">
          {/* A refused, failed or unanswered read has no count (#3385). */}
          {listsData !== undefined && (
            <>
              {lists.length} blocking list{lists.length !== 1 ? "s" : ""}
            </>
          )}
        </span>
        <div className="flex items-center gap-2">
          <button
            className="flex items-center gap-1 rounded-md border px-2 py-1 text-xs hover:bg-muted/50 disabled:cursor-not-allowed disabled:opacity-50"
            onClick={() => setShowCatalog(true)}
            title="Subscribe to a curated public blocklist (StevenBlack / Hagezi / OISD / AdGuard / …)"
            {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
          >
            <Sparkles className="h-3 w-3" /> Browse Catalog
          </button>
          {contentFilterOn && (
            <button
              className="flex items-center gap-1 rounded-md border px-2 py-1 text-xs hover:bg-muted disabled:cursor-not-allowed disabled:opacity-50"
              onClick={() => setShowServices(true)}
              title="Block whole services (YouTube, TikTok, gaming, …) on a blocklist"
              {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
            >
              <Shield className="h-3 w-3" /> Services
            </button>
          )}
          <button
            className="flex items-center gap-1 rounded-md bg-primary px-2 py-1 text-xs text-primary-foreground hover:bg-primary/90 disabled:cursor-not-allowed disabled:opacity-50"
            onClick={() => setShowCreate(true)}
            {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
          >
            <Plus className="h-3 w-3" /> New Blocking List
          </button>
        </div>
      </div>
      <DnsMemoryBanner
        groupId={group.id}
        refreshKey={JSON.stringify(
          lists.map((b) => [
            b.id,
            b.applied_group_ids,
            b.applied_view_ids,
            b.entry_count,
          ]),
        )}
      />
      {applyError && (
        <p
          role="alert"
          className="rounded-md border border-red-500/40 bg-red-500/5 p-2 text-xs text-red-700 dark:text-red-400"
        >
          {applyError}
        </p>
      )}
      {showCatalog && (
        <BlocklistCatalogModal onClose={() => setShowCatalog(false)} />
      )}
      {showServices && (
        <ContentFilterModal onClose={() => setShowServices(false)} />
      )}

      {/* Bulk-action toolbar — only visible when at least one row is
          selected. Each button operates on the subset of selected rows
          where it's meaningful (Apply skips already-applied; Detach
          skips not-applied; Refresh skips manual / file_upload lists). */}
      {selCount > 0 && (
        <div className="flex items-center justify-between rounded-md border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs dark:border-amber-900 dark:bg-amber-900/20">
          <span>
            {selCount} list{selCount !== 1 ? "s" : ""} selected
          </span>
          <div className="flex items-center gap-2">
            <button
              onClick={(e) => {
                handOffFocusOnRemove(e.currentTarget);
                setSelectedIds(new Set());
              }}
              className="rounded border px-2 py-1 hover:bg-muted/30"
            >
              Clear
            </button>
            <button
              onClick={() => bulkApply.mutate(Array.from(selectedIds))}
              disabled={bulkApply.isPending || selDetachedCount === 0}
              className="inline-flex items-center gap-1 rounded border border-emerald-400 px-2 py-1 text-emerald-600 hover:bg-emerald-500/10 disabled:opacity-40"
              title={
                selDetachedCount === 0
                  ? "Every selected list is already applied to this group"
                  : `Apply ${selDetachedCount} list${selDetachedCount !== 1 ? "s" : ""} to ${group.name}`
              }
              {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
            >
              Apply ({selDetachedCount})
            </button>
            <button
              onClick={() => bulkDetach.mutate(Array.from(selectedIds))}
              disabled={bulkDetach.isPending || selAppliedCount === 0}
              className="inline-flex items-center gap-1 rounded border border-amber-400 px-2 py-1 text-amber-600 hover:bg-amber-500/10 disabled:opacity-40"
              title={
                selAppliedCount === 0
                  ? "None of the selected lists are applied to this group"
                  : `Detach ${selAppliedCount} list${selAppliedCount !== 1 ? "s" : ""} from ${group.name}`
              }
              {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
            >
              Detach ({selAppliedCount})
            </button>
            <button
              onClick={() => bulkRefresh.mutate(Array.from(selectedIds))}
              disabled={bulkRefresh.isPending || selRefreshableCount === 0}
              className="inline-flex items-center gap-1 rounded border px-2 py-1 hover:bg-muted/30 disabled:opacity-40"
              title={
                selRefreshableCount === 0
                  ? "Only URL-sourced lists can be refreshed"
                  : `Refresh ${selRefreshableCount} URL-sourced list${selRefreshableCount !== 1 ? "s" : ""}`
              }
              {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
            >
              <RefreshCw className="h-3 w-3" /> Refresh ({selRefreshableCount})
            </button>
            <button
              onClick={() => setConfirmBulkDelete(true)}
              disabled={bulkDelete.isPending}
              className="inline-flex items-center gap-1 rounded border border-destructive/40 px-2 py-1 text-destructive hover:bg-destructive/10 disabled:opacity-40"
              {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
            >
              <Trash2 className="h-3 w-3" /> Delete ({selCount})
            </button>
          </div>
        </div>
      )}

      {isFetching && lists.length === 0 && (
        <p className="text-sm text-muted-foreground">Loading…</p>
      )}

      {/* A refused or failed read is not "None." in both sections (#1865). */}
      {listError && lists.length === 0 && (
        <p className="text-sm">
          <ListReadError error={listError} what="blocking lists" />
        </p>
      )}

      {/* #6052 — a mixed group is allowed, so name who does not apply them. */}
      {nonApplying.length > 0 && applied.some((l) => l.enabled) && (
        <p
          role="note"
          className="rounded-md border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs text-amber-700 dark:border-amber-900 dark:bg-amber-900/20 dark:text-amber-400"
        >
          Blocklists are not applied by{" "}
          {nonApplying.map((s) => `${s.name} (${s.driver})`).join(", ")}. A
          query to {nonApplying.length === 1 ? "that server" : "those servers"}{" "}
          for a listed name is answered.
        </p>
      )}

      {/* No ``assigned`` flag on the section any more: since #876 a row can
          sit in the applied section purely because a VIEW of this group
          scopes it, so per-row controls key off ``groupAssigned(l)``. */}
      {(listError && lists.length === 0
        ? []
        : [
            {
              label: "Applied to this group or one of its views",
              rows: applied,
            },
            { label: "Available (not applied)", rows: other },
          ]
      ).map((section) => {
        const sectionIds = section.rows.map((r) => r.id);
        const sectionAllSel =
          sectionIds.length > 0 &&
          sectionIds.every((id) => selectedIds.has(id));
        const sectionSomeSel =
          !sectionAllSel && sectionIds.some((id) => selectedIds.has(id));
        return (
          <div key={section.label}>
            <div className="mb-2 flex items-center gap-2">
              {section.rows.length > 0 && (
                <input
                  type="checkbox"
                  checked={sectionAllSel}
                  ref={(el) => {
                    if (el) el.indeterminate = sectionSomeSel;
                  }}
                  onChange={() => toggleSection(section.rows)}
                  title={`Select all in "${section.label}"`}
                />
              )}
              <h4 className="text-xs font-semibold text-muted-foreground uppercase tracking-wider">
                {section.label}
              </h4>
            </div>
            {section.rows.length === 0 && (
              <p className="text-xs text-muted-foreground italic">None.</p>
            )}
            <div className="space-y-1">
              {section.rows.map((l) => {
                const isSel = selectedIds.has(l.id);
                return (
                  <div
                    key={l.id}
                    className={cn(
                      "flex flex-wrap items-center gap-2 rounded-md border bg-card px-3 py-2 group hover:bg-accent/30 cursor-pointer",
                      isSel && "ring-1 ring-primary/40 bg-primary/5",
                    )}
                    onClick={() => setSelected(l)}
                  >
                    <input
                      type="checkbox"
                      checked={isSel}
                      onChange={() => toggleOne(l.id)}
                      onClick={(e) => e.stopPropagation()}
                      className="flex-shrink-0"
                    />
                    <Ban className="h-3.5 w-3.5 text-muted-foreground flex-shrink-0" />
                    <span className="font-mono text-sm truncate">{l.name}</span>
                    <span className="inline-flex items-center rounded px-1.5 py-0.5 text-xs bg-muted text-muted-foreground">
                      {l.category}
                    </span>
                    <span className="inline-flex items-center rounded px-1.5 py-0.5 text-xs bg-muted text-muted-foreground">
                      {l.block_mode}
                    </span>
                    {l.source_type === "url" && l.feed_url && (
                      <span className="inline-flex items-center rounded px-1.5 py-0.5 text-xs bg-blue-500/15 text-blue-600">
                        feed
                      </span>
                    )}
                    {(() => {
                      const chip = feedChip(l);
                      return chip ? (
                        <span
                          className={cn(
                            "inline-flex items-center rounded px-1.5 py-0.5 text-xs",
                            FEED_CHIP_CLS[chip.tone],
                          )}
                          title={chip.title}
                        >
                          {chip.label}
                        </span>
                      ) : null;
                    })()}
                    {!l.enabled && (
                      <span className="inline-flex items-center rounded px-1.5 py-0.5 text-xs bg-amber-500/15 text-amber-600">
                        disabled
                      </span>
                    )}
                    {scopedViews(l).map((id) => (
                      <span
                        key={id}
                        className="inline-flex items-center rounded bg-violet-500/15 px-1.5 py-0.5 text-xs text-violet-600 dark:text-violet-400"
                        title="Applied to this view only"
                      >
                        view: {viewName.get(id)}
                      </span>
                    ))}
                    {feedSkippedTotal(l) > 0 && (
                      <span
                        className="inline-flex items-center rounded px-1.5 py-0.5 text-xs bg-muted text-muted-foreground"
                        title={feedSkippedTitle(l)}
                      >
                        {countNoun(feedSkippedTotal(l), "rule")} skipped
                      </span>
                    )}
                    <span className="ml-auto text-xs text-muted-foreground">
                      {countNoun(l.entry_count, "entry", "entries")}
                    </span>
                    <div
                      className="flex items-center gap-1"
                      onClick={(e) => e.stopPropagation()}
                    >
                      {/* Group-wide toggle. Keyed off the actual group
                          relationship rather than the section, because a
                          list can sit in the "applied" section purely
                          because a VIEW of this group scopes it — and
                          "Detach" would then rewrite a group list it was
                          never in, doing nothing while looking broken. */}
                      {groupAssigned(l) ? (
                        <button
                          title="Stop applying this list to this group's clients. The list and its entries are kept."
                          className="rounded border border-amber-400 px-2 py-0.5 text-xs text-amber-600 disabled:cursor-not-allowed disabled:opacity-50"
                          onClick={() =>
                            toggleAssignment.mutate({ list: l, assign: false })
                          }
                          {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
                        >
                          Detach
                        </button>
                      ) : (
                        <button
                          title="Apply to every client of this group"
                          className="rounded border border-emerald-400 px-2 py-0.5 text-xs text-emerald-600 disabled:cursor-not-allowed disabled:opacity-50"
                          onClick={() =>
                            toggleAssignment.mutate({ list: l, assign: true })
                          }
                          {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
                        >
                          Apply
                        </button>
                      )}
                      {l.source_type === "url" && l.feed_url && (
                        <button
                          title={
                            refreshing.has(l.id)
                              ? "Refresh in progress…"
                              : "Queues a download of this list's feed URL; the worker fetches it from the network and re-syncs the entries."
                          }
                          aria-label="Refresh from feed"
                          disabled={refreshing.has(l.id)}
                          className="h-6 w-6 flex items-center justify-center rounded text-muted-foreground hover:text-foreground disabled:opacity-50"
                          onClick={() => refreshMut.mutate(l.id)}
                          {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
                        >
                          <RefreshCw
                            className={cn(
                              "h-3 w-3",
                              refreshing.has(l.id) && "animate-spin",
                            )}
                          />
                        </button>
                      )}
                      <button
                        className="h-6 w-6 flex items-center justify-center rounded text-muted-foreground hover:text-foreground disabled:cursor-not-allowed disabled:opacity-50"
                        onClick={() => setEditList(l)}
                        aria-label={`Edit blocking list ${l.name}`}
                        title="Edit blocking list"
                        {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
                      >
                        <Pencil className="h-3 w-3" />
                      </button>
                      <button
                        className="h-6 w-6 flex items-center justify-center rounded text-muted-foreground hover:text-destructive disabled:cursor-not-allowed disabled:opacity-50"
                        onClick={() => setConfirmDelete(l)}
                        aria-label={`Delete blocking list ${l.name}`}
                        title="Delete blocking list"
                        {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
                      >
                        <Trash2 className="h-3 w-3" />
                      </button>
                    </div>
                    {/* #4624 — applied here but a group it is applied to has
                        no server that renders a blocklist. */}
                    {l.unapplied_warning && appliesHere(l) && (
                      <span
                        role="note"
                        className="basis-full text-xs text-amber-700 dark:text-amber-400"
                      >
                        {l.unapplied_warning}
                      </span>
                    )}
                  </div>
                );
              })}
            </div>
          </div>
        );
      })}

      {showCreate && <BlocklistModal onClose={() => setShowCreate(false)} />}
      {editList && (
        <BlocklistModal
          list={editList}
          scope={{ group, views }}
          onClose={() => setEditList(null)}
        />
      )}
      {confirmDelete && (
        <ConfirmDestroyModal
          title="Delete Blocking List"
          description={`Permanently delete "${confirmDelete.name}" and all its entries/exceptions?`}
          checkLabel={`I understand all entries in "${confirmDelete.name}" will be permanently deleted.`}
          onConfirm={() => deleteMut.mutate(confirmDelete.id)}
          onClose={() => {
            setConfirmDelete(null);
            deleteMut.reset();
          }}
          isPending={deleteMut.isPending}
          error={
            deleteMut.isError
              ? formatApiError(
                  deleteMut.error,
                  "Failed to delete blocking list",
                )
              : null
          }
        />
      )}
      {confirmBulkDelete && (
        <ConfirmDestroyModal
          title={`Delete ${selCount} blocklist${selCount === 1 ? "" : "s"}`}
          description={`Permanently delete the ${selCount} selected blocking list${selCount === 1 ? "" : "s"} and all their entries / exceptions? This cannot be undone.`}
          checkLabel={`I understand the ${selCount} selected blocking list${selCount === 1 ? " will be" : "s will be"} permanently deleted.`}
          onConfirm={() => {
            setBulkDeleteError(null);
            bulkDelete.mutate(Array.from(selectedIds));
          }}
          onClose={() => {
            setConfirmBulkDelete(false);
            setBulkDeleteError(null);
          }}
          isPending={bulkDelete.isPending}
          error={bulkDeleteError}
        />
      )}
    </div>
  );
}

// Edit reads the list fresh on open and Save sends only what changed (#3365).
export function BlocklistModal(props: {
  list?: DNSBlockList;
  /** Edit only: adds the "Applies to" section for this group (#4182). */
  scope?: BlocklistScopeCtx;
  onClose: () => void;
}) {
  const fresh = useFreshRow(props.list, () =>
    dnsBlocklistApi.get(props.list!.id),
  );
  if (fresh.error)
    return (
      <FreshRowError
        title="Edit Blocking List"
        error={fresh.error}
        onRetry={fresh.retry}
        onClose={props.onClose}
      />
    );
  if (!fresh.ready) return null;
  return (
    <BlocklistModalForm
      list={fresh.row}
      scope={props.scope}
      onClose={props.onClose}
    />
  );
}

function BlocklistModalForm({
  list,
  scope: scopeCtx,
  onClose,
}: {
  list?: DNSBlockList;
  scope?: BlocklistScopeCtx;
  onClose: () => void;
}) {
  if (list && scopeCtx)
    return (
      <BlocklistModalFormScoped
        list={list}
        scopeCtx={scopeCtx}
        onClose={onClose}
      />
    );
  return <BlocklistModalFormBody list={list} onClose={onClose} />;
}

function BlocklistModalFormScoped(props: {
  list: DNSBlockList;
  scopeCtx: BlocklistScopeCtx;
  onClose: () => void;
}) {
  const scope = useBlocklistScope(props.list, props.scopeCtx);
  return (
    <BlocklistModalFormBody
      list={props.list}
      scope={{ ctx: props.scopeCtx, state: scope }}
      onClose={props.onClose}
    />
  );
}

function triStateText(v: boolean | null | undefined): string {
  return v == null ? "" : v ? "yes" : "no";
}

function BlocklistModalFormBody({
  list,
  scope,
  onClose,
}: {
  list?: DNSBlockList;
  scope?: {
    ctx: BlocklistScopeCtx;
    state: ReturnType<typeof useBlocklistScope>;
  };
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [name, setName] = useState(list?.name ?? "");
  const [description, setDescription] = useState(list?.description ?? "");
  const [category, setCategory] = useState(list?.category ?? "custom");
  const [sourceType, setSourceType] = useState(list?.source_type ?? "manual");
  const [feedUrl, setFeedUrl] = useState(list?.feed_url ?? "");
  const [feedFormat, setFeedFormat] = useState(list?.feed_format ?? "hosts");
  const [blockMode, setBlockMode] = useState(list?.block_mode ?? "nxdomain");
  const [sinkholeIp, setSinkholeIp] = useState(list?.sinkhole_ip ?? "");
  const [updateHours, setUpdateHours] = useState(
    list?.update_interval_hours ?? 24,
  );
  const [feedWildcard, setFeedWildcard] = useState(
    list?.feed_wildcard_mode ?? "by_syntax",
  );
  const [enabled, setEnabled] = useState(list?.enabled ?? true);
  const [rpzPolicy, setRpzPolicy] = useState(list?.rpz_policy ?? "");
  const [rpzEde, setRpzEde] = useState(list?.rpz_ede ?? "");
  const [rpzLog, setRpzLog] = useState(triStateText(list?.rpz_log));
  const [rpzMaxTtl, setRpzMaxTtl] = useState(
    list?.rpz_max_policy_ttl != null ? String(list.rpz_max_policy_ttl) : "",
  );
  const [rpzRecursiveOnly, setRpzRecursiveOnly] = useState(
    triStateText(list?.rpz_recursive_only),
  );
  const [error, setError] = useState("");

  const mut = useMutation({
    mutationFn: async (d: Partial<DNSBlockList>) => {
      if (!list) return dnsBlocklistApi.create(d);
      // The list's changed fields and the scope section's deltas (#4182)
      // go in ONE request, so a refused scope stores none of the list's
      // edits (#5430). An unchanged half is simply left out.
      const delta = scope?.state.delta() ?? {};
      if (Object.keys(d).length > 0 || Object.keys(delta).length > 0)
        await dnsBlocklistApi.edit(list.id, d, delta);
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["dns-blocklists"] });
      onClose();
    },
    onError: (e: ApiError) => setError(formatApiError(e, "Failed")),
  });

  return (
    <Modal
      title={list ? "Edit Blocking List" : "New Blocking List"}
      onClose={onClose}
      wide
    >
      <form
        className="space-y-3"
        onSubmit={(e) => {
          e.preventDefault();
          const body = blocklistPayload(
            {
              name,
              description,
              category,
              sourceType,
              feedUrl,
              feedFormat,
              blockMode,
              sinkholeIp,
              updateHours,
              feedWildcard,
              enabled,
              rpzPolicy,
              rpzEde,
              rpzLog,
              rpzMaxTtl,
              rpzRecursiveOnly,
            },
            !!list,
          );
          if (!list) {
            mut.mutate(body);
            return;
          }
          // Edit sends only what the operator changed (#3365).
          const diff = changedFields(
            {
              name: list.name,
              description: list.description ?? "",
              category: list.category ?? "custom",
              source_type: list.source_type ?? "manual",
              feed_url: list.feed_url ?? null,
              feed_format: list.feed_format ?? "hosts",
              block_mode: list.block_mode ?? "nxdomain",
              sinkhole_ip: list.sinkhole_ip ?? null,
              update_interval_hours: list.update_interval_hours ?? 24,
              feed_wildcard_mode: list.feed_wildcard_mode ?? "by_syntax",
              enabled: list.enabled ?? true,
              rpz_policy: list.rpz_policy ?? null,
              rpz_ede: list.rpz_ede ?? null,
              rpz_log: list.rpz_log ?? null,
              rpz_max_policy_ttl: list.rpz_max_policy_ttl ?? null,
              rpz_recursive_only: list.rpz_recursive_only ?? null,
            },
            body,
          );
          if (
            Object.keys(diff).length === 0 &&
            Object.keys(scope?.state.delta() ?? {}).length === 0
          ) {
            onClose();
            return;
          }
          mut.mutate(diff);
        }}
      >
        <Field label="Name">
          <input
            className={inputCls}
            value={name}
            onChange={(e) => setName(e.target.value)}
            required
          />
        </Field>
        <Field label="Description">
          <input
            className={inputCls}
            value={description}
            onChange={(e) => setDescription(e.target.value)}
          />
        </Field>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Category">
            <input
              className={inputCls}
              value={category}
              onChange={(e) => setCategory(e.target.value)}
              placeholder="ads | malware | tracking | ..."
            />
          </Field>
          <Field label="Block mode">
            <select
              className={inputCls}
              value={blockMode}
              onChange={(e) => setBlockMode(e.target.value)}
            >
              <option value="nxdomain">nxdomain</option>
              <option value="sinkhole">sinkhole</option>
            </select>
          </Field>
        </div>
        {blockMode === "sinkhole" && (
          <Field label="Sinkhole IP">
            <input
              className={inputCls}
              value={sinkholeIp}
              onChange={(e) => setSinkholeIp(e.target.value)}
              placeholder="0.0.0.0"
            />
            <p className="mt-1 text-xs text-muted-foreground">
              Blocked names answer with this address. Blank answers 0.0.0.0 and
              ::; an IPv4 address replaces 0.0.0.0 and an IPv6 one replaces ::.
            </p>
          </Field>
        )}
        <details className="rounded border p-2">
          <summary className="cursor-pointer text-sm font-medium">
            RPZ options (BIND9 only)
          </summary>
          <div className="mt-2 grid grid-cols-2 gap-3">
            <Field label="Policy override">
              <select
                className={inputCls}
                value={rpzPolicy}
                onChange={(e) => setRpzPolicy(e.target.value)}
              >
                <option value="">Use block mode</option>
                <option value="nxdomain">nxdomain</option>
                <option value="nodata">nodata</option>
                <option value="drop">drop</option>
              </select>
            </Field>
            <Field label="Extended DNS error">
              <select
                className={inputCls}
                value={rpzEde}
                onChange={(e) => setRpzEde(e.target.value)}
              >
                <option value="">Not set</option>
                {[
                  "none",
                  "forged",
                  "blocked",
                  "censored",
                  "filtered",
                  "prohibited",
                ].map((v) => (
                  <option key={v} value={v}>
                    {v}
                  </option>
                ))}
              </select>
            </Field>
            <Field label="Log hits">
              <select
                className={inputCls}
                value={rpzLog}
                onChange={(e) => setRpzLog(e.target.value)}
              >
                <option value="">Default (yes)</option>
                <option value="yes">yes</option>
                <option value="no">no</option>
              </select>
            </Field>
            <Field label="Recursive only">
              <select
                className={inputCls}
                value={rpzRecursiveOnly}
                onChange={(e) => setRpzRecursiveOnly(e.target.value)}
              >
                <option value="">Default (yes)</option>
                <option value="yes">yes</option>
                <option value="no">no</option>
              </select>
            </Field>
            <Field label="Max policy TTL (seconds)">
              <input
                className={inputCls}
                type="number"
                min={0}
                value={rpzMaxTtl}
                onChange={(e) => setRpzMaxTtl(e.target.value)}
                placeholder="not set"
              />
            </Field>
          </div>
          <p className="mt-2 text-xs text-muted-foreground">
            A policy override replaces the block mode for this list's block
            entries, sinkhole included. The other options apply to the whole
            policy zone this list feeds; where lists disagree, the first by name
            that sets one wins. The control plane refuses these on a group with
            a non-BIND9 server.
          </p>
        </details>
        <div className="grid grid-cols-2 gap-3">
          <Field label="Source type">
            <select
              className={inputCls}
              value={sourceType}
              onChange={(e) => setSourceType(e.target.value)}
            >
              <option value="manual">manual</option>
              <option value="url">url (feed)</option>
              <option value="file_upload">file_upload</option>
            </select>
          </Field>
          <Field label="Feed format">
            <select
              className={inputCls}
              value={feedFormat}
              onChange={(e) => setFeedFormat(e.target.value)}
            >
              <option value="hosts">hosts</option>
              <option value="domains">domains</option>
              <option value="adblock">adblock</option>
            </select>
          </Field>
        </div>
        {sourceType === "url" && (
          <>
            <Field label="Feed URL">
              <input
                className={inputCls}
                value={feedUrl}
                onChange={(e) => setFeedUrl(e.target.value)}
                placeholder="https://example.com/list.txt"
              />
            </Field>
            <Field label="Update interval (hours, 0 = manual)">
              <input
                type="number"
                min={0}
                max={8760}
                className={inputCls}
                value={updateHours}
                onChange={(e) => setUpdateHours(Number(e.target.value))}
              />
            </Field>
            <Field label="Block subdomains of feed entries">
              <select
                className={inputCls}
                value={feedWildcard}
                onChange={(e) => {
                  const v = e.target.value;
                  if (v === "by_syntax" || v === "always" || v === "never")
                    setFeedWildcard(v);
                }}
              >
                <option value="by_syntax">By syntax (recommended)</option>
                <option value="always">Always block subdomains</option>
                <option value="never">Never (exact names only)</option>
              </select>
              <span className="block text-xs text-muted-foreground mt-1">
                By syntax: an adblock <code>||tracker.example^</code> rule (or a{" "}
                <code>*.tracker.example</code> line) also blocks{" "}
                <code>cdn.tracker.example</code>; a hosts line (
                <code>0.0.0.0 tracker.example</code>) or a bare domain blocks
                only that name, as AdGuard Home does. Always: every entry also
                blocks its subdomains, for a plain-domain feed that means
                &ldquo;this domain and everything under it&rdquo;. Never: exact
                names only, for a feed of specific hosts.
                {list &&
                  list.feed_wildcard_mode !== feedWildcard &&
                  feedWildcard !== "by_syntax" &&
                  " Saving restamps the entries already imported, which" +
                    " takes a few seconds on a large list."}
                {list &&
                  list.feed_wildcard_mode !== feedWildcard &&
                  feedWildcard === "by_syntax" &&
                  " Saving refreshes the feed to apply it."}
              </span>
            </Field>
          </>
        )}
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={enabled}
            onChange={(e) => setEnabled(e.target.checked)}
          />
          Enabled
        </label>
        {scope && <BlocklistScopeFields ctx={scope.ctx} scope={scope.state} />}
        {error && <FormError>{error}</FormError>}
        <Btns onClose={onClose} pending={mut.isPending} />
      </form>
    </Modal>
  );
}

// Edit Blocked Domain / Edit Exception read the row when they open (#3739):
// the clicked row comes from a table loaded earlier, and the console has no
// single-entry read, so the table's own queries are refetched and the row
// picked out of them. A Save sends only what changed.
function EditBlockedDomainModal({
  listId,
  entry,
  onClose,
}: {
  listId: string;
  entry: DNSBlockListEntry;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const fresh = useFreshRow(entry, () =>
    refetchRow<DNSBlockListEntry>(
      qc,
      [["dns-blocklist-entries", listId]],
      entry.id,
    ),
  );
  const [domain, setDomain] = useState("");
  const [reason, setReason] = useState("");
  const [wildcard, setWildcard] = useState(true);
  const [seeded, setSeeded] = useState(false);
  if (fresh.ready && fresh.row && !seeded) {
    setDomain(fresh.row.domain);
    setReason(fresh.row.reason ?? "");
    setWildcard(fresh.row.is_wildcard);
    setSeeded(true);
  }
  const save = useMutation({
    mutationFn: async () => {
      const diff = changedFields(
        {
          domain: fresh.row!.domain,
          reason: fresh.row!.reason ?? "",
          is_wildcard: fresh.row!.is_wildcard,
        },
        { domain, reason, is_wildcard: wildcard },
      );
      if (Object.keys(diff).length === 0) return;
      await dnsBlocklistApi.updateEntry(listId, entry.id, diff);
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["dns-blocklist-entries", listId] });
      onClose();
    },
  });
  if (fresh.error)
    return (
      <FreshRowError
        title="Edit Blocked Domain"
        error={fresh.error}
        onRetry={fresh.retry}
        onClose={onClose}
      />
    );
  if (!fresh.ready || !seeded) return null;
  return (
    <Modal title="Edit Blocked Domain" onClose={onClose}>
      <div className="space-y-3">
        <Field label="Domain">
          <input
            className={inputCls}
            value={domain}
            onChange={(ev) => setDomain(ev.target.value)}
            autoFocus
          />
        </Field>
        <Field label="Reason">
          <input
            className={inputCls}
            value={reason}
            onChange={(ev) => setReason(ev.target.value)}
            placeholder="Optional"
          />
        </Field>
        <label className="flex items-center gap-2 text-sm cursor-pointer">
          <input
            type="checkbox"
            checked={wildcard}
            onChange={(ev) => setWildcard(ev.target.checked)}
          />
          Block subdomains too (
          <code className="font-mono text-xs">*.{domain || "domain"}</code>)
        </label>
        <FormError>
          {save.isError ? formatApiError(save.error, "Save failed") : null}
        </FormError>
        <div className="flex justify-end gap-2">
          <button
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
          >
            Cancel
          </button>
          <button
            onClick={() => save.mutate()}
            disabled={!domain.trim() || save.isPending}
            className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            {save.isPending ? "Saving…" : "Save"}
          </button>
        </div>
      </div>
    </Modal>
  );
}

function EditExceptionModal({
  listId,
  exception,
  onClose,
}: {
  listId: string;
  exception: DNSBlockListException;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const fresh = useFreshRow(exception, () =>
    refetchRow<DNSBlockListException>(
      qc,
      [["dns-blocklist-exceptions", listId]],
      exception.id,
    ),
  );
  const [domain, setDomain] = useState("");
  const [reason, setReason] = useState("");
  const [seeded, setSeeded] = useState(false);
  if (fresh.ready && fresh.row && !seeded) {
    setDomain(fresh.row.domain);
    setReason(fresh.row.reason ?? "");
    setSeeded(true);
  }
  const save = useMutation({
    mutationFn: async () => {
      const diff = changedFields(
        { domain: fresh.row!.domain, reason: fresh.row!.reason ?? "" },
        { domain, reason },
      );
      if (Object.keys(diff).length === 0) return;
      await dnsBlocklistApi.updateException(listId, exception.id, diff);
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["dns-blocklist-exceptions", listId] });
      onClose();
    },
  });
  if (fresh.error)
    return (
      <FreshRowError
        title="Edit Exception"
        error={fresh.error}
        onRetry={fresh.retry}
        onClose={onClose}
      />
    );
  if (!fresh.ready || !seeded) return null;
  return (
    <Modal title="Edit Exception" onClose={onClose}>
      <div className="space-y-3">
        <Field label="Domain">
          <input
            className={inputCls}
            value={domain}
            onChange={(ev) => setDomain(ev.target.value)}
            autoFocus
          />
        </Field>
        <Field label="Reason">
          <input
            className={inputCls}
            value={reason}
            onChange={(ev) => setReason(ev.target.value)}
            placeholder="Optional"
          />
        </Field>
        <FormError>
          {save.isError ? formatApiError(save.error, "Save failed") : null}
        </FormError>
        <div className="flex justify-end gap-2">
          <button
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
          >
            Cancel
          </button>
          <button
            onClick={() => save.mutate()}
            disabled={!domain.trim() || save.isPending}
            className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            {save.isPending ? "Saving…" : "Save"}
          </button>
        </div>
      </div>
    </Modal>
  );
}

/** DNSBlockListEntry.domain is stored in 512 characters (#5211). */
const BLOCKLIST_DOMAIN_MAX = 512;

export function BlocklistDetail({
  list,
  onBack,
}: {
  list: DNSBlockList;
  onBack: () => void;
}) {
  const singlePress = useSinglePress();
  const qc = useQueryClient();
  // Every blocklist write takes a superadmin (blocklist_router.py).
  const { isSuperadmin, can } = useDnsGrants();
  const blGate = permissionGate(isSuperadmin, NEEDS_SUPERADMIN);
  const [q, setQ] = useState("");
  const [limit] = useState(50);
  const [offset, setOffset] = useState(0);
  const [newDomain, setNewDomain] = useState("");
  const [newReason, setNewReason] = useState("");
  const [bulkText, setBulkText] = useState("");
  const [showBulk, setShowBulk] = useState(false);
  // #6753: as the single Add, which covers what is under the name.
  const [bulkSubdomains, setBulkSubdomains] = useState(true);
  // A refused Add Domains is said inside the dialog (#5211).
  const [bulkErr, setBulkErr] = useState<string | null>(null);
  // What the last Bulk Add Domains did; it stays beside the Bulk add control
  // until the operator's next action on the list (#5211).
  const [bulkResult, setBulkResult] = useState<{
    added: number;
    skipped: number;
  } | null>(null);
  const [excDomain, setExcDomain] = useState("");
  const [excReason, setExcReason] = useState("");

  const {
    data: page,
    error: entriesError,
    isFetching: entriesFetching,
  } = useQuery({
    queryKey: ["dns-blocklist-entries", list.id, q, limit, offset],
    queryFn: () =>
      dnsBlocklistApi.listEntries(list.id, {
        q: q || undefined,
        limit,
        offset,
      }),
  });
  // Removing the last entry of the last page would otherwise leave the list on
  // a page past its end, reading "No entries" (#6551; `Pager` has the rule
  // for the other lists). Waits for the answer of this page's own read.
  useEffect(() => {
    if (page && !entriesFetching && offset > 0 && offset >= page.total)
      setOffset(Math.max(0, Math.ceil(page.total / limit) - 1) * limit);
  }, [page, entriesFetching, offset, limit]);
  const { data: exceptionsData, error: exceptionsError } = useQuery({
    queryKey: ["dns-blocklist-exceptions", list.id],
    queryFn: () => dnsBlocklistApi.listExceptions(list.id),
  });
  const exceptions = exceptionsData ?? [];

  // #6914: the add boxes are emptied at the press (putBack), and what a
  // refusal says is kept here, as a later add resets the mutation's error.
  const [addRefused, setAddRefused] = useState<string | null>(null);
  const [excRefused, setExcRefused] = useState<string | null>(null);
  const addEntry = useMutation({
    onMutate: () => {
      setBulkResult(null);
      setAddRefused(null);
      setNewDomain("");
      setNewReason("");
    },
    // is_wildcard defaults to true server-side (Pi-hole semantics); toggle
    // per-entry via the Subdomains column after adding.
    mutationFn: (sent: { domain: string; reason: string }) =>
      dnsBlocklistApi.addEntry(list.id, {
        domain: sent.domain,
        reason: sent.reason || undefined,
      }),
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["dns-blocklist-entries", list.id] }),
    onError: (e: unknown, sent) => {
      setAddRefused(`Add: ${formatApiError(e, "Could not add the domain")}`);
      setNewDomain(putBack(sent.domain));
      setNewReason(putBack(sent.reason));
    },
  });
  const bulkAdd = useMutation({
    mutationFn: () =>
      dnsBlocklistApi.bulkAddEntries(
        list.id,
        bulkText
          .split(/\r?\n/)
          .map((s) => s.trim())
          .filter(Boolean),
        bulkSubdomains,
      ),
    // A retry drops the last refusal while it runs.
    onMutate: () => {
      setBulkErr(null);
      setBulkResult(null);
    },
    onSuccess: (r) => {
      setBulkResult({ added: r.added, skipped: r.skipped });
      setBulkText("");
      setShowBulk(false);
      qc.invalidateQueries({ queryKey: ["dns-blocklist-entries", list.id] });
    },
    onError: (e: unknown) =>
      setBulkErr(formatApiError(e, "Could not add domains")),
  });
  const deleteEntry = useMutation({
    mutationFn: (id: string) => dnsBlocklistApi.deleteEntry(list.id, id),
    onMutate: () => setBulkResult(null),
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["dns-blocklist-entries", list.id] }),
  });
  const [editEntry, setEditEntry] = useState<DNSBlockListEntry | null>(null);
  // Inline toggle — fires immediately from the row checkbox, no Save button.
  const toggleEntryWildcard = useMutation({
    mutationFn: ({ id, value }: { id: string; value: boolean }) =>
      dnsBlocklistApi.updateEntry(list.id, id, { is_wildcard: value }),
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["dns-blocklist-entries", list.id] }),
  });
  const addException = useMutation({
    mutationFn: (sent: { domain: string; reason: string }) =>
      dnsBlocklistApi.addException(list.id, sent),
    onMutate: () => {
      setExcRefused(null);
      setExcDomain("");
      setExcReason("");
    },
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["dns-blocklist-exceptions", list.id] }),
    onError: (e: unknown, sent) => {
      setExcRefused(
        `Add exception: ${formatApiError(e, "Could not add the exception")}`,
      );
      setExcDomain(putBack(sent.domain));
      setExcReason(putBack(sent.reason));
    },
  });
  const deleteException = useMutation({
    mutationFn: (id: string) => dnsBlocklistApi.deleteException(list.id, id),
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["dns-blocklist-exceptions", list.id] }),
  });
  const [editException, setEditException] =
    useState<DNSBlockListException | null>(null);
  const refresh = useMutation({
    mutationFn: () => dnsBlocklistApi.refresh(list.id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["dns-blocklists"] }),
  });
  // A refused add, remove or toggle is said beside the control that sent
  // it; the mutation's own error resets when it is sent again (#5211).
  // Labelled, so lines from different controls read apart.
  const refusal = (
    m: { error: unknown },
    label: string,
    fallback: string,
  ): string | null =>
    m.error != null ? `${label}: ${formatApiError(m.error, fallback)}` : null;
  // A row action's refusal is drawn in the row it was pressed on.
  const rowRefusal = (
    m: { error: unknown; variables?: unknown },
    id: string,
    label: string,
    fallback: string,
  ): string | null => {
    const v = m.variables;
    const vid =
      typeof v === "string" ? v : (v as { id?: string } | undefined)?.id;
    return vid === id ? refusal(m, label, fallback) : null;
  };

  const newTooLong = newDomain.trim().length > BLOCKLIST_DOMAIN_MAX;
  const total = page?.total ?? 0;
  const items = page?.items ?? [];

  return (
    <div className="space-y-5">
      <div className="flex items-center gap-3">
        <button
          className="text-xs text-muted-foreground hover:text-foreground"
          onClick={onBack}
        >
          <ChevronRight className="h-3 w-3 rotate-180 inline mr-1" />
          Back
        </button>
        <h3 className="font-semibold text-sm">{list.name}</h3>
        <span className="text-xs text-muted-foreground">
          {/* Each count waits for its own read: a refused, failed or
              unanswered one draws none (#3426). */}
          {[
            page !== undefined && countNoun(total, "entry", "entries"),
            exceptionsData !== undefined &&
              countNoun(exceptions.length, "exception"),
          ]
            .filter(Boolean)
            .join(" · ")}
        </span>
        {list.feed_url && (
          <button
            className="ml-auto flex items-center gap-1 rounded-md border px-2 py-1 text-xs hover:bg-accent"
            onClick={() => refresh.mutate()}
            disabled={refresh.isPending}
            {...blGate}
          >
            <RefreshCw className="h-3 w-3" />
            {refresh.isPending ? "Queuing…" : "Refresh from feed"}
          </button>
        )}
      </div>
      <FormError>
        {refusal(refresh, "Refresh from feed", "Could not queue a refresh")}
      </FormError>

      {list.last_synced_at && (
        <p className="text-xs text-muted-foreground">
          Last synced: {new Date(list.last_synced_at).toLocaleString()}
          {list.last_sync_status && <> — {list.last_sync_status}</>}
          {list.last_sync_error && (
            <span
              className={
                list.last_sync_status === "error"
                  ? "text-destructive"
                  : "text-amber-600"
              }
            >
              {" "}
              ({list.last_sync_error})
            </span>
          )}
        </p>
      )}
      {feedSkippedTotal(list) > 0 && (
        <p className="text-xs text-muted-foreground">
          {feedSkippedTitle(list)}
        </p>
      )}
      {/* #4624 — applied, but to a group no server of which renders it. */}
      {list.unapplied_warning && (
        <p role="note" className="text-xs text-amber-700 dark:text-amber-400">
          {list.unapplied_warning}
        </p>
      )}
      {/* #3575 — one RPZ zone takes each option from the first list by name
          that sets it, so an option set here may be ignored. */}
      {(list.rpz_option_conflicts ?? []).map((c) => (
        <p
          key={`${c.zone}-${c.option}`}
          role="note"
          className="text-xs text-amber-700 dark:text-amber-400"
        >
          {`RPZ option ${c.option} is ignored in ${c.zone}: list "${c.winner}" also sets it (${String(c.winner_value)}) and wins by name.`}
        </p>
      ))}

      {/* Blocked domains (the list itself) */}
      <div className="rounded-md border-2 border-destructive/30">
        <div className="flex items-center justify-between border-b border-destructive/30 bg-destructive/5 px-3 py-1.5">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase text-destructive">
            <Ban className="h-3.5 w-3.5" /> Blocked Domains
          </div>
          <span className="text-xs text-muted-foreground">
            {blockedDomainsCaption(list)}
          </span>
        </div>
        <div className="space-y-2 border-b p-2">
          <div className="relative">
            <Search className="pointer-events-none absolute left-2.5 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted-foreground" />
            <input
              className={`${inputCls} w-full pl-8`}
              placeholder="Search entries…"
              value={q}
              onChange={(e) => {
                setQ(e.target.value);
                setOffset(0);
              }}
            />
          </div>
          <div className="flex items-center gap-2">
            <input
              className={`${inputCls} flex-1 min-w-0`}
              placeholder="Domain to block"
              value={newDomain}
              onChange={(e) => setNewDomain(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && newDomain) {
                  e.preventDefault();
                  // Enter is a second path to Add: a Viewer's disabled
                  // button must not be bypassed by it (#3103).
                  if (can("write", "dns_blocklist") && !newTooLong)
                    addEntry.mutate({ domain: newDomain, reason: newReason });
                }
              }}
            />
            <input
              className={`${inputCls} flex-1 min-w-0`}
              placeholder="Reason (optional)"
              value={newReason}
              onChange={(e) => setNewReason(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === "Enter" && newDomain) {
                  e.preventDefault();
                  // Enter is a second path to Add: a Viewer's disabled
                  // button must not be bypassed by it (#3103).
                  if (can("write", "dns_blocklist"))
                    addEntry.mutate({ domain: newDomain, reason: newReason });
                }
              }}
            />
            <button
              className="flex-shrink-0 rounded-md border px-2 py-1 text-xs hover:bg-accent"
              onClick={() =>
                addEntry.mutate({ domain: newDomain, reason: newReason })
              }
              disabled={!newDomain || newTooLong}
              {...permissionGate(
                can("write", "dns_blocklist"),
                NEEDS_BLOCKLIST_WRITE,
              )}
            >
              Add
            </button>
            <button
              className="flex-shrink-0 rounded-md border px-2 py-1 text-xs hover:bg-accent"
              onClick={() => {
                setBulkErr(null);
                setShowBulk(true);
              }}
              {...permissionGate(
                can("write", "dns_blocklist"),
                NEEDS_BLOCKLIST_WRITE,
              )}
            >
              Bulk add
            </button>
          </div>
          <FormError>
            {newTooLong
              ? `Add: the name is too long (over the ${BLOCKLIST_DOMAIN_MAX}-character limit)`
              : addRefused}
          </FormError>
          {bulkResult && (
            <p role="status" className="text-xs text-muted-foreground">
              Bulk add: {bulkResult.added} added, {bulkResult.skipped} skipped
              {bulkResult.skipped > 0 &&
                " (not a valid name, already listed, or longer than 512 characters)"}
            </p>
          )}
        </div>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[720px] text-sm">
            <thead>
              <tr className="text-left text-xs text-muted-foreground">
                <th className="px-3 py-1.5">Domain</th>
                <th className="px-3 py-1.5">Type</th>
                <th className="px-3 py-1.5">Subdomains</th>
                <th className="px-3 py-1.5">Reason</th>
                <th className="px-3 py-1.5">Source</th>
                <th className="px-3 py-1.5 w-8"></th>
              </tr>
            </thead>
            <tbody className={zebraBodyCls}>
              {/* A refused or failed read says so, and one not answered yet
                  says nothing: neither is "No entries" (#3426). */}
              {items.length === 0 &&
                (entriesError != null || page !== undefined) && (
                  <tr>
                    <td
                      colSpan={6}
                      className="px-3 py-4 text-center text-xs text-muted-foreground italic"
                    >
                      {entriesError != null ? (
                        <ListReadError
                          error={entriesError}
                          what="this blocking list's entries"
                        />
                      ) : (
                        "No entries"
                      )}
                    </td>
                  </tr>
                )}
              {items.map((e: DNSBlockListEntry) => (
                <tr key={e.id} className="border-t hover:bg-accent/30">
                  <td className="px-3 py-1 font-mono text-xs">
                    {e.domain}
                    <FormError className="font-sans">
                      {rowRefusal(
                        deleteEntry,
                        e.id,
                        "Remove",
                        "Could not remove the entry",
                      )}
                    </FormError>
                    <FormError className="font-sans">
                      {rowRefusal(
                        toggleEntryWildcard,
                        e.id,
                        "Subdomains",
                        "Could not change the entry",
                      )}
                    </FormError>
                  </td>
                  <td className="px-3 py-1 text-xs">{e.entry_type}</td>
                  <td className="px-3 py-1">
                    <input
                      type="checkbox"
                      checked={e.is_wildcard}
                      disabled={
                        e.source !== "manual" ||
                        !can("write", "dns_blocklist") ||
                        (toggleEntryWildcard.isPending &&
                          toggleEntryWildcard.variables?.id === e.id)
                      }
                      onChange={(ev) =>
                        toggleEntryWildcard.mutate({
                          id: e.id,
                          value: ev.target.checked,
                        })
                      }
                      aria-label={`Also block subdomains of ${e.domain}`}
                      title={
                        e.source !== "manual"
                          ? "Feed-sourced entries can't be toggled."
                          : (permissionGate(
                              can("write", "dns_blocklist"),
                              NEEDS_BLOCKLIST_WRITE,
                            ).title ??
                            "Also block *.<domain>. Saves immediately.")
                      }
                    />
                  </td>
                  <td className="px-3 py-1 text-xs text-muted-foreground">
                    {e.reason || (
                      <span className="text-muted-foreground/40">—</span>
                    )}
                  </td>
                  <td className="px-3 py-1 text-xs">{e.source}</td>
                  <td className="px-3 py-1 text-right">
                    <div className="flex items-center justify-end gap-1">
                      {e.source === "manual" && (
                        <button
                          className="text-muted-foreground hover:text-foreground"
                          onClick={() => {
                            setEditEntry(e);
                          }}
                          title="Edit domain"
                          aria-label="Edit domain"
                          {...permissionGate(
                            can("write", "dns_blocklist"),
                            NEEDS_BLOCKLIST_WRITE,
                          )}
                        >
                          <Pencil className="h-3 w-3" />
                        </button>
                      )}
                      <button
                        className="text-muted-foreground hover:text-destructive"
                        onClick={(ev) =>
                          singlePress(ev, () => {
                            armRemovalFocus();
                            deleteEntry.mutate(e.id);
                          })
                        }
                        title={
                          e.source === "manual"
                            ? "Remove entry"
                            : "Remove (will return on next feed refresh)"
                        }
                        aria-label="Remove entry"
                        {...permissionGate(
                          can("delete", "dns_blocklist"),
                          NEEDS_BLOCKLIST_DELETE,
                        )}
                      >
                        <Trash2 className="h-3 w-3" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {total > limit && (
          <div className="flex items-center justify-between border-t px-3 py-1.5 text-xs">
            <span className="text-muted-foreground">
              {offset + 1}–{Math.min(offset + limit, total)} of {total}
            </span>
            <div className="flex gap-1">
              <button
                className="rounded border px-2 py-0.5 disabled:opacity-40"
                disabled={offset === 0}
                onClick={() => setOffset(Math.max(0, offset - limit))}
              >
                Prev
              </button>
              <button
                className="rounded border px-2 py-0.5 disabled:opacity-40"
                disabled={offset + limit >= total}
                onClick={() => setOffset(offset + limit)}
              >
                Next
              </button>
            </div>
          </div>
        )}
      </div>

      {/* Exceptions (allow-list) */}
      <div className="rounded-md border-2 border-emerald-500/30">
        <div className="flex items-center justify-between border-b border-emerald-500/30 bg-emerald-500/5 px-3 py-1.5">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase text-emerald-700 dark:text-emerald-400">
            <Shield className="h-3.5 w-3.5" /> Allow-list (Exceptions)
          </div>
          <span className="text-xs text-muted-foreground">
            {allowListCaption(list)}
          </span>
        </div>
        <div className="flex items-center gap-2 border-b p-2">
          <input
            className={`${inputCls} flex-1 min-w-0`}
            placeholder="Domain to allow"
            value={excDomain}
            onChange={(e) => setExcDomain(e.target.value)}
          />
          <input
            className={`${inputCls} flex-1 min-w-0`}
            placeholder="Reason (optional)"
            value={excReason}
            onChange={(e) => setExcReason(e.target.value)}
          />
          <button
            className="flex-shrink-0 rounded-md border px-2 py-1 text-xs hover:bg-accent"
            onClick={() =>
              addException.mutate({ domain: excDomain, reason: excReason })
            }
            disabled={!excDomain}
            {...permissionGate(
              can("write", "dns_blocklist"),
              NEEDS_BLOCKLIST_WRITE,
            )}
          >
            Add
          </button>
        </div>
        <FormError className="px-2 pt-2">{excRefused}</FormError>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[480px] text-sm">
            <thead>
              <tr className="text-left text-xs text-muted-foreground">
                <th className="px-3 py-1.5">Domain</th>
                <th className="px-3 py-1.5">Reason</th>
                <th className="px-3 py-1.5 w-8"></th>
              </tr>
            </thead>
            <tbody className={zebraBodyCls}>
              {/* The same for the exceptions (#3426). */}
              {exceptions.length === 0 &&
                (exceptionsError != null || exceptionsData !== undefined) && (
                  <tr>
                    <td
                      colSpan={3}
                      className="px-3 py-4 text-center text-xs text-muted-foreground italic"
                    >
                      {exceptionsError != null ? (
                        <ListReadError
                          error={exceptionsError}
                          what="this blocking list's exceptions"
                        />
                      ) : (
                        "No exceptions"
                      )}
                    </td>
                  </tr>
                )}
              {exceptions.map((ex: DNSBlockListException) => (
                <tr key={ex.id} className="border-t hover:bg-accent/30">
                  <td className="px-3 py-1 font-mono text-xs">
                    {ex.domain}
                    <FormError className="font-sans">
                      {rowRefusal(
                        deleteException,
                        ex.id,
                        "Remove",
                        "Could not remove the exception",
                      )}
                    </FormError>
                  </td>
                  <td className="px-3 py-1 text-xs">{ex.reason}</td>
                  <td className="px-3 py-1 text-right">
                    <div className="flex items-center justify-end gap-1">
                      <button
                        className="text-muted-foreground hover:text-foreground"
                        onClick={() => {
                          setEditException(ex);
                        }}
                        title="Edit exception"
                        aria-label="Edit exception"
                        {...permissionGate(
                          can("write", "dns_blocklist"),
                          NEEDS_BLOCKLIST_WRITE,
                        )}
                      >
                        <Pencil className="h-3 w-3" />
                      </button>
                      <button
                        className="text-muted-foreground hover:text-destructive"
                        onClick={(ev) =>
                          singlePress(ev, () => {
                            armRemovalFocus();
                            deleteException.mutate(ex.id);
                          })
                        }
                        title="Remove exception"
                        aria-label="Remove exception"
                        {...permissionGate(
                          can("delete", "dns_blocklist"),
                          NEEDS_BLOCKLIST_DELETE,
                        )}
                      >
                        <Trash2 className="h-3 w-3" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {editException && (
        <EditExceptionModal
          listId={list.id}
          exception={editException}
          onClose={() => setEditException(null)}
        />
      )}
      {editEntry && (
        <EditBlockedDomainModal
          listId={list.id}
          entry={editEntry}
          onClose={() => setEditEntry(null)}
        />
      )}
      {showBulk && (
        <Modal title="Bulk Add Domains" onClose={() => setShowBulk(false)} wide>
          <form
            className="space-y-3"
            onSubmit={(e) => {
              e.preventDefault();
              bulkAdd.mutate();
            }}
          >
            <label
              htmlFor="dns-bulk-domains"
              className="block text-xs text-muted-foreground"
            >
              One domain per line. Duplicates and invalid entries are skipped.
            </label>
            <textarea
              id="dns-bulk-domains"
              className={`${inputCls} font-mono text-xs`}
              rows={12}
              value={bulkText}
              onChange={(e) => setBulkText(e.target.value)}
            />
            <label className="flex items-center gap-2 text-xs">
              <input
                type="checkbox"
                checked={bulkSubdomains}
                onChange={(e) => setBulkSubdomains(e.target.checked)}
              />
              Also block every subdomain of each domain
            </label>
            <FormError>{bulkErr}</FormError>
            <Btns
              onClose={() => setShowBulk(false)}
              pending={bulkAdd.isPending}
              label="Add Domains"
            />
          </form>
        </Modal>
      )}
    </div>
  );
}

// ── Group Detail View ─────────────────────────────────────────────────────────

type GroupTab =
  | "zones"
  | "records"
  | "servers"
  | "views"
  | "acls"
  | "blocklists"
  | "tsig"
  | "options";

function ExperimentalBadge() {
  return (
    <span
      className="inline-flex items-center rounded bg-amber-500/15 px-1.5 py-0.5 text-[11px] font-medium text-amber-700 dark:text-amber-400"
      title="technitium_api is experimental in 1.0: one server per group, zones SpatiumDDI creates, no DNS pools, no group options, no zone transfer / notify / query ACLs."
    >
      Experimental
    </span>
  );
}

/** How often the Sync with Servers dialog asks for its job's progress (#5337). */
const SYNC_POLL_MS = 2000;

function GroupDetailView({
  group,
  onSelectZone,
  onEdit,
  onDelete,
}: {
  group: DNSServerGroup;
  onSelectZone: (z: DNSZone) => void;
  onEdit: () => void;
  onDelete: () => void;
}) {
  const qc = useQueryClient();
  const { isSuperadmin } = useDnsGrants();
  const [syncing, setSyncing] = useState(false);
  const [simulating, setSimulating] = useState(false);
  // Shares the cache the Servers tab fills; only the enabled count is read,
  // for the in-flight line of the sync modal (#2426).
  const { data: groupServers = [] } = useQuery({
    queryKey: ["dns-servers", group.id],
    queryFn: () => dnsApi.listServers(group.id),
  });
  const enabledServerCount = groupServers.filter((s) => s.is_enabled).length;
  const [groupSyncResult, setGroupSyncResult] = useState<{
    result: DNSGroupSyncResult | null;
    error: string | null;
  } | null>(null);

  // The sync runs in the worker (#5337): start it, then poll its job. A
  // transient poll failure (a proxy 504, a restarting API) does not end the
  // wait; the job itself keeps running.
  const mounted = useRef(true);
  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
    };
  }, []);
  const [syncProgress, setSyncProgress] = useState<DNSSyncJob | null>(null);

  async function followSyncJob(first: DNSSyncJob) {
    setSyncing(true);
    setSyncProgress(first);
    setGroupSyncResult((cur) => cur ?? { result: null, error: null });
    let job = first;
    let failures = 0;
    try {
      while (!isSyncJobFinished(job)) {
        await new Promise((r) => setTimeout(r, SYNC_POLL_MS));
        if (!mounted.current) return;
        try {
          job = await dnsApi.getSyncJob(group.id, job.job_id);
          failures = 0;
          setSyncProgress(job);
        } catch (e) {
          failures += 1;
          if (failures >= 5) throw e;
        }
      }
      if (!mounted.current) return;
      setGroupSyncResult(
        job.status === "failed"
          ? { result: null, error: job.error ?? "Sync with servers failed" }
          : { result: syncJobToGroupResult(job), error: null },
      );
      qc.invalidateQueries({ queryKey: ["dns-zones", group.id] });
      qc.invalidateQueries({ queryKey: ["dns-group-records", group.id] });
      qc.invalidateQueries({ queryKey: ["dns-servers", group.id] });
    } catch (e) {
      if (mounted.current) {
        setGroupSyncResult({
          result: null,
          error: formatApiError(e as ApiError, "Sync with servers failed"),
        });
      }
    } finally {
      if (mounted.current) {
        setSyncing(false);
        setSyncProgress(null);
      }
    }
  }

  async function runGroupSync() {
    setSyncing(true);
    setGroupSyncResult({ result: null, error: null });
    try {
      await followSyncJob(await dnsApi.syncGroupWithServers(group.id));
    } catch (e) {
      // 409: a sync of this group is already running (started here, or from
      // another tab); follow that one instead of showing an error.
      if ((e as { response?: { status?: number } })?.response?.status === 409) {
        const running = await dnsApi
          .getActiveSyncJob(group.id)
          .catch(() => null);
        if (running) {
          await followSyncJob(running);
          return;
        }
      }
      setGroupSyncResult({
        result: null,
        error: formatApiError(e as ApiError, "Sync with servers failed"),
      });
      setSyncing(false);
    }
  }

  // Reopening the page mid-sync picks the running job up again.
  useEffect(() => {
    if (!isSuperadmin) return;
    let cancelled = false;
    void (async () => {
      try {
        const running = await dnsApi.getActiveSyncJob(group.id);
        if (running && !cancelled) void followSyncJob(running);
      } catch {
        // Best effort: without it the button simply starts a new sync.
      }
    })();
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [group.id, isSuperadmin]);

  const [searchParams, setSearchParams] = useSearchParams();
  const tab = (searchParams.get("tab") as GroupTab) || "servers";
  const groupTabsId = useId();
  const setTab = (t: GroupTab) =>
    setSearchParams(
      (prev: URLSearchParams) => {
        const next = new URLSearchParams(prev);
        next.set("tab", t);
        return next;
      },
      { replace: true },
    );

  // #1784 — the experimental agentless Technitium driver applies no group
  // option (the API refuses a changed one), so its Options tab is hidden.
  const technitiumApiGroup = (group.server_drivers ?? []).includes(
    "technitium_api",
  );

  // Tab order mirrors DHCP — Servers first (the agents driving the
  // group), then content (zones / records), then ancillary surfaces.
  const allTabs: { id: GroupTab; label: string; icon: React.ElementType }[] = [
    { id: "servers", label: "Servers", icon: Cpu },
    { id: "zones", label: "Zones", icon: FileText },
    { id: "records", label: "Records", icon: ListTree },
    { id: "views", label: "Views", icon: Eye },
    { id: "acls", label: "ACLs", icon: Shield },
    { id: "blocklists", label: "Blocking Lists", icon: Ban },
    { id: "tsig", label: "TSIG Keys", icon: KeyRound },
    { id: "options", label: "Options", icon: Settings2 },
  ];
  const tabs = allTabs.filter(
    (t) => !(t.id === "options" && technitiumApiGroup),
  );
  // #4604 B6 — Sync with Servers reads zones back over a server API; a
  // PowerDNS agent exposes none, so every zone answers "unsupported".
  const powerdnsOnlyGroup =
    (group.server_drivers ?? []).length > 0 &&
    (group.server_drivers ?? []).every((d) => d === "powerdns");

  const typeBadge: Record<string, string> = {
    internal: "bg-blue-500/15 text-blue-600",
    external: "bg-violet-500/15 text-violet-600",
    dmz: "bg-amber-500/15 text-amber-600",
    custom: "bg-muted text-muted-foreground",
  };

  return (
    <div className="flex flex-col h-full">
      <div className="border-b px-5 py-3">
        <div className="flex items-center justify-between gap-3 max-md:flex-wrap">
          <div className="flex items-center gap-2 min-w-0 max-md:flex-wrap">
            <Globe className="h-4 w-4 text-muted-foreground flex-shrink-0" />
            <h2 className="font-semibold text-base truncate">{group.name}</h2>
            <span
              className={`inline-flex items-center rounded px-1.5 py-0.5 text-xs font-medium flex-shrink-0 ${typeBadge[group.group_type] ?? "bg-muted text-muted-foreground"}`}
            >
              {group.group_type}
            </span>
            {group.is_recursive && (
              <span className="inline-flex items-center rounded px-1.5 py-0.5 text-xs font-medium bg-emerald-500/15 text-emerald-600 flex-shrink-0">
                recursive
              </span>
            )}
          </div>
          <div className="flex items-center gap-2 flex-shrink-0 max-md:flex-shrink max-md:flex-wrap">
            <button
              className="flex items-center gap-1 rounded-md border px-2 py-1 text-xs hover:bg-accent"
              onClick={() => {
                qc.invalidateQueries({ queryKey: ["dns-zones", group.id] });
                qc.invalidateQueries({
                  queryKey: ["dns-group-records", group.id],
                });
                qc.invalidateQueries({
                  queryKey: ["dns-servers", group.id],
                });
                qc.invalidateQueries({ queryKey: ["dns-views", group.id] });
                qc.invalidateQueries({ queryKey: ["dns-acls", group.id] });
                qc.invalidateQueries({ queryKey: ["dns-blocklists"] });
                qc.invalidateQueries({ queryKey: ["dns-options", group.id] });
              }}
              title="Reload all data for this group (zones, records, servers, views, ACLs, blocklists, options) from the control plane."
            >
              <RefreshCw className="h-3 w-3" />
              Refresh
            </button>
            <button
              className="flex items-center gap-1 rounded-md border px-2 py-1 text-xs hover:bg-accent"
              onClick={() => setSimulating(true)}
              title="Work out, from this group's configuration, which view a client lands in, which blocking rule acts first and what the answer is. Sends no query."
            >
              <Radar className="h-3 w-3" />
              What does this client see?
            </button>
            <button
              className="flex items-center gap-1 rounded-md border px-2 py-1 text-xs hover:bg-accent disabled:opacity-50"
              // While a sync runs the button reopens its dialog (closed
              // mid-sync, #5337) instead of being dead until the job ends.
              onClick={() =>
                syncing
                  ? setGroupSyncResult(
                      (cur) => cur ?? { result: null, error: null },
                    )
                  : void runGroupSync()
              }
              disabled={powerdnsOnlyGroup}
              title={
                syncing
                  ? "A sync of this group is running; click to follow it"
                  : powerdnsOnlyGroup
                    ? "Not supported for PowerDNS groups: the PowerDNS driver cannot read zones back from the server, so every zone would be reported unsupported. SpatiumDDI pushes changes to PowerDNS automatically."
                    : "Bi-directional additive sync against every enabled server in this group. Pulls missing zones and records from the servers (imports into SpatiumDDI), and pushes any SpatiumDDI zones / records not yet on the servers."
              }
              {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
            >
              <RefreshCw className={cn("h-3 w-3", syncing && "animate-spin")} />
              {syncing ? "Syncing…" : "Sync with Servers"}
            </button>
            <button
              className="flex items-center gap-1 rounded-md border px-2 py-1 text-xs hover:bg-accent disabled:cursor-not-allowed disabled:opacity-50"
              onClick={onEdit}
              {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
            >
              <Pencil className="h-3 w-3" /> Edit Group
            </button>
            <button
              className="flex items-center gap-1 rounded-md border border-destructive/40 px-2 py-1 text-xs text-destructive hover:bg-destructive/10 disabled:cursor-not-allowed disabled:opacity-50"
              onClick={onDelete}
              {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
            >
              <Trash2 className="h-3 w-3" /> Delete Group
            </button>
          </div>
        </div>
        {group.description && (
          <p className="text-xs text-muted-foreground mt-0.5">
            {group.description}
          </p>
        )}
        {(group.scope_warnings ?? []).length > 0 && (
          <div
            className="mt-2 rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-300"
            role="note"
          >
            {(group.scope_warnings ?? []).map((w) => (
              <p key={w}>{w}</p>
            ))}
          </div>
        )}
      </div>

      <div
        className="flex border-b max-md:flex-wrap"
        {...tabListProps("DNS group sections", { manual: true })}
      >
        {tabs.map((t) => (
          <button
            key={t.id}
            {...tabProps(groupTabsId, t.id, tab === t.id, { panel: true })}
            onClick={() => setTab(t.id)}
            className={`flex items-center gap-1.5 px-4 py-2.5 text-xs font-medium border-b-2 transition-colors ${tab === t.id ? "border-primary text-foreground" : "border-transparent text-muted-foreground hover:text-foreground"}`}
          >
            <t.icon className="h-3.5 w-3.5" />
            {t.label}
          </button>
        ))}
      </div>

      <div
        className="flex-1 overflow-auto p-5"
        {...tabPanelProps(groupTabsId, tab)}
      >
        {tab === "zones" && (
          <ZonesTab group={group} onSelectZone={onSelectZone} />
        )}
        {tab === "records" && (
          <RecordsTab group={group} onSelectZone={onSelectZone} />
        )}
        {tab === "servers" && <ServersTab group={group} />}
        {tab === "views" && <ViewsTab group={group} />}
        {tab === "acls" && <AclsTab groupId={group.id} />}
        {tab === "blocklists" && <BlocklistsTab group={group} />}
        {tab === "tsig" && <TSIGKeysTab group={group} />}
        {tab === "options" && !technitiumApiGroup && (
          <OptionsTab groupId={group.id} />
        )}
        {tab === "options" && technitiumApiGroup && (
          <p className="text-sm text-muted-foreground">
            Group options are not applied by the experimental{" "}
            <code>technitium_api</code> driver. Configure the Technitium server
            in its own console.
          </p>
        )}
      </div>

      {simulating && (
        <SimulateModal group={group} onClose={() => setSimulating(false)} />
      )}

      {groupSyncResult && (
        <SyncWithServersResultModal
          group={group}
          result={groupSyncResult.result}
          error={groupSyncResult.error}
          syncing={syncing}
          serverCount={enabledServerCount}
          progress={syncProgress}
          onClose={() => setGroupSyncResult(null)}
        />
      )}
    </div>
  );
}

export function SyncWithServersResultModal({
  group,
  result,
  error,
  syncing = false,
  serverCount = 0,
  progress = null,
  onClose,
}: {
  group: DNSServerGroup;
  result: DNSGroupSyncResult | null;
  error: string | null;
  syncing?: boolean;
  serverCount?: number;
  /** The running job (#5337); drives the "zone N of M" line. */
  progress?: DNSSyncJob | null;
  onClose: () => void;
}) {
  // Zones whose own sync failed, across every server (#4953). A job lists
  // only the first 100 of a server; the rest are counted too (#7614).
  const failedOf = (res: DNSServerSyncResult | null) =>
    (res?.items ?? []).filter((it) => it.error).length +
    Math.max(0, res?.failed_items_more ?? 0);
  const failedZones = (result?.items ?? []).reduce(
    (n, srv) => n + failedOf(srv.result),
    0,
  );
  return (
    <Modal title={`Sync result — ${group.name}`} onClose={onClose} wide>
      <div className="space-y-3 text-sm">
        {!result && !error && syncing && (
          <div
            role="status"
            className="flex items-start gap-2 text-sm text-muted-foreground"
          >
            <RefreshCw className="mt-0.5 h-4 w-4 flex-shrink-0 animate-spin" />
            <div>
              <p>
                Syncing with {serverCount}{" "}
                {serverCount === 1 ? "server" : "servers"}… a Windows server can
                take a minute.
              </p>
              {progress && progress.status === "queued" && (
                <p className="text-xs" data-testid="sync-progress">
                  Waiting for a worker to pick the sync up…
                </p>
              )}
              {progress && progress.status === "running" && (
                <p className="text-xs tabular-nums" data-testid="sync-progress">
                  {progress.current_server
                    ? `Server ${progress.current_server} (${progress.servers_done + 1} of ${progress.servers_total}): `
                    : ""}
                  zone {progress.zones_done.toLocaleString()} of{" "}
                  {progress.zones_total.toLocaleString()}
                  {progress.zones_failed > 0
                    ? `, ${progress.zones_failed.toLocaleString()} failed`
                    : ""}
                  . Records found missing are queued zone by zone as they are
                  found.
                </p>
              )}
              <p className="text-xs">
                You can close this window; the sync keeps running and the result
                reopens here when it finishes.
              </p>
            </div>
          </div>
        )}
        {error && (
          <FormError className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2">
            {error}
          </FormError>
        )}
        {result && (
          <>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-4 text-xs">
              <SyncStat
                label="Servers"
                value={`${result.servers_succeeded}/${result.servers_attempted}`}
              />
              <SyncStat
                label="Zones imported"
                value={result.total_zones_imported}
                accent={result.total_zones_imported ? "good" : undefined}
              />
              <SyncStat
                label="Zones pushed"
                value={result.total_zones_pushed_to_server}
                accent={
                  result.total_zones_pushed_to_server ? "good" : undefined
                }
              />
              <SyncStat
                label="Records imported"
                value={result.total_imported}
                accent={result.total_imported ? "good" : undefined}
              />
            </div>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-2 text-xs">
              {(result.total_repaired ?? 0) > 0 && (
                <SyncStat
                  label="Records repaired"
                  value={result.total_repaired ?? 0}
                  accent="good"
                />
              )}
              <SyncStat
                label="Records pushed"
                value={result.total_pushed - (result.total_queued ?? 0)}
                accent={
                  result.total_pushed - (result.total_queued ?? 0)
                    ? "good"
                    : undefined
                }
              />
              {(result.total_queued ?? 0) > 0 && (
                <SyncStat
                  label="Queued for delivery"
                  value={result.total_queued ?? 0}
                />
              )}
              <SyncStat
                label="Zones failed"
                value={failedZones}
                accent={failedZones ? "bad" : undefined}
              />
              <SyncStat
                label="Push errors"
                value={result.total_push_errors}
                accent={result.total_push_errors ? "bad" : undefined}
              />
            </div>
            {(result.total_queued ?? 0) > 0 && (
              <p className="text-xs text-muted-foreground">
                Queued records are not yet on the server. They are applied in
                the background (an agent applies them on its next poll; for an
                agentless server the retry sweep does, a batch at a time), so a
                large zone can take a few minutes to converge. Failed writes are
                retried; check the server's record-op queue for errors.
              </p>
            )}

            {result.items.length === 0 && (
              <p className="text-sm text-muted-foreground italic">
                No enabled servers in this group.
              </p>
            )}

            {result.items.map((srv) => (
              <details
                key={srv.server_id}
                className="rounded-md border"
                open={
                  failedOf(srv.result) > 0 ||
                  !!srv.error ||
                  (srv.result?.zones_pushed_to_server?.length ?? 0) > 0 ||
                  (srv.result?.zones_imported?.length ?? 0) > 0 ||
                  (srv.result?.zones_push_to_server_errors?.length ?? 0) > 0 ||
                  (srv.result?.notes?.length ?? 0) > 0 ||
                  (srv.result?.items ?? []).some(
                    (it) =>
                      (it.push_errors?.length ?? 0) > 0 ||
                      !!it.error ||
                      !!it.repaired,
                  )
                }
              >
                <summary className="cursor-pointer select-none border-b bg-muted/20 px-3 py-1.5 text-xs font-medium flex items-center justify-between">
                  <span className="flex items-center gap-2">
                    <Cpu className="h-3 w-3" />
                    {srv.server_name}
                    <span className="rounded bg-muted px-1 py-0 text-[10px] text-muted-foreground">
                      {srv.driver}
                    </span>
                  </span>
                  <span
                    className={
                      srv.error ? "text-destructive" : "text-muted-foreground"
                    }
                  >
                    {srv.error
                      ? "failed"
                      : srv.result
                        ? `${srv.result.zones_attempted} zone${srv.result.zones_attempted === 1 ? "" : "s"}${
                            failedOf(srv.result)
                              ? `, ${failedOf(srv.result)} failed`
                              : ""
                          }`
                        : "—"}
                  </span>
                </summary>
                <div className="px-3 py-2 space-y-2">
                  {srv.error && (
                    <FormError className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2">
                      {srv.error}
                    </FormError>
                  )}
                  {srv.result && (
                    <>
                      {srv.result.zones_pushed_to_server.length > 0 && (
                        <div className="rounded-md border border-sky-500/40 bg-sky-500/5 px-3 py-2 text-xs">
                          <div className="font-medium text-sky-700 dark:text-sky-300">
                            Pushed {srv.result.zones_pushed_to_server.length}{" "}
                            zone
                            {srv.result.zones_pushed_to_server.length === 1
                              ? ""
                              : "s"}{" "}
                            to the server
                          </div>
                          <ul className="mt-1 ml-4 list-disc text-muted-foreground">
                            {srv.result.zones_pushed_to_server.map((z) => (
                              <li key={z} className="font-mono">
                                {z}
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}
                      {srv.result.zones_imported.length > 0 && (
                        <div className="rounded-md border border-emerald-500/40 bg-emerald-500/5 px-3 py-2 text-xs">
                          <div className="font-medium text-emerald-700 dark:text-emerald-400">
                            Imported {srv.result.zones_imported.length} new zone
                            {srv.result.zones_imported.length === 1 ? "" : "s"}
                          </div>
                          <ul className="mt-1 ml-4 list-disc text-muted-foreground">
                            {srv.result.zones_imported.map((z) => (
                              <li key={z} className="font-mono">
                                {z}
                              </li>
                            ))}
                          </ul>
                        </div>
                      )}
                      {srv.result.zones_push_to_server_errors.length > 0 && (
                        <div
                          role="alert"
                          className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-xs"
                        >
                          <div className="font-medium text-destructive">
                            Zone push errors
                          </div>
                          <ul className="mt-1 ml-4 list-disc text-muted-foreground">
                            {srv.result.zones_push_to_server_errors.map(
                              (e, i) => (
                                <li key={i} className="font-mono text-[11px]">
                                  {e}
                                </li>
                              ),
                            )}
                          </ul>
                        </div>
                      )}
                      {srv.result.items.some(
                        (it) => it.push_errors.length > 0,
                      ) && (
                        <div
                          role="alert"
                          className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 text-xs"
                        >
                          <div className="font-medium text-destructive">
                            Record push errors
                          </div>
                          <ul className="mt-1 ml-4 list-disc text-muted-foreground">
                            {srv.result.items.flatMap((it) =>
                              it.push_errors.map((e, i) => (
                                <li
                                  key={`${it.zone}-${i}`}
                                  className="font-mono text-[11px] break-all"
                                >
                                  {it.zone}: {e}
                                </li>
                              )),
                            )}
                          </ul>
                        </div>
                      )}
                      {(srv.result.notes?.length ?? 0) > 0 && (
                        <SyncNotes
                          notes={srv.result.notes ?? []}
                          total={srv.result.notes_total}
                        />
                      )}
                      {srv.result.zones_skipped_system.length > 0 && (
                        <div className="text-[11px] text-muted-foreground">
                          Zones not imported or synced:{" "}
                          <span className="font-mono">
                            {srv.result.zones_skipped_system.join(", ")}
                          </span>
                        </div>
                      )}
                      {srv.result.items.length > 0 && (
                        <div className="rounded border">
                          <table className="w-full text-xs">
                            <thead>
                              <tr className="border-b bg-muted/10 text-left">
                                <th className="px-3 py-1 font-medium">Zone</th>
                                <th className="px-3 py-1 font-medium tabular-nums">
                                  On server
                                </th>
                                <th className="px-3 py-1 font-medium tabular-nums">
                                  Imported
                                </th>
                                <th className="px-3 py-1 font-medium tabular-nums">
                                  Pushed
                                </th>
                                <th className="px-3 py-1 font-medium">
                                  Status
                                </th>
                              </tr>
                            </thead>
                            <tbody className={zebraBodyCls}>
                              {srv.result.items.map((item) => (
                                <tr
                                  key={item.zone}
                                  className="border-b last:border-0"
                                >
                                  <td className="px-3 py-1 font-mono">
                                    {item.zone}
                                  </td>
                                  <td className="px-3 py-1 tabular-nums">
                                    {item.server_records}
                                  </td>
                                  <td className="px-3 py-1 tabular-nums text-emerald-600">
                                    {item.repaired
                                      ? `${item.imported ? `${item.imported}, ` : ""}${item.repaired} repaired`
                                      : item.imported || "—"}
                                  </td>
                                  <td
                                    className={`px-3 py-1 tabular-nums ${item.queued_for_agent ? "text-amber-600" : "text-emerald-600"}`}
                                  >
                                    {item.pushed
                                      ? item.queued_for_agent
                                        ? `${item.pushed} queued`
                                        : item.pushed
                                      : "—"}
                                  </td>
                                  <td className="px-3 py-1">
                                    {item.error ? (
                                      <span
                                        role="alert"
                                        className="text-destructive"
                                      >
                                        {item.error}
                                      </span>
                                    ) : item.push_errors.length > 0 ? (
                                      <span className="text-amber-600">
                                        {item.push_errors.length} push err
                                      </span>
                                    ) : item.queued_for_agent &&
                                      item.pushed > 0 ? (
                                      <span className="text-amber-600">
                                        queued, not yet on the server
                                      </span>
                                    ) : (
                                      <span className="text-muted-foreground">
                                        ok
                                      </span>
                                    )}
                                  </td>
                                </tr>
                              ))}
                            </tbody>
                          </table>
                        </div>
                      )}
                      {(srv.result.failed_items_more ?? 0) > 0 && (
                        <p className="text-[11px] text-muted-foreground">
                          and {srv.result.failed_items_more} more failed{" "}
                          {srv.result.failed_items_more === 1
                            ? "zone"
                            : "zones"}{" "}
                          not listed
                        </p>
                      )}
                      {(srv.result.push_error_items_more ?? 0) > 0 && (
                        <p className="text-[11px] text-muted-foreground">
                          and {srv.result.push_error_items_more} more{" "}
                          {srv.result.push_error_items_more === 1
                            ? "zone"
                            : "zones"}{" "}
                          with push errors not listed
                        </p>
                      )}
                      {(srv.result.repaired_items_more ?? 0) > 0 && (
                        <p className="text-[11px] text-muted-foreground">
                          and {srv.result.repaired_items_more} more{" "}
                          {srv.result.repaired_items_more === 1
                            ? "zone"
                            : "zones"}{" "}
                          with repaired records not listed
                        </p>
                      )}
                    </>
                  )}
                </div>
              </details>
            ))}
          </>
        )}
        <div className="flex justify-end">
          <button
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
          >
            Close
          </button>
        </div>
      </div>
    </Modal>
  );
}

// ── Sidebar zone tree rows ────────────────────────────────────────────────────

export function ZoneTreeRows({
  groupId,
  selectedZoneId,
  onSelectZone,
}: {
  groupId: string;
  selectedZoneId: string | null;
  onSelectZone: (z: DNSZone) => void;
}) {
  const [expandedNodes, setExpandedNodes] = useSharedSessionSet(
    `spatium.dns.expandedZones.${groupId}`,
  );
  const [createZoneName, setCreateZoneName] = useState<string | null>(null);
  // A folder opens Add Zone only for a user the API lets create one (#5100).
  const canCreateZone = usePermissions().can("write", "dns_zone");

  const { data: zones = [], error: zonesError } = useQuery({
    queryKey: ["dns-zones", groupId],
    queryFn: () => dnsApi.listZones(groupId),
  });
  const { data: views = [] } = useQuery({
    queryKey: ["dns-views", groupId],
    queryFn: () => dnsApi.listViews(groupId),
    staleTime: 30_000,
  });

  const { forward: tree, folders } = buildZoneTreeWithReverseFolders(zones);

  // A zone selected from a link, search result or deep link opens the reverse
  // folder it sits in AND every ancestor row on the path to it (#4203), so it
  // is visible and not hidden under a closed parent (e.g. 7.168.192.in-addr.arpa
  // under 192.in-addr.arpa > 168.192.in-addr.arpa). Only adds keys: whatever
  // the operator already had open stays open. An effect, not a derived value,
  // so the operator can still collapse a row afterwards.
  const selectedZone = zones.find((z) => z.id === selectedZoneId) ?? null;
  const selectedOpenKeys = (() => {
    if (!selectedZone) return "";
    const keys: string[] = [];
    if (isReverseV4(selectedZone)) keys.push(REVERSE_V4_KEY);
    else if (isReverseV6(selectedZone)) keys.push(REVERSE_V6_KEY);
    else return ""; // forward trees are not folded; leave them as they were
    const labels = selectedZone.name.replace(/\.$/, "").split(".");
    for (let i = 1; i < labels.length; i++)
      keys.push(labels.slice(i).join("."));
    return keys.join("|");
  })();
  useEffect(() => {
    if (!selectedOpenKeys) return;
    const keys = selectedOpenKeys.split("|");
    setExpandedNodes((prev: Set<string>) =>
      keys.every((k) => prev.has(k)) ? prev : new Set([...prev, ...keys]),
    );
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [selectedOpenKeys, selectedZoneId]);

  if (tree.length === 0 && folders.length === 0)
    return (
      <p className="px-3 py-1.5 text-xs text-muted-foreground italic">
        {zonesError != null ? (
          <ListReadError error={zonesError} what="this group's zones" />
        ) : (
          "No zones"
        )}
      </p>
    );

  function toggleNode(domain: string) {
    setExpandedNodes((prev: Set<string>) => {
      const next = new Set(prev);
      if (next.has(domain)) next.delete(domain);
      else next.add(domain);
      return next;
    });
  }

  function renderNode(node: DnsTreeNode, depth: number): React.ReactNode {
    const paddingLeft = 12 + depth * 14;
    const hasChildren = node.children.length > 0;
    const expanded = expandedNodes.has(node.domain);

    return (
      <div key={node.domain}>
        {hasChildren ? (
          /* Node with children — split expand toggle from zone select */
          <div className="flex items-center" style={{ paddingLeft }}>
            <button
              className="flex items-center justify-center w-5 h-6 flex-shrink-0 text-muted-foreground hover:text-foreground"
              onClick={() => toggleNode(node.domain)}
              aria-expanded={expanded}
              aria-label={`${expanded ? "Collapse" : "Expand"} ${node.domain}`}
              title={expanded ? "Collapse" : "Expand"}
            >
              {expanded ? (
                <FolderOpen className="h-3 w-3" />
              ) : (
                <Folder className="h-3 w-3" />
              )}
            </button>
            {node.zone ? (
              /* This node is also a registered zone — make label clickable */
              <button
                className={`flex min-w-0 flex-1 items-center gap-1.5 rounded py-1 pr-2 text-xs ${
                  selectedZoneId === node.zone.id
                    ? "bg-primary text-primary-foreground"
                    : "text-muted-foreground hover:bg-accent hover:text-foreground"
                }`}
                aria-current={
                  selectedZoneId === node.zone.id ? "page" : undefined
                }
                onClick={() => onSelectZone(node.zone!)}
              >
                {swatchCls(node.zone.color) ? (
                  <span
                    className={cn(
                      "h-2 w-2 rounded-full flex-shrink-0",
                      swatchCls(node.zone.color)!,
                    )}
                  />
                ) : (
                  <FileText className="h-3 w-3 flex-shrink-0" />
                )}
                <span className="font-mono truncate">
                  {node.zone.name.replace(/\.$/, "")}
                </span>
                {node.twins && node.zone.view_id && (
                  <span className="text-[10px] opacity-70">
                    view:{" "}
                    {views.find((v) => v.id === node.zone!.view_id)?.name ??
                      "?"}
                  </span>
                )}
                {node.zone.dnssec_enabled && (
                  <Shield className="h-2.5 w-2.5 ml-auto flex-shrink-0 text-emerald-500" />
                )}
              </button>
            ) : (
              /* Intermediate folder with no zone. TLD-level nodes (no dot,
                 like "org" or "com") just toggle; you never create a zone
                 literally at the TLD. Deeper folders (e.g. "example.com")
                 open the Create Zone modal on click, for a user who may
                 write zones; for anyone else they only toggle (#5100). */
              <button
                className="flex min-w-0 flex-1 items-center gap-1 rounded py-1 pr-2 text-left text-xs font-medium font-mono text-muted-foreground hover:bg-accent hover:text-foreground"
                onClick={() =>
                  node.domain.includes(".") && canCreateZone
                    ? setCreateZoneName(node.domain)
                    : toggleNode(node.domain)
                }
                title={
                  node.domain.includes(".") && canCreateZone
                    ? `Create zone "${node.domain}" here`
                    : "Expand / collapse"
                }
              >
                <span className="truncate">{node.domain}</span>
              </button>
            )}
          </div>
        ) : node.zone ? (
          /* Leaf zone node */
          <button
            className={`flex w-full items-center gap-1.5 rounded py-1 pr-2 text-xs ${
              selectedZoneId === node.zone.id
                ? "bg-primary text-primary-foreground"
                : "text-muted-foreground hover:bg-accent hover:text-foreground"
            }`}
            style={{ paddingLeft }}
            aria-current={selectedZoneId === node.zone.id ? "page" : undefined}
            onClick={() => onSelectZone(node.zone!)}
          >
            {swatchCls(node.zone.color) ? (
              <span
                className={cn(
                  "h-2 w-2 rounded-full flex-shrink-0",
                  swatchCls(node.zone.color)!,
                )}
              />
            ) : (
              <FileText className="h-3 w-3 flex-shrink-0" />
            )}
            <span className="font-mono truncate">
              {node.zone.name.replace(/\.$/, "")}
            </span>
            {node.twins && node.zone.view_id && (
              <span className="text-[10px] opacity-70">
                view:{" "}
                {views.find((v) => v.id === node.zone!.view_id)?.name ?? "?"}
              </span>
            )}
            {node.zone.dnssec_enabled && (
              <Shield className="h-2.5 w-2.5 ml-auto flex-shrink-0 text-emerald-500" />
            )}
          </button>
        ) : (
          /* Intermediate domain with no zone */
          <div
            className="flex w-full items-center gap-1.5 rounded px-3 py-1 text-xs text-muted-foreground"
            style={{ paddingLeft }}
          >
            <Folder className="h-3 w-3 flex-shrink-0" />
            <span className="truncate font-medium font-mono">
              {node.domain}
            </span>
          </div>
        )}
        {/* Same name in other views of the group (#4843) */}
        {node.twins?.map((t) => (
          <button
            key={t.id}
            className={`flex w-full items-center gap-1.5 rounded py-1 pr-2 text-xs ${
              selectedZoneId === t.id
                ? "bg-primary text-primary-foreground"
                : "text-muted-foreground hover:bg-accent hover:text-foreground"
            }`}
            style={{ paddingLeft: paddingLeft + (hasChildren ? 20 : 0) }}
            aria-current={selectedZoneId === t.id ? "page" : undefined}
            onClick={() => onSelectZone(t)}
          >
            <FileText className="h-3 w-3 flex-shrink-0" />
            <span className="font-mono truncate">
              {t.name.replace(/\.$/, "")}
            </span>
            {t.view_id && (
              <span className="text-[10px] opacity-70">
                view: {views.find((v) => v.id === t.view_id)?.name ?? "?"}
              </span>
            )}
          </button>
        ))}
        {/* Children */}
        {hasChildren && expanded && (
          <div>
            {node.children.map((child) => renderNode(child, depth + 1))}
          </div>
        )}
      </div>
    );
  }

  function renderFolder(f: ReverseFolder): React.ReactNode {
    const open = expandedNodes.has(f.key);
    return (
      <div key={f.key}>
        <button
          type="button"
          className="flex w-full items-center gap-1.5 rounded py-1 pr-2 text-left text-xs font-medium text-muted-foreground hover:bg-accent hover:text-foreground"
          style={{ paddingLeft: 12 }}
          onClick={() => toggleNode(f.key)}
          aria-expanded={open}
          title={open ? "Collapse" : "Expand"}
        >
          {open ? (
            <FolderOpen className="h-3 w-3 flex-shrink-0" />
          ) : (
            <Folder className="h-3 w-3 flex-shrink-0" />
          )}
          <span className="truncate">{f.label}</span>
          <span className="ml-auto flex-shrink-0 text-[10px] tabular-nums">
            {f.count}
          </span>
        </button>
        {open && <div>{f.children.map((c) => renderNode(c, 1))}</div>}
      </div>
    );
  }

  return (
    <>
      <div>
        {tree.map((root) => renderNode(root, 0))}
        {folders.map(renderFolder)}
      </div>
      {createZoneName && (
        <ZoneModal
          groupId={groupId}
          views={views}
          initialName={createZoneName}
          initialViewId={ancestorViewId(createZoneName, zones)}
          onClose={() => setCreateZoneName(null)}
        />
      )}
    </>
  );
}

/** #5941 — every group's servers, for the fleet-wide "version differs" list. */
function DnsVersionSkewList({
  groups,
  groupsLoading,
  groupsError,
  onOpenGroup,
  onClear,
}: {
  groups: DNSServerGroup[];
  groupsLoading: boolean;
  groupsError: unknown;
  onOpenGroup: (groupId: string) => void;
  onClear: () => void;
}) {
  const queries = useQueries({
    queries: groups.map((g) => ({
      queryKey: ["dns-servers", g.id],
      queryFn: () => dnsApi.listServers(g.id),
    })),
  });
  return (
    <AgentVersionSkewList
      kind="DNS"
      servers={queries.flatMap((q, i) =>
        (q.data ?? []).map((s) => ({
          ...s,
          groupId: groups[i].id,
          groupName: groups[i].name,
        })),
      )}
      loading={groupsLoading || queries.some((q) => q.isLoading)}
      error={groupsError ?? queries.find((q) => q.error)?.error}
      onOpenGroup={onOpenGroup}
      onClear={onClear}
    />
  );
}

// ── Main DNS Page ─────────────────────────────────────────────────────────────

type Selection =
  | { type: "group"; group: DNSServerGroup }
  | { type: "zone"; group: DNSServerGroup; zone: DNSZone };

export function DNSPage() {
  useStickyLocation("spatium.lastUrl.dns");
  const qc = useQueryClient();
  const { isSuperadmin } = useDnsGrants();
  const location = useLocation();
  const [searchParams, setSearchParams] = useSearchParams();
  const [selection, setSelectionState] = useState<Selection | null>(null);
  const [showCreateGroup, setShowCreateGroup] = useState(false);
  const [editGroup, setEditGroup] = useState<DNSServerGroup | null>(null);
  const [confirmDeleteGroup, setConfirmDeleteGroup] =
    useState<DNSServerGroup | null>(null);
  const [deleteGroupNotice, setDeleteGroupNotice] = useState<string | null>(
    null,
  );
  const [expandedGroups, setExpandedGroups] = useSessionState<Set<string>>(
    "spatium.dns.expandedGroups",
    new Set(),
  );
  const urlRestored = useRef(false);
  // Captured from ``location.state.highlightRecord`` before
  // ``setSelection`` fires its ``setSearchParams(..., { replace: true })``
  // — that replace drops ``location.state`` so we can't lazy-read it
  // inside ``ZoneDetailView``.
  const [pendingHighlightRecord, setPendingHighlightRecord] = useState<
    string | null
  >(null);
  // Zone the deep-link targeted — used below to clear the highlight as
  // soon as the operator switches to a different zone (one-shot).
  const highlightTargetZoneRef = useRef<string | null>(null);

  // #5941 — with no group picked, "version differs" lists every group's.
  const [onlyDiffers, setOnlyDiffers] = useVersionDiffersFilter();

  // Update selection state + URL search params together. Preserves `tab`
  // when staying within the same group; clears it when switching groups.
  function setSelection(sel: Selection | null) {
    setSelectionState(sel);
    setSearchParams(
      (prev: URLSearchParams) => {
        const next = new URLSearchParams(prev);
        const prevGroupId = next.get("group");
        if (!sel) {
          next.delete("group");
          next.delete("zone");
          next.delete("tab");
        } else if (sel.type === "group") {
          next.set("group", sel.group.id);
          next.delete("zone");
          if (prevGroupId !== sel.group.id) next.delete("tab");
        } else {
          next.set("group", sel.group.id);
          next.set("zone", sel.zone.id);
          if (prevGroupId !== sel.group.id) next.delete("tab");
        }
        return next;
      },
      { replace: true },
    );
  }

  const {
    data: groups = [],
    isLoading,
    error: groupsError,
  } = useQuery({
    queryKey: ["dns-groups"],
    queryFn: () => dnsApi.listGroups(),
  });

  // The selection stores the group / zone object as it was when the tree was
  // clicked. Edit Group / Edit Zone save and invalidate these two queries, so
  // the page, and the dialogs seeded from it, read the live row from them and
  // fall back to the clicked copy only until they resolve (#2462). Without
  // this the next Save wrote the old values back.
  const selectedGroupId = selection ? selection.group.id : null;
  const selectedZoneId = selection?.type === "zone" ? selection.zone.id : null;
  const { data: selectedGroupZones } = useQuery({
    queryKey: ["dns-zones", selectedGroupId],
    queryFn: () => dnsApi.listZones(selectedGroupId!),
    enabled: !!selectedGroupId && !!selectedZoneId,
  });
  const liveGroup =
    groups.find((g: DNSServerGroup) => g.id === selectedGroupId) ?? null;
  const liveZone =
    selectedGroupZones?.find((z: DNSZone) => z.id === selectedZoneId) ?? null;

  // Deep-link from global search: navigate("/dns", { state: { selectGroup, selectZone, highlightRecord? } })
  useEffect(() => {
    const state = location.state as {
      selectGroup?: string;
      selectZone?: string;
      highlightRecord?: string;
    } | null;
    if (!state?.selectGroup || groups.length === 0) return;
    const group = groups.find(
      (g: DNSServerGroup) => g.id === state.selectGroup,
    );
    if (!group) return;
    setExpandedGroups((prev) => new Set([...prev, group.id]));
    // Capture the highlight BEFORE setSelection fires — the setter
    // calls setSearchParams(..., { replace: true }) which drops
    // location.state, so ZoneDetailView can't read it later.
    if (state.highlightRecord && state.selectZone) {
      setPendingHighlightRecord(state.highlightRecord);
      highlightTargetZoneRef.current = state.selectZone;
    }
    if (state.selectZone) {
      // Zone selection: load zones for the group, then select
      dnsApi.listZones(group.id).then((zones: DNSZone[]) => {
        const zone = zones.find((z: DNSZone) => z.id === state.selectZone);
        if (zone) setSelection({ type: "zone", group, zone });
        else setSelection({ type: "group", group });
      });
    } else {
      setSelection({ type: "group", group });
    }
    // Clear state so re-renders don't re-trigger
    window.history.replaceState({}, "");
    urlRestored.current = true;
  }, [location.state, groups]);

  // One-shot: clear the pending record highlight as soon as the
  // operator switches to a different zone (or back to group view).
  useEffect(() => {
    if (!pendingHighlightRecord) return;
    const currentZoneId = selection?.type === "zone" ? selection.zone.id : null;
    if (currentZoneId !== highlightTargetZoneRef.current) {
      setPendingHighlightRecord(null);
    }
  }, [selection, pendingHighlightRecord]);

  // URL-state restore: reopen last-visited group/zone on back-navigation.
  // Depends on searchParams so that when `useStickyLocation` navigates from
  // bare `/dns` → `/dns?group=…` after mount, this effect re-runs and picks
  // up the now-populated params. The `urlRestored` guard is only set once
  // we've actually matched a param, so an early run with empty searchParams
  // doesn't latch us into "nothing to restore".
  useEffect(() => {
    if (urlRestored.current) return;
    if (groups.length === 0) return;
    const groupId = searchParams.get("group");
    const zoneId = searchParams.get("zone");
    if (!groupId) return;
    urlRestored.current = true;
    const group = groups.find((g: DNSServerGroup) => g.id === groupId);
    if (!group) return;
    setExpandedGroups((prev) => new Set([...prev, group.id]));
    if (zoneId) {
      dnsApi.listZones(group.id).then((zones: DNSZone[]) => {
        const zone = zones.find((z: DNSZone) => z.id === zoneId);
        setSelectionState(
          zone ? { type: "zone", group, zone } : { type: "group", group },
        );
      });
    } else {
      setSelectionState({ type: "group", group });
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [groups, searchParams]);

  // #5069 — a lone server group opens selected and expanded, as if clicked.
  useAutoSelectOnly({
    ready: !isLoading && groupsError == null,
    entries: groups,
    hasSelection: selection != null,
    urlParams: ["group", "zone"],
    stickyKey: "spatium.lastUrl.dns",
    onSelect: (g: DNSServerGroup) => {
      setSelection({ type: "group", group: g });
      setExpandedGroups((prev) => new Set([...prev, g.id]));
    },
  });

  const deleteGroup = useMutation({
    mutationFn: (id: string) => dnsApi.deleteGroup(id),
    onSuccess: (resp, id) => {
      // Two-person approval (#62): a covered delete returns 202 with a
      // queued change-request instead of deleting. Surface the message,
      // refresh the approval queue, and leave the group in place.
      if (handleApprovalQueued(resp)) {
        setDeleteGroupNotice(APPROVAL_QUEUED_MESSAGE);
        qc.invalidateQueries({ queryKey: CHANGE_REQUEST_QUERY_KEY });
        return;
      }
      qc.invalidateQueries({ queryKey: ["dns-groups"] });
      if (selection && "group" in selection && selection.group.id === id)
        setSelection(null);
      setConfirmDeleteGroup(null);
    },
  });
  const deleteGroupError =
    deleteGroup.error && formatApiError(deleteGroup.error);

  function toggleGroup(id: string) {
    setExpandedGroups((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  // #6207 — below md the tree folds behind a button naming the selection.
  const fold = useFoldingPane(
    selection?.type === "zone"
      ? (liveZone ?? selection.zone).name.replace(/\.$/, "")
      : selection
        ? (liveGroup ?? selection.group).name
        : null,
  );

  const groupTypeDot: Record<string, string> = {
    internal: "bg-blue-500",
    external: "bg-violet-500",
    dmz: "bg-amber-500",
    custom: "bg-muted-foreground",
  };

  return (
    <div className="flex h-full overflow-hidden max-md:flex-col">
      {/* ── Sidebar ── */}
      <ResizablePane
        fold={fold}
        foldName={selection?.type === "zone" ? "Zone" : "Server group"}
        storageKey="dns"
        defaultWidth={288}
        label="Resize DNS server groups tree"
        className="flex flex-col border-r bg-card"
      >
        <div className="flex items-center justify-between px-4 py-3 border-b">
          <span className="text-xs font-semibold uppercase tracking-wider text-muted-foreground">
            DNS Server Groups
          </span>
          <div className="flex gap-1">
            <button
              className="flex h-6 w-6 items-center justify-center rounded text-muted-foreground hover:bg-accent hover:text-foreground"
              onClick={() => {
                // Force refetch — bare invalidate only marks queries
                // stale, which isn't enough when the user pressed
                // Refresh after external changes (API, another tab).
                qc.refetchQueries({ queryKey: ["dns-groups"] });
                qc.refetchQueries({ queryKey: ["dns-servers"] });
                qc.refetchQueries({ queryKey: ["dns-zones"] });
              }}
              title="Reload server groups, servers and zones from the control plane. Changes nothing."
              aria-label="Refresh"
            >
              <RefreshCw className="h-3.5 w-3.5" />
            </button>
            <button
              className="flex h-6 w-6 items-center justify-center rounded hover:bg-accent disabled:cursor-not-allowed disabled:opacity-50"
              onClick={() => setShowCreateGroup(true)}
              title="New server group"
              aria-label="New server group"
              {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
            >
              <Plus className="h-3.5 w-3.5" />
            </button>
          </div>
        </div>

        <div className="flex-1 overflow-y-auto py-1">
          {isLoading && (
            <p className="px-4 py-2 text-xs text-muted-foreground">Loading…</p>
          )}
          {/* A refused or failed read says so, not an empty estate (#3337). */}
          {groups.length === 0 && !isLoading && groupsError != null && (
            <p className="px-4 pt-6 text-center text-xs">
              <ListReadError error={groupsError} what="DNS server groups" />
            </p>
          )}
          {groups.length === 0 && !isLoading && groupsError == null && (
            <div className="px-4 pt-6 text-center">
              <Globe className="h-8 w-8 text-muted-foreground/30 mx-auto mb-2" />
              <p className="text-xs text-muted-foreground mb-3">
                No server groups yet.
              </p>
              <button
                className="flex items-center gap-1 rounded-md border px-2 py-1 text-xs mx-auto hover:bg-accent disabled:cursor-not-allowed disabled:opacity-50"
                onClick={() => setShowCreateGroup(true)}
                {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
              >
                <Plus className="h-3 w-3" /> Create Group
              </button>
            </div>
          )}

          {groups.map((g) => {
            const expanded = expandedGroups.has(g.id);
            const groupSelected =
              selection?.type === "group" && selection.group.id === g.id;

            return (
              <div key={g.id}>
                {/* Group row */}
                <div
                  className={`flex items-center rounded-md mx-1 ${groupSelected ? "bg-primary text-primary-foreground" : ""}`}
                >
                  {/* Expand toggle */}
                  <button
                    className={`ml-1 flex h-4 w-4 flex-shrink-0 items-center justify-center rounded-sm border text-[10px] font-bold ${
                      groupSelected
                        ? "border-primary-foreground/60 bg-primary text-primary-foreground"
                        : "border-border bg-background text-muted-foreground hover:border-primary hover:text-primary"
                    }`}
                    onClick={(e) => {
                      e.stopPropagation();
                      toggleGroup(g.id);
                    }}
                    aria-expanded={expanded}
                    aria-label={`${expanded ? "Collapse" : "Expand"} ${g.name}`}
                    title={expanded ? "Collapse" : "Expand"}
                  >
                    {expanded ? "−" : "+"}
                  </button>
                  {/* Group name — click to select. Auto-expand on first
                      click but NEVER auto-collapse: clicking the name to
                      navigate back to the group view from a child zone
                      shouldn't lose the tree context. The chevron is the
                      dedicated way to collapse. */}
                  <button
                    className="flex flex-1 items-center gap-2 py-1.5 pl-2 pr-1 min-w-0"
                    aria-current={groupSelected ? "page" : undefined}
                    onClick={() => {
                      setSelection({ type: "group", group: g });
                      if (!expanded) toggleGroup(g.id);
                      fold.pick();
                    }}
                  >
                    <span
                      className={`h-2 w-2 rounded-full flex-shrink-0 ${groupTypeDot[g.group_type] ?? "bg-muted-foreground"}`}
                    />
                    <span className="text-sm font-medium truncate">
                      {g.name}
                    </span>
                  </button>
                </div>

                {/* Zone tree (when group expanded). `expandedGroups` is the
                    sole source of truth — URL/location restore effects add
                    the group to the set when navigating to a zone, so a
                    zone can't be "selected inside a collapsed group" in
                    practice. Overriding with a zone-in-group check made
                    the [+]/[−] toggle appear broken when a zone was selected:
                    the state flipped but the tree stayed visible. */}
                {expanded && (
                  <div className="ml-4 mb-1">
                    <ZoneTreeRows
                      groupId={g.id}
                      selectedZoneId={
                        selection?.type === "zone" ? selection.zone.id : null
                      }
                      onSelectZone={(z) => {
                        setSelection({ type: "zone", group: g, zone: z });
                        fold.pick();
                      }}
                    />
                  </div>
                )}
              </div>
            );
          })}
        </div>
      </ResizablePane>

      {/* ── Main panel ── */}
      <div
        {...fold.detailProps}
        className={cn("flex-1 overflow-hidden", fold.detailClassName)}
      >
        {!selection && onlyDiffers && (
          <DnsVersionSkewList
            groups={groups}
            groupsLoading={isLoading}
            groupsError={groupsError}
            onOpenGroup={(id) => {
              const group = groups.find((g: DNSServerGroup) => g.id === id);
              if (!group) return;
              setExpandedGroups((prev) => new Set([...prev, id]));
              setSelection({ type: "group", group });
            }}
            onClear={() => setOnlyDiffers(false)}
          />
        )}
        {!selection && !onlyDiffers && (
          <div className="flex h-full items-center justify-center">
            <div className="text-center">
              <Globe className="h-12 w-12 text-muted-foreground/20 mx-auto mb-3" />
              <p className="text-sm text-muted-foreground">
                {groupsError != null ? (
                  <ListReadError
                    error={groupsError}
                    what="the DNS server groups"
                  />
                ) : groups.length === 0 ? (
                  isSuperadmin ? (
                    "Create a server group to start managing DNS."
                  ) : (
                    "No DNS server groups yet."
                  )
                ) : (
                  "Select a server group or zone from the tree."
                )}
              </p>
            </div>
          </div>
        )}
        {selection?.type === "group" && (
          <GroupDetailView
            group={liveGroup ?? selection.group}
            onSelectZone={(z) =>
              setSelection({
                type: "zone",
                group: liveGroup ?? selection.group,
                zone: z,
              })
            }
            onEdit={() => setEditGroup(liveGroup ?? selection.group)}
            onDelete={() => setConfirmDeleteGroup(liveGroup ?? selection.group)}
          />
        )}
        {selection?.type === "zone" && (
          <ZoneDetailView
            // #5814 — per-zone state (the record tick-boxes above all) must
            // not follow the operator to another zone's records.
            key={selection.zone.id}
            group={liveGroup ?? selection.group}
            zone={liveZone ?? selection.zone}
            highlightRecordId={pendingHighlightRecord}
            onDeleted={() =>
              setSelection({ type: "group", group: selection.group })
            }
          />
        )}
      </div>

      {showCreateGroup && (
        <GroupModal onClose={() => setShowCreateGroup(false)} />
      )}
      {editGroup && (
        <GroupModal group={editGroup} onClose={() => setEditGroup(null)} />
      )}
      {confirmDeleteGroup && (
        <DeleteDNSGroupModal
          group={confirmDeleteGroup}
          onConfirm={() => deleteGroup.mutate(confirmDeleteGroup.id)}
          onClose={() => {
            setConfirmDeleteGroup(null);
            setDeleteGroupNotice(null);
            deleteGroup.reset();
          }}
          isPending={deleteGroup.isPending}
          error={deleteGroupError || null}
          notice={deleteGroupNotice}
        />
      )}
    </div>
  );
}
