import { useMemo, useRef, useState } from "react";
import { ListInput } from "@/components/ui/list-input";
import { putBack } from "@/lib/putBack";
import { Link } from "react-router-dom";
import { ListEmpty } from "@/components/ui/list-read-error";
import { usePermissions } from "@/hooks/usePermissions";
import { useTestResult } from "@/lib/testResult";
import { useCredentialReask } from "@/hooks/useCredentialReask";
import { destinationText } from "@/lib/secretDestination";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import {
  authProvidersApi,
  authApi,
  groupsApi,
  type AuthProvider,
  type AuthProviderUpdate,
  type AuthProviderType,
  type StepUp,
  type AuthGroupMapping,
  type AuthGroupMappingCreate,
  type AuthGroupMappingUpdate,
  type AuthProviderTestResult,
  formatApiError,
} from "@/lib/api";
import {
  Plus,
  Pencil,
  Trash2,
  X,
  KeyRound,
  ShieldCheck,
  PlugZap,
  CheckCircle2,
  XCircle,
  Loader2,
} from "lucide-react";
import { useModalDialog } from "@/components/ui/use-draggable-modal";
import { cn } from "@/lib/utils";
import { ConfirmModal } from "@/components/ui/confirm-modal";
import { StepUpSection } from "@/components/StepUpSection";
import { isStepUpRequired, signInRiskMessage, stepUpBody } from "@/lib/stepup";
import { FormError } from "@/components/ui/form-error";
import { changedFields, refetchRow } from "@/hooks/useFreshRow";
import { incompleteBoxMessage } from "@/lib/incompleteBoxes";

const TYPE_LABELS: Record<AuthProviderType, string> = {
  ldap: "LDAP / Active Directory",
  oidc: "OIDC (OAuth 2.0)",
  saml: "SAML 2.0",
  radius: "RADIUS",
  tacacs: "TACACS+",
};

const TYPE_BADGE: Record<AuthProviderType, string> = {
  ldap: "bg-blue-500/15 text-blue-700 dark:text-blue-400",
  oidc: "bg-violet-500/15 text-violet-700 dark:text-violet-400",
  saml: "bg-amber-500/15 text-amber-700 dark:text-amber-400",
  radius: "bg-emerald-500/15 text-emerald-700 dark:text-emerald-400",
  tacacs: "bg-rose-500/15 text-rose-700 dark:text-rose-400",
};

const SECRETS_EXAMPLES: Record<AuthProviderType, string> = {
  ldap: `{
  "bind_password": "..."
}`,
  oidc: `{
  "client_secret": "..."
}`,
  saml: `{
  "sp_private_key": "-----BEGIN PRIVATE KEY-----\\n...\\n-----END PRIVATE KEY-----"
}`,
  radius: `{
  "secret": "shared-secret"
}`,
  tacacs: `{
  "secret": "shared-secret"
}`,
};

// No ``port``: the structured form spreads these under the stored config, and
// without one sign-in takes 389 or 636 by ``use_ssl`` (#6301). The box shows
// that; the config gets a port only when somebody types one.
const LDAP_DEFAULTS = {
  host: "",
  backup_hosts: "",
  use_ssl: true,
  start_tls: false,
  tls_insecure: false,
  bind_dn: "",
  user_base_dn: "",
  user_filter: "(&(objectClass=user)(sAMAccountName={username}))",
  group_base_dn: "",
  attr_username: "sAMAccountName",
  attr_email: "mail",
  attr_display_name: "displayName",
  attr_member_of: "memberOf",
  tls_ca_cert_file: "",
};

const OIDC_DEFAULTS = {
  discovery_url: "",
  client_id: "",
  scopes: ["openid", "profile", "email", "groups"] as string[],
  claim_username: "preferred_username",
  claim_email: "email",
  claim_display_name: "name",
  claim_groups: "groups",
};

const SAML_DEFAULTS = {
  idp_metadata_url: "",
  idp_entity_id: "",
  idp_sso_url: "",
  idp_slo_url: "",
  idp_x509_cert: "",
  sp_entity_id: "",
  sp_x509_cert: "",
  nameid_format: "emailAddress",
  attr_username: "NameID",
  attr_email: "email",
  attr_display_name: "displayName",
  attr_groups: "groups",
};

const RADIUS_DEFAULTS = {
  server: "",
  port: 1812,
  backup_servers: "",
  timeout: 5,
  retries: 3,
  nas_identifier: "spatiumddi",
  attr_groups: "Filter-Id",
  dictionary_path: "",
};

const TACACS_DEFAULTS = {
  server: "",
  port: 49,
  backup_servers: "",
  timeout: 5,
  attr_groups: "priv-lvl",
};

// What each type's form starts with, and the settings it has. LDAP's port has
// a box and no starting value.
const TYPE_DEFAULTS: Record<AuthProviderType, Record<string, unknown>> = {
  ldap: LDAP_DEFAULTS,
  oidc: OIDC_DEFAULTS,
  saml: SAML_DEFAULTS,
  radius: RADIUS_DEFAULTS,
  tacacs: TACACS_DEFAULTS,
};

const settingsOf = (type: AuthProviderType) => [
  ...new Set([
    ...Object.keys(TYPE_DEFAULTS[type]),
    ...(type === "ldap" ? ["port"] : []),
  ]),
];

/**
 * The config of a new provider whose type changes (#6771). The new type starts
 * as it always does, plus what the operator typed into a setting it also has.
 * ``typed`` collects those across changes, so that going back to a type finds
 * them again; a value left at its type's start is not one of them.
 */
function configForType(
  from: AuthProviderType,
  to: AuthProviderType,
  configJson: string,
  typed: Record<string, unknown>,
): string {
  const current: Record<string, unknown> = JSON.parse(configJson || "{}");
  for (const key of settingsOf(from)) {
    const value = current[key];
    if (
      value === undefined ||
      JSON.stringify(value) === JSON.stringify(TYPE_DEFAULTS[from][key])
    )
      delete typed[key];
    else typed[key] = value;
  }
  const next = { ...TYPE_DEFAULTS[to] };
  for (const key of settingsOf(to)) if (key in typed) next[key] = typed[key];
  return JSON.stringify(next, null, 2);
}

type ModalMode = "create" | "edit";

// A number setting of a password provider. An emptied box stays empty while it
// has the focus, so that a new number can be typed; the config then has no
// value for it, which sign-in reads as the default (#6302). It never writes 0
// for an empty box: the API refuses that.
function ConfigNumberInput({
  id,
  value,
  className,
  onChange,
}: {
  id: string;
  value: unknown;
  className: string;
  onChange: (value: number | undefined) => void;
}) {
  const [cleared, setCleared] = useState(false);
  return (
    <input
      id={id}
      type="number"
      value={cleared ? "" : String(value ?? "")}
      onChange={(e) => {
        const typed = e.target.value;
        setCleared(!typed);
        onChange(typed ? Number(typed) : undefined);
      }}
      onBlur={() => setCleared(false)}
      className={className}
    />
  );
}

// The config keys that decide where a provider's stored secret is sent (#4135).
const SECRET_DESTINATION_KEYS = [
  "host",
  "backup_hosts",
  "server",
  "backup_servers",
  "discovery_url",
];

// The port sign-in uses when the config carries none, per type, as the API
// reads it. LDAP's depends on ``use_ssl`` (absent means on).
function secretPortOf(
  type: AuthProviderType,
  cfg: Record<string, unknown>,
): unknown {
  const ssl = cfg.use_ssl === undefined || !!cfg.use_ssl;
  const fallback = { ldap: ssl ? 636 : 389, radius: 1812, tacacs: 49 }[
    type as "ldap" | "radius" | "tacacs"
  ];
  return fallback === undefined ? "" : (cfg.port ?? fallback);
}

function destinationOf(
  configJson: string,
  type: AuthProviderType,
): Record<string, unknown> | null {
  let cfg: Record<string, unknown>;
  try {
    cfg = JSON.parse(configJson || "{}") ?? {};
  } catch {
    return null; // mid-edit invalid JSON
  }
  // The structured fields write the backup lists as newline-joined text where
  // the stored config may hold arrays or nothing.
  return {
    ...Object.fromEntries(
      SECRET_DESTINATION_KEYS.map((k) => [k, destinationText(k, cfg[k])]),
    ),
    port: String(secretPortOf(type, cfg) ?? "").trim(),
  };
}

/** An LDAP config's TLS settings, as the API compares them. */
function ldapTlsOf(configJson: string) {
  let cfg: Record<string, unknown>;
  try {
    cfg = JSON.parse(configJson || "{}") ?? {};
  } catch {
    return null;
  }
  return {
    // Absent means on; an explicit null is off, as the API reads it.
    useTls: cfg.use_ssl === undefined || !!cfg.use_ssl || !!cfg.start_tls,
    verifyTls: !cfg.tls_insecure,
    caPath: String(cfg.tls_ca_cert_file ?? "").trim(),
  };
}

interface ProviderForm {
  name: string;
  type: AuthProviderType;
  is_enabled: boolean;
  priority: number;
  auto_create_users: boolean;
  auto_update_users: boolean;
  config_json: string;
  secrets_json: string;
  secrets_dirty: boolean;
  // The "Clear stored secret" checkbox: the only way an edit removes a secret.
  clear_secrets: boolean;
  // Password-input value for LDAP; empty means "don't replace stored secret".
  bind_password: string;
  // Password-input value for OIDC; same semantics as bind_password.
  oidc_client_secret: string;
  // PEM-encoded SP private key for SAML (optional). Empty = don't replace.
  saml_sp_private_key: string;
  // Shared secret for RADIUS. Empty = don't replace stored value.
  radius_secret: string;
  // Shared secret for TACACS+. Empty = don't replace stored value.
  tacacs_secret: string;
}

function emptyForm(): ProviderForm {
  return {
    name: "",
    type: "ldap",
    is_enabled: true,
    priority: 100,
    auto_create_users: true,
    auto_update_users: true,
    config_json: JSON.stringify(LDAP_DEFAULTS, null, 2),
    secrets_json: SECRETS_EXAMPLES.ldap,
    secrets_dirty: false,
    clear_secrets: false,
    bind_password: "",
    oidc_client_secret: "",
    saml_sp_private_key: "",
    radius_secret: "",
    tacacs_secret: "",
  };
}

// Why the server asks for a step-up. A password-type provider may be asked
// about for another provider's superadmins: it is handed what they type.
/** An edit without its step-up, to tell a repeated save from a changed one. */
function riskKey(body: AuthProviderUpdate & StepUp): string {
  return JSON.stringify({
    ...body,
    stepup_password: undefined,
    stepup_totp_code: undefined,
  });
}

function stepUpReason(type: AuthProviderType): string {
  return type === "oidc" || type === "saml"
    ? "This provider decides who signs in as a superadmin, and this change alters who that can be. Confirm it's you to save it."
    : "Password providers are tried in order, and each one tried is handed what was typed at sign-in, which here can be a superadmin's password. This change affects who signs in as a superadmin or who is handed that password. Confirm it's you to save it.";
}

// The one secret each provider type has: the form field that holds it, the key
// the API stores it under, and what the dialog calls it.
const SECRET_FIELD = {
  ldap: {
    field: "bind_password",
    key: "bind_password",
    label: "service bind password",
  },
  oidc: {
    field: "oidc_client_secret",
    key: "client_secret",
    label: "client secret",
  },
  saml: {
    field: "saml_sp_private_key",
    key: "sp_private_key",
    label: "SP private key",
  },
  radius: {
    field: "radius_secret",
    key: "secret",
    label: "RADIUS shared secret",
  },
  tacacs: {
    field: "tacacs_secret",
    key: "secret",
    label: "TACACS+ shared secret",
  },
} as const;

// Build the payload for the dry-run `/auth-providers/test` endpoint from
// the live form state. Only the secret for the selected provider type is
// included. An empty dict means "the stored one" where `provider_id` goes
// along, and otherwise makes the probe answer that the secret is missing.
function buildDryRunPayload(form: ProviderForm): {
  type: AuthProviderType;
  config: Record<string, unknown>;
  secrets: Record<string, unknown>;
} {
  let config: Record<string, unknown> = {};
  try {
    config = JSON.parse(form.config_json || "{}");
  } catch {
    config = {};
  }
  const secrets: Record<string, unknown> = {};
  if (form.type === "ldap" && form.bind_password) {
    secrets.bind_password = form.bind_password;
  } else if (form.type === "oidc" && form.oidc_client_secret) {
    secrets.client_secret = form.oidc_client_secret;
  } else if (form.type === "saml" && form.saml_sp_private_key) {
    secrets.sp_private_key = form.saml_sp_private_key;
  } else if (form.type === "radius" && form.radius_secret) {
    secrets.secret = form.radius_secret;
  } else if (form.type === "tacacs" && form.tacacs_secret) {
    secrets.secret = form.tacacs_secret;
  }
  return { type: form.type, config, secrets };
}

function isJson(text: string): boolean {
  try {
    JSON.parse(text || "{}");
    return true;
  } catch {
    return false;
  }
}

// ── LDAP structured form ──────────────────────────────────────────────────────

function LdapConfigFields({
  form,
  setForm,
}: {
  form: ProviderForm;
  setForm: React.Dispatch<React.SetStateAction<ProviderForm>>;
}) {
  const cfg = useMemo(() => {
    try {
      const parsed = {
        ...LDAP_DEFAULTS,
        ...JSON.parse(form.config_json || "{}"),
      };
      // Older configs (and the API round-trip) may store backup_hosts as an
      // array. Normalise to a newline-separated string for the textarea.
      if (Array.isArray(parsed.backup_hosts)) {
        parsed.backup_hosts = parsed.backup_hosts.join("\n");
      }
      return parsed;
    } catch {
      return { ...LDAP_DEFAULTS };
    }
  }, [form.config_json]);
  function setCfg(patch: Partial<typeof LDAP_DEFAULTS> & { port?: number }) {
    const next = { ...cfg, ...patch };
    setForm((prev) => ({
      ...prev,
      config_json: JSON.stringify(next, null, 2),
    }));
  }

  const label = "block text-xs font-medium text-muted-foreground";
  const input =
    "mt-1 w-full rounded-md border bg-background px-3 py-1.5 text-sm";
  return (
    <div className="space-y-3">
      <div className="grid grid-cols-[1fr_120px] gap-3">
        <div>
          <label htmlFor="auth-providers-ldap-host" className={label}>
            LDAP host
          </label>
          <input
            id="auth-providers-ldap-host"
            value={cfg.host}
            onChange={(e) => setCfg({ host: e.target.value })}
            placeholder="ldap.example.com"
            className={input}
          />
        </div>
        <div>
          <label htmlFor="auth-providers-port" className={label}>
            Port
          </label>
          <ConfigNumberInput
            id="auth-providers-port"
            value={secretPortOf("ldap", cfg)}
            onChange={(port) => setCfg({ port })}
            className={input}
          />
        </div>
      </div>
      <div>
        <label htmlFor="auth-providers-backup-hosts" className={label}>
          Backup hosts
        </label>
        <textarea
          id="auth-providers-backup-hosts"
          value={cfg.backup_hosts}
          onChange={(e) => setCfg({ backup_hosts: e.target.value })}
          placeholder="dc2.example.com&#10;dc3.example.com:636"
          rows={2}
          className={input}
        />
        <p className="mt-1 text-[11px] text-muted-foreground">
          Optional failover DCs — one per line, <code>host</code> or{" "}
          <code>host:port</code>. Tried in order if the primary is unreachable.
        </p>
      </div>
      <div className="flex gap-4">
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={!!cfg.use_ssl}
            onChange={(e) => setCfg({ use_ssl: e.target.checked })}
          />
          Use SSL (ldaps://)
        </label>
        <label className="flex items-center gap-2 text-sm">
          <input
            type="checkbox"
            checked={!!cfg.start_tls}
            onChange={(e) => setCfg({ start_tls: e.target.checked })}
          />
          StartTLS
        </label>
      </div>
      {(cfg.use_ssl || cfg.start_tls) && (
        <div>
          <label className="flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={!!cfg.tls_insecure}
              onChange={(e) => setCfg({ tls_insecure: e.target.checked })}
            />
            Ignore TLS certificate errors (insecure)
          </label>
          <p className="mt-1 text-[11px] text-muted-foreground">
            Accepts self-signed certs and hostname mismatches. Useful when
            connecting by IP or against a lab cert that isn't trusted locally.
            Channel is still encrypted — but the server identity is not
            verified. <strong>Do not enable in production.</strong>
          </p>
        </div>
      )}

      <div>
        <label htmlFor="auth-providers-service-bind-dn" className={label}>
          Service bind DN
        </label>
        <input
          id="auth-providers-service-bind-dn"
          value={cfg.bind_dn}
          onChange={(e) => setCfg({ bind_dn: e.target.value })}
          placeholder="CN=spatium-svc,OU=ServiceAccounts,DC=example,DC=com"
          className={input}
        />
      </div>

      <div className="grid grid-cols-2 gap-3">
        <div>
          <label htmlFor="auth-providers-user-search-base-dn" className={label}>
            User search base DN
          </label>
          <input
            id="auth-providers-user-search-base-dn"
            value={cfg.user_base_dn}
            onChange={(e) => setCfg({ user_base_dn: e.target.value })}
            placeholder="OU=Users,DC=example,DC=com"
            className={input}
          />
        </div>
        <div>
          <label
            htmlFor="auth-providers-group-search-base-dn-optional"
            className={label}
          >
            Group search base DN (optional)
          </label>
          <input
            id="auth-providers-group-search-base-dn-optional"
            value={cfg.group_base_dn}
            onChange={(e) => setCfg({ group_base_dn: e.target.value })}
            placeholder="OU=Groups,DC=example,DC=com"
            className={input}
          />
        </div>
      </div>

      <div>
        <label htmlFor="auth-providers-user-filter" className={label}>
          User filter{" "}
          <span className="opacity-60">— must contain {"{username}"}</span>
        </label>
        <input
          id="auth-providers-user-filter"
          value={cfg.user_filter}
          onChange={(e) => setCfg({ user_filter: e.target.value })}
          placeholder="(&(objectClass=user)(sAMAccountName={username}))"
          className={cn(input, "font-mono text-xs")}
        />
      </div>

      <details className="rounded-md border px-3 py-2">
        <summary className="cursor-pointer text-xs font-medium text-muted-foreground">
          Attribute mapping (advanced)
        </summary>
        <div className="mt-3 grid grid-cols-2 gap-3">
          <div>
            <label
              htmlFor="auth-providers-username-attribute"
              className={label}
            >
              Username attribute
            </label>
            <input
              id="auth-providers-username-attribute"
              value={cfg.attr_username}
              onChange={(e) => setCfg({ attr_username: e.target.value })}
              className={input}
            />
          </div>
          <div>
            <label htmlFor="auth-providers-email-attribute" className={label}>
              Email attribute
            </label>
            <input
              id="auth-providers-email-attribute"
              value={cfg.attr_email}
              onChange={(e) => setCfg({ attr_email: e.target.value })}
              className={input}
            />
          </div>
          <div>
            <label
              htmlFor="auth-providers-display-name-attribute"
              className={label}
            >
              Display-name attribute
            </label>
            <input
              id="auth-providers-display-name-attribute"
              value={cfg.attr_display_name}
              onChange={(e) => setCfg({ attr_display_name: e.target.value })}
              className={input}
            />
          </div>
          <div>
            <label
              htmlFor="auth-providers-group-membership-attribute"
              className={label}
            >
              Group-membership attribute
            </label>
            <input
              id="auth-providers-group-membership-attribute"
              value={cfg.attr_member_of}
              onChange={(e) => setCfg({ attr_member_of: e.target.value })}
              className={input}
            />
          </div>
          <div className="col-span-2">
            <label
              htmlFor="auth-providers-tls-ca-certificate-path-option"
              className={label}
            >
              TLS CA certificate path (optional, in-container)
            </label>
            <input
              id="auth-providers-tls-ca-certificate-path-option"
              value={cfg.tls_ca_cert_file}
              onChange={(e) => setCfg({ tls_ca_cert_file: e.target.value })}
              placeholder="/etc/ssl/certs/corp-ca.pem"
              className={input}
            />
          </div>
        </div>
      </details>
    </div>
  );
}

// ── OIDC structured form ──────────────────────────────────────────────────────

function OidcConfigFields({
  form,
  setForm,
}: {
  form: ProviderForm;
  setForm: React.Dispatch<React.SetStateAction<ProviderForm>>;
}) {
  const cfg = useMemo(() => {
    try {
      return { ...OIDC_DEFAULTS, ...JSON.parse(form.config_json || "{}") };
    } catch {
      return { ...OIDC_DEFAULTS };
    }
  }, [form.config_json]);

  function setCfg(patch: Partial<typeof OIDC_DEFAULTS>) {
    const next = { ...cfg, ...patch };
    setForm((prev) => ({
      ...prev,
      config_json: JSON.stringify(next, null, 2),
    }));
  }

  const label = "block text-xs font-medium text-muted-foreground";
  const input =
    "mt-1 w-full rounded-md border bg-background px-3 py-1.5 text-sm";

  const scopes: string[] = Array.isArray(cfg.scopes)
    ? cfg.scopes
    : String(cfg.scopes ?? "")
        .split(/\s+/)
        .filter(Boolean);

  return (
    <div className="space-y-3">
      <div>
        <label htmlFor="auth-providers-discovery-url" className={label}>
          Discovery URL
        </label>
        <input
          id="auth-providers-discovery-url"
          value={cfg.discovery_url}
          onChange={(e) => setCfg({ discovery_url: e.target.value })}
          placeholder="https://login.example.com/.well-known/openid-configuration"
          className={cn(input, "font-mono text-xs")}
        />
        <p className="mt-1 text-xs text-muted-foreground">
          The IdP's OIDC metadata URL. Sign-in caches it for one hour; the Test
          button fetches it each time.
        </p>
      </div>

      <div>
        <label htmlFor="auth-providers-client-id" className={label}>
          Client ID
        </label>
        <input
          id="auth-providers-client-id"
          value={cfg.client_id}
          onChange={(e) => setCfg({ client_id: e.target.value })}
          placeholder="application-id-from-idp"
          className={input}
        />
      </div>

      <div>
        <label
          htmlFor="auth-providers-scopes-space-separated"
          className={label}
        >
          Scopes (space-separated)
        </label>
        <ListInput
          id="auth-providers-scopes-space-separated"
          value={scopes}
          separator={/\s+/}
          joinWith=" "
          onChange={(list) => setCfg({ scopes: list })}
          placeholder="openid profile email groups"
          className={cn(input, "font-mono text-xs")}
        />
        <p className="mt-1 text-xs text-muted-foreground">
          <code>openid</code> is added automatically if missing. Most IdPs
          require <code>groups</code> (or equivalent) to surface the claim we
          map to internal groups.
        </p>
      </div>

      <details className="rounded-md border px-3 py-2">
        <summary className="cursor-pointer text-xs font-medium text-muted-foreground">
          Claim mapping (advanced)
        </summary>
        <div className="mt-3 grid grid-cols-2 gap-3">
          <div>
            <label htmlFor="auth-providers-username-claim" className={label}>
              Username claim
            </label>
            <input
              id="auth-providers-username-claim"
              value={cfg.claim_username}
              onChange={(e) => setCfg({ claim_username: e.target.value })}
              className={input}
            />
          </div>
          <div>
            <label htmlFor="auth-providers-email-claim" className={label}>
              Email claim
            </label>
            <input
              id="auth-providers-email-claim"
              value={cfg.claim_email}
              onChange={(e) => setCfg({ claim_email: e.target.value })}
              className={input}
            />
          </div>
          <div>
            <label
              htmlFor="auth-providers-display-name-claim"
              className={label}
            >
              Display-name claim
            </label>
            <input
              id="auth-providers-display-name-claim"
              value={cfg.claim_display_name}
              onChange={(e) => setCfg({ claim_display_name: e.target.value })}
              className={input}
            />
          </div>
          <div>
            <label htmlFor="auth-providers-groups-claim" className={label}>
              Groups claim
            </label>
            <input
              id="auth-providers-groups-claim"
              value={cfg.claim_groups}
              onChange={(e) => setCfg({ claim_groups: e.target.value })}
              className={input}
            />
          </div>
        </div>
      </details>
    </div>
  );
}

// ── SAML structured form ──────────────────────────────────────────────────────

function SamlConfigFields({
  form,
  setForm,
  providerId,
  storedConfig,
}: {
  form: ProviderForm;
  setForm: React.Dispatch<React.SetStateAction<ProviderForm>>;
  providerId: string | null;
  storedConfig: Record<string, unknown> | null;
}) {
  const cfg = useMemo(() => {
    try {
      return { ...SAML_DEFAULTS, ...JSON.parse(form.config_json || "{}") };
    } catch {
      return { ...SAML_DEFAULTS };
    }
  }, [form.config_json]);

  function setCfg(patch: Partial<typeof SAML_DEFAULTS>) {
    const next = { ...cfg, ...patch };
    setForm((prev) => ({
      ...prev,
      config_json: JSON.stringify(next, null, 2),
    }));
  }

  const label = "block text-xs font-medium text-muted-foreground";
  const input =
    "mt-1 w-full rounded-md border bg-background px-3 py-1.5 text-sm";

  // Anything but "persistent" is read as emailAddress by the API.
  const nameIdFormat =
    cfg.nameid_format === "persistent" ? "persistent" : "emailAddress";
  const nameIdFormatChanged =
    storedConfig !== null &&
    nameIdFormat !==
      (storedConfig.nameid_format === "persistent"
        ? "persistent"
        : "emailAddress");

  return (
    <div className="space-y-3">
      <div>
        <label
          htmlFor="auth-providers-idp-metadata-url-optional"
          className={label}
        >
          IdP metadata URL (optional)
        </label>
        <input
          id="auth-providers-idp-metadata-url-optional"
          value={cfg.idp_metadata_url}
          onChange={(e) => setCfg({ idp_metadata_url: e.target.value })}
          placeholder="https://idp.example.com/saml/metadata"
          className={cn(input, "font-mono text-xs")}
        />
        <p className="mt-1 text-xs text-muted-foreground">
          If provided, the Test button will fetch + parse this URL. You still
          need to paste the resolved values below (auto-fill from metadata
          arrives later).
        </p>
      </div>

      <div className="grid grid-cols-2 gap-3">
        <div>
          <label htmlFor="auth-providers-idp-entity-id" className={label}>
            IdP entity ID
          </label>
          <input
            id="auth-providers-idp-entity-id"
            value={cfg.idp_entity_id}
            onChange={(e) => setCfg({ idp_entity_id: e.target.value })}
            placeholder="https://idp.example.com/"
            className={input}
          />
        </div>
        <div>
          <label htmlFor="auth-providers-idp-sso-url" className={label}>
            IdP SSO URL
          </label>
          <input
            id="auth-providers-idp-sso-url"
            value={cfg.idp_sso_url}
            onChange={(e) => setCfg({ idp_sso_url: e.target.value })}
            placeholder="https://idp.example.com/sso"
            className={input}
          />
        </div>
      </div>

      <div>
        <label htmlFor="auth-providers-idp-slo-url-optional" className={label}>
          IdP SLO URL (optional)
        </label>
        <input
          id="auth-providers-idp-slo-url-optional"
          value={cfg.idp_slo_url}
          onChange={(e) => setCfg({ idp_slo_url: e.target.value })}
          placeholder="https://idp.example.com/slo"
          className={input}
        />
      </div>

      <div>
        <label
          htmlFor="auth-providers-idp-signing-certificate-pem"
          className={label}
        >
          IdP signing certificate (PEM)
        </label>
        <textarea
          id="auth-providers-idp-signing-certificate-pem"
          value={cfg.idp_x509_cert}
          onChange={(e) => setCfg({ idp_x509_cert: e.target.value })}
          rows={4}
          placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----"
          className={cn(input, "font-mono text-xs")}
        />
        <p className="mt-1 text-xs text-muted-foreground">
          During an IdP key rollover, paste the old and the new PEM blocks one
          after the other.
        </p>
      </div>

      <div>
        <label htmlFor="auth-providers-sp-entity-id-optional" className={label}>
          SP entity ID (optional)
        </label>
        <input
          id="auth-providers-sp-entity-id-optional"
          value={cfg.sp_entity_id}
          onChange={(e) => setCfg({ sp_entity_id: e.target.value })}
          placeholder="leave blank to derive from app base URL"
          className={input}
        />
      </div>

      <div>
        <label htmlFor="auth-providers-sp-certificate-pem" className={label}>
          SP certificate (PEM, optional)
        </label>
        <textarea
          id="auth-providers-sp-certificate-pem"
          aria-describedby="auth-providers-sp-certificate-hint"
          value={cfg.sp_x509_cert}
          onChange={(e) => setCfg({ sp_x509_cert: e.target.value })}
          rows={4}
          placeholder="-----BEGIN CERTIFICATE-----&#10;...&#10;-----END CERTIFICATE-----"
          className={cn(input, "font-mono text-xs")}
        />
        <p
          id="auth-providers-sp-certificate-hint"
          className="mt-1 text-xs text-muted-foreground"
        >
          With its private key under Secrets, the SP metadata offers this
          certificate for encrypted assertions.
        </p>
      </div>

      <div>
        <label htmlFor="auth-providers-nameid-format" className={label}>
          NameID format
        </label>
        <select
          id="auth-providers-nameid-format"
          aria-describedby="auth-providers-nameid-format-hint"
          value={nameIdFormat}
          onChange={(e) => setCfg({ nameid_format: e.target.value })}
          className={input}
        >
          <option value="emailAddress">Email address</option>
          <option value="persistent">Persistent</option>
        </select>
        <p
          id="auth-providers-nameid-format-hint"
          className="mt-1 text-xs text-muted-foreground"
        >
          The identifier asked of the IdP; it is how an account is recognised at
          the next sign-in. A persistent ID is opaque, so set a Username
          attribute below.
        </p>
        {nameIdFormatChanged && (
          <p role="alert" className="mt-1 text-xs text-destructive">
            Accounts that have already signed in through this provider will no
            longer be recognised: their next sign-in is refused
            (username_collision) until you link each one again under Users.
            Where the username is the NameID, a second account is created
            instead. The IdP also needs the new SP metadata.
          </p>
        )}
      </div>

      {providerId && (
        <div className="rounded-md border bg-muted px-3 py-2 text-xs text-muted-foreground">
          <div className="font-medium">SP metadata URL</div>
          <div className="mt-1 flex items-center gap-2">
            <code className="flex-1 break-all font-mono">
              /api/v1/auth/{providerId}/metadata
            </code>
            <a
              href={`/api/v1/auth/${providerId}/metadata`}
              target="_blank"
              rel="noopener noreferrer"
              className="rounded-md border bg-background px-2 py-0.5 hover:bg-accent"
            >
              View
            </a>
          </div>
          <p className="mt-1">
            Register this URL (or its contents) with your IdP as the Service
            Provider metadata.
          </p>
        </div>
      )}

      <details className="rounded-md border px-3 py-2">
        <summary className="cursor-pointer text-xs font-medium text-muted-foreground">
          Attribute mapping (advanced)
        </summary>
        <div className="mt-3 grid grid-cols-2 gap-3">
          <div>
            <label
              htmlFor="auth-providers-username-attribute-2"
              className={label}
            >
              Username attribute
            </label>
            <input
              id="auth-providers-username-attribute-2"
              value={cfg.attr_username}
              onChange={(e) => setCfg({ attr_username: e.target.value })}
              className={input}
            />
            <p className="mt-1 text-xs text-muted-foreground">
              Use <code>NameID</code> to take the assertion's NameID value.
            </p>
          </div>
          <div>
            <label htmlFor="auth-providers-email-attribute-2" className={label}>
              Email attribute
            </label>
            <input
              id="auth-providers-email-attribute-2"
              value={cfg.attr_email}
              onChange={(e) => setCfg({ attr_email: e.target.value })}
              className={input}
            />
          </div>
          <div>
            <label
              htmlFor="auth-providers-display-name-attribute-2"
              className={label}
            >
              Display-name attribute
            </label>
            <input
              id="auth-providers-display-name-attribute-2"
              value={cfg.attr_display_name}
              onChange={(e) => setCfg({ attr_display_name: e.target.value })}
              className={input}
            />
          </div>
          <div>
            <label htmlFor="auth-providers-groups-attribute" className={label}>
              Groups attribute
            </label>
            <input
              id="auth-providers-groups-attribute"
              value={cfg.attr_groups}
              onChange={(e) => setCfg({ attr_groups: e.target.value })}
              className={input}
            />
          </div>
        </div>
      </details>
    </div>
  );
}

// ── RADIUS structured form ────────────────────────────────────────────────────

function RadiusConfigFields({
  form,
  setForm,
}: {
  form: ProviderForm;
  setForm: React.Dispatch<React.SetStateAction<ProviderForm>>;
}) {
  const cfg = useMemo(() => {
    try {
      const parsed = {
        ...RADIUS_DEFAULTS,
        ...JSON.parse(form.config_json || "{}"),
      };
      if (Array.isArray(parsed.backup_servers)) {
        parsed.backup_servers = parsed.backup_servers.join("\n");
      }
      return parsed;
    } catch {
      return { ...RADIUS_DEFAULTS };
    }
  }, [form.config_json]);

  function setCfg(patch: Partial<typeof RADIUS_DEFAULTS>) {
    const next = { ...cfg, ...patch };
    setForm((prev) => ({
      ...prev,
      config_json: JSON.stringify(next, null, 2),
    }));
  }

  const label = "block text-xs font-medium text-muted-foreground";
  const input =
    "mt-1 w-full rounded-md border bg-background px-3 py-1.5 text-sm";

  return (
    <div className="space-y-3">
      <div className="grid grid-cols-[1fr_120px] gap-3">
        <div>
          <label htmlFor="auth-providers-radius-server" className={label}>
            RADIUS server
          </label>
          <input
            id="auth-providers-radius-server"
            value={cfg.server}
            onChange={(e) => setCfg({ server: e.target.value })}
            placeholder="radius.example.com"
            className={input}
          />
        </div>
        <div>
          <label htmlFor="auth-providers-auth-port" className={label}>
            Auth port
          </label>
          <ConfigNumberInput
            id="auth-providers-auth-port"
            value={cfg.port}
            onChange={(port) => setCfg({ port })}
            className={input}
          />
        </div>
      </div>
      <div>
        <label htmlFor="auth-providers-backup-servers" className={label}>
          Backup servers
        </label>
        <textarea
          id="auth-providers-backup-servers"
          value={cfg.backup_servers}
          onChange={(e) => setCfg({ backup_servers: e.target.value })}
          placeholder="radius2.example.com&#10;radius3.example.com:1812"
          rows={2}
          className={input}
        />
        <p className="mt-1 text-[11px] text-muted-foreground">
          Optional failover servers — one per line, <code>host</code> or{" "}
          <code>host:port</code>. Share the shared secret with the primary.
        </p>
      </div>

      <div className="grid grid-cols-2 gap-3">
        <div>
          <label htmlFor="auth-providers-timeout-seconds" className={label}>
            Timeout (seconds)
          </label>
          <ConfigNumberInput
            id="auth-providers-timeout-seconds"
            value={cfg.timeout}
            onChange={(timeout) => setCfg({ timeout })}
            className={input}
          />
        </div>
        <div>
          <label htmlFor="auth-providers-retries" className={label}>
            Retries
          </label>
          <ConfigNumberInput
            id="auth-providers-retries"
            value={cfg.retries}
            onChange={(retries) => setCfg({ retries })}
            className={input}
          />
        </div>
      </div>

      <div>
        <label htmlFor="auth-providers-nas-identifier" className={label}>
          NAS identifier
        </label>
        <input
          id="auth-providers-nas-identifier"
          value={cfg.nas_identifier}
          onChange={(e) => setCfg({ nas_identifier: e.target.value })}
          placeholder="spatiumddi"
          className={input}
        />
        <p className="mt-1 text-xs text-muted-foreground">
          Sent as <code>NAS-Identifier</code> in every Access-Request. Useful
          for server-side filtering / policy.
        </p>
      </div>

      <details className="rounded-md border px-3 py-2">
        <summary className="cursor-pointer text-xs font-medium text-muted-foreground">
          Attribute mapping (advanced)
        </summary>
        <div className="mt-3 grid grid-cols-2 gap-3">
          <div>
            <label
              htmlFor="auth-providers-groups-attribute-2"
              className={label}
            >
              Groups attribute
            </label>
            <input
              id="auth-providers-groups-attribute-2"
              value={cfg.attr_groups}
              onChange={(e) => setCfg({ attr_groups: e.target.value })}
              placeholder="Filter-Id"
              className={input}
            />
            <p className="mt-1 text-xs text-muted-foreground">
              Standard choices: <code>Filter-Id</code>, <code>Class</code>. Use
              a vendor-specific attribute name if your server emits one.
            </p>
          </div>
          <div>
            <label
              htmlFor="auth-providers-extra-dictionary-path-in-conta"
              className={label}
            >
              Extra dictionary path (in-container, optional)
            </label>
            <input
              id="auth-providers-extra-dictionary-path-in-conta"
              value={cfg.dictionary_path}
              onChange={(e) => setCfg({ dictionary_path: e.target.value })}
              placeholder="/etc/spatium/radius/dictionary.corp"
              className={input}
            />
          </div>
        </div>
      </details>
    </div>
  );
}

// ── TACACS+ structured form ───────────────────────────────────────────────────

function TacacsConfigFields({
  form,
  setForm,
}: {
  form: ProviderForm;
  setForm: React.Dispatch<React.SetStateAction<ProviderForm>>;
}) {
  const cfg = useMemo(() => {
    try {
      const parsed = {
        ...TACACS_DEFAULTS,
        ...JSON.parse(form.config_json || "{}"),
      };
      if (Array.isArray(parsed.backup_servers)) {
        parsed.backup_servers = parsed.backup_servers.join("\n");
      }
      return parsed;
    } catch {
      return { ...TACACS_DEFAULTS };
    }
  }, [form.config_json]);

  function setCfg(patch: Partial<typeof TACACS_DEFAULTS>) {
    const next = { ...cfg, ...patch };
    setForm((prev) => ({
      ...prev,
      config_json: JSON.stringify(next, null, 2),
    }));
  }

  const label = "block text-xs font-medium text-muted-foreground";
  const input =
    "mt-1 w-full rounded-md border bg-background px-3 py-1.5 text-sm";

  return (
    <div className="space-y-3">
      <div className="grid grid-cols-[1fr_120px] gap-3">
        <div>
          <label htmlFor="auth-providers-tacacs-server" className={label}>
            TACACS+ server
          </label>
          <input
            id="auth-providers-tacacs-server"
            value={cfg.server}
            onChange={(e) => setCfg({ server: e.target.value })}
            placeholder="tacacs.example.com"
            className={input}
          />
        </div>
        <div>
          <label htmlFor="auth-providers-port-2" className={label}>
            Port
          </label>
          <ConfigNumberInput
            id="auth-providers-port-2"
            value={cfg.port}
            onChange={(port) => setCfg({ port })}
            className={input}
          />
        </div>
      </div>
      <div>
        <label htmlFor="auth-providers-backup-servers-2" className={label}>
          Backup servers
        </label>
        <textarea
          id="auth-providers-backup-servers-2"
          value={cfg.backup_servers}
          onChange={(e) => setCfg({ backup_servers: e.target.value })}
          placeholder="tacacs2.example.com&#10;tacacs3.example.com:49"
          rows={2}
          className={input}
        />
        <p className="mt-1 text-[11px] text-muted-foreground">
          Optional failover servers — one per line, <code>host</code> or{" "}
          <code>host:port</code>. Share the shared secret with the primary.
        </p>
      </div>

      <div>
        <label htmlFor="auth-providers-timeout-seconds-2" className={label}>
          Timeout (seconds)
        </label>
        <ConfigNumberInput
          id="auth-providers-timeout-seconds-2"
          value={cfg.timeout}
          onChange={(timeout) => setCfg({ timeout })}
          className={input}
        />
      </div>

      <details className="rounded-md border px-3 py-2">
        <summary className="cursor-pointer text-xs font-medium text-muted-foreground">
          Attribute mapping (advanced)
        </summary>
        <div className="mt-3 grid grid-cols-1 gap-3">
          <div>
            <label htmlFor="auth-providers-groups-av-pair" className={label}>
              Groups AV-pair
            </label>
            <input
              id="auth-providers-groups-av-pair"
              value={cfg.attr_groups}
              onChange={(e) => setCfg({ attr_groups: e.target.value })}
              placeholder="priv-lvl"
              className={input}
            />
            <p className="mt-1 text-xs text-muted-foreground">
              When set to <code>priv-lvl</code> (the default), numeric values
              are emitted as <code>priv-lvl:N</code> so you can map e.g.{" "}
              <code>priv-lvl:15</code> → Admins in the group-mapping table. Use
              a custom AV-pair name (e.g. <code>group</code>) if your TACACS+
              server supplies one.
            </p>
          </div>
        </div>
      </details>
    </div>
  );
}

// ── Test connection panel (works in both create and edit mode) ──────────────
//
// The test is about what the dialog shows (#6414): the form's config and
// secret go to `POST /auth-providers/test`, and nothing is persisted. In edit
// mode `provider_id` goes along, so that a secret field left blank means the
// stored secret, which the server uses only at the address it was entered for,
// and so that the answer and the audit row are about that provider.

type DryRunTestPayload = {
  type: AuthProviderType;
  config: Record<string, unknown>;
  secrets: Record<string, unknown>;
  provider_id?: string;
  clear_secrets?: boolean;
};

function TestConnectionPanel({
  providerType,
  payload,
  configError,
}: {
  providerType: AuthProviderType;
  /** The settings as the form holds them now. */
  payload: DryRunTestPayload;
  /** Why the form cannot be tested, if it cannot. */
  configError?: string;
}) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  // The answer goes away when anything it was about changes (#6390).
  const [result, setResult, startTest] = useTestResult<AuthProviderTestResult>({
    ...payload,
    configError,
    username,
    password,
  });
  const [showUser, setShowUser] = useState(false);
  const mut = useMutation({
    mutationFn: async (body: { username?: string; password?: string }) => {
      if (configError) throw new Error(configError);
      return authProvidersApi.testUnsaved({ ...payload, ...body });
    },
    onMutate: startTest,
    onSuccess: (r) => setResult(r),
    onError: (err: Error & { response?: { data?: { detail?: string } } }) =>
      setResult({
        ok: false,
        message: formatApiError(err),
        details: {},
      }),
  });

  function testService() {
    mut.mutate({});
  }
  function testUser() {
    mut.mutate({ username, password });
  }

  const serviceLabel =
    providerType === "oidc"
      ? "Probe discovery URL"
      : providerType === "saml"
        ? "Probe metadata / settings"
        : providerType === "radius"
          ? "Probe RADIUS (shared secret)"
          : providerType === "tacacs"
            ? "Probe TACACS+ (shared secret)"
            : "Test service bind";

  return (
    <div className="space-y-2 rounded-md border p-3">
      <div className="flex items-center justify-between">
        <div className="flex items-center gap-2 text-xs font-medium text-muted-foreground">
          <PlugZap className="h-3 w-3" /> Test connection
        </div>
        <div className="flex gap-2">
          <button
            onClick={testService}
            disabled={mut.isPending}
            className="rounded-md border px-3 py-1 text-xs font-medium hover:bg-accent disabled:opacity-50"
          >
            {mut.isPending && !showUser ? (
              <Loader2 className="inline h-3 w-3 animate-spin" />
            ) : (
              serviceLabel
            )}
          </button>
          {providerType === "ldap" && (
            <button
              onClick={() => setShowUser((v) => !v)}
              className="rounded-md border px-3 py-1 text-xs font-medium hover:bg-accent"
            >
              {showUser ? "Hide" : "Test as user"}
            </button>
          )}
        </div>
      </div>

      {showUser && providerType === "ldap" && (
        <div className="flex items-end gap-2 pt-2">
          <div className="flex-1">
            <label
              htmlFor="auth-providers-username"
              className="block text-xs text-muted-foreground"
            >
              Username
            </label>
            <input
              id="auth-providers-username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              placeholder="alice"
              className="mt-1 w-full rounded-md border bg-background px-2 py-1 text-sm"
            />
          </div>
          <div className="flex-1">
            <label
              htmlFor="auth-providers-password-optional"
              className="block text-xs text-muted-foreground"
            >
              Password (optional)
            </label>
            <input
              id="auth-providers-password-optional"
              autoComplete="new-password"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              placeholder="leave blank to search only"
              className="mt-1 w-full rounded-md border bg-background px-2 py-1 text-sm"
            />
          </div>
          <button
            onClick={testUser}
            disabled={mut.isPending || !username.trim()}
            className="rounded-md bg-primary px-3 py-1 text-xs font-medium text-primary-foreground disabled:opacity-50"
          >
            {mut.isPending ? (
              <Loader2 className="inline h-3 w-3 animate-spin" />
            ) : (
              "Probe"
            )}
          </button>
        </div>
      )}

      {result && (
        <div
          role={result.ok ? "status" : "alert"}
          className={cn(
            "rounded-md border px-3 py-2 text-xs",
            result.ok
              ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-800 dark:text-emerald-300"
              : "border-destructive/30 bg-destructive/10 text-destructive",
          )}
        >
          <div className="flex items-start gap-2">
            {result.ok ? (
              <CheckCircle2 className="mt-0.5 h-4 w-4 flex-shrink-0" />
            ) : (
              <XCircle className="mt-0.5 h-4 w-4 flex-shrink-0" />
            )}
            <div className="min-w-0 flex-1">
              <div className="font-medium">{result.message}</div>
              {Object.keys(result.details).length > 0 && (
                <pre className="mt-1 whitespace-pre-wrap break-words font-mono text-[11px] opacity-80">
                  {JSON.stringify(result.details, null, 2)}
                </pre>
              )}
            </div>
          </div>
        </div>
      )}
    </div>
  );
}

// ── Group mappings editor (edit mode only) ───────────────────────────────────

function MappingsSection({ providerId }: { providerId: string }) {
  const qc = useQueryClient();
  const { data: mappings = [], error: mappingsError } = useQuery({
    queryKey: ["auth-providers", providerId, "mappings"],
    queryFn: () => authProvidersApi.listMappings(providerId),
  });
  const { data: groups = [], error: groupsError } = useQuery({
    queryKey: ["groups"],
    queryFn: groupsApi.list,
  });
  // The Groups page mutates on `admin` over `group` (backend groups router).
  const { can } = usePermissions();
  const canManageGroups = can("admin", "group");

  const [draftExternal, setDraftExternal] = useState("");
  const [draftGroupId, setDraftGroupId] = useState("");
  const [editingId, setEditingId] = useState<string | null>(null);
  const [editExternal, setEditExternal] = useState("");
  const [editGroupId, setEditGroupId] = useState("");
  const [editBase, setEditBase] = useState<AuthGroupMapping | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  // #1476 — the save the server answered with "step up first": a mapping
  // into a group that grants superadmin. Kept so Confirm resubmits it.
  const [pendingStepUp, setPendingStepUp] = useState<
    | { kind: "create"; body: AuthGroupMappingCreate }
    | { kind: "update"; mappingId: string; body: AuthGroupMappingUpdate }
    | null
  >(null);
  const [stepPassword, setStepPassword] = useState("");
  const [stepTotp, setStepTotp] = useState("");

  function clearStepUp() {
    setPendingStepUp(null);
    setStepPassword("");
    setStepTotp("");
  }

  // An edit the server will only take with the risk acknowledged (#7375).
  const [pendingRisk, setPendingRisk] = useState<{
    message: string;
    mappingId: string;
    body: AuthGroupMappingUpdate;
  } | null>(null);

  function failed(err: unknown, retry: NonNullable<typeof pendingStepUp>) {
    if (isStepUpRequired(err)) {
      setPendingStepUp(retry);
      setError(null);
      return;
    }
    setError(formatApiError(err, "Failed to save mapping"));
  }

  const createMut = useMutation({
    mutationFn: (body: AuthGroupMappingCreate) =>
      authProvidersApi.createMapping(providerId, body),
    // #6914: emptied at the press, put back if refused.
    onMutate: () => {
      setDraftExternal("");
      setDraftGroupId("");
    },
    onSuccess: () => {
      qc.invalidateQueries({
        queryKey: ["auth-providers", providerId, "mappings"],
      });
      qc.invalidateQueries({ queryKey: ["auth-providers"] });
      setError(null);
      clearStepUp();
    },
    onError: (err, body) => {
      setDraftExternal(putBack(body.external_group));
      setDraftGroupId(putBack(body.internal_group_id));
      failed(err, { kind: "create", body });
    },
  });
  const updateMut = useMutation({
    mutationFn: ({
      mappingId,
      body,
    }: {
      mappingId: string;
      body: AuthGroupMappingUpdate;
    }) => authProvidersApi.updateMapping(providerId, mappingId, body),
    onSuccess: () => {
      qc.invalidateQueries({
        queryKey: ["auth-providers", providerId, "mappings"],
      });
      setEditingId(null);
      setError(null);
      clearStepUp();
    },
    onError: (err, vars) => {
      const message = signInRiskMessage(err);
      if (message) {
        setPendingRisk({ message, ...vars });
        setError(null);
        return;
      }
      failed(err, {
        kind: "update",
        mappingId: vars.mappingId,
        body: vars.body,
      });
    },
  });

  function confirmStepUp() {
    if (!pendingStepUp) return;
    const stepUp = stepUpBody(stepPassword, stepTotp);
    if (pendingStepUp.kind === "create") {
      createMut.mutate({ ...pendingStepUp.body, ...stepUp });
    } else {
      updateMut.mutate({
        mappingId: pendingStepUp.mappingId,
        body: { ...pendingStepUp.body, ...stepUp },
      });
    }
  }
  const deleteMut = useMutation({
    mutationFn: (mappingId: string) =>
      authProvidersApi.deleteMapping(providerId, mappingId),
    onSuccess: () => {
      qc.invalidateQueries({
        queryKey: ["auth-providers", providerId, "mappings"],
      });
      qc.invalidateQueries({ queryKey: ["auth-providers"] });
      setConfirmDeleteId(null);
    },
  });

  // Edit reads the mapping when it opens: the row in the list can be stale,
  // and the Save used to send both fields back, undoing a change made from
  // another session. Save now sends only what was changed against `editBase`.
  async function beginEdit(m: AuthGroupMapping) {
    setError(null);
    try {
      const fresh = await refetchRow<AuthGroupMapping>(
        qc,
        [["auth-providers", providerId, "mappings"]],
        m.id,
      );
      if (!fresh) {
        setError("Failed to read the mapping: it may have been deleted.");
        return;
      }
      setEditBase(fresh);
      setEditingId(fresh.id);
      setEditExternal(fresh.external_group);
      setEditGroupId(fresh.internal_group_id);
    } catch (err) {
      setError(formatApiError(err, "Failed to read the mapping"));
    }
  }

  function saveEdit() {
    if (!editBase) return;
    const body = changedFields(
      {
        external_group: editBase.external_group,
        internal_group_id: editBase.internal_group_id,
      },
      { external_group: editExternal, internal_group_id: editGroupId },
    ) as AuthGroupMappingUpdate;
    if (Object.keys(body).length === 0) {
      setEditingId(null);
      return;
    }
    updateMut.mutate({ mappingId: editBase.id, body });
  }

  return (
    <div className="space-y-3 rounded-md border p-3">
      <div>
        <h3 className="text-sm font-semibold">Group mappings</h3>
        <p className="text-xs text-muted-foreground">
          Match an LDAP/AD group DN to an internal SpatiumDDI group. On login,
          the user's group memberships are replaced by the mapped groups. Users
          with no matching mapping are rejected.
        </p>
      </div>

      {mappings.length === 0 ? (
        <p className="text-xs italic text-muted-foreground">
          <ListEmpty error={mappingsError} what="the group mappings">
            No mappings configured yet.
          </ListEmpty>
        </p>
      ) : (
        <table className="w-full text-sm">
          <thead className="text-xs uppercase tracking-wider text-muted-foreground">
            <tr>
              <th className="px-2 py-1 text-left font-medium">
                External group
              </th>
              <th className="px-2 py-1 text-left font-medium">
                Internal group
              </th>
              <th className="w-20 px-2 py-1"></th>
            </tr>
          </thead>
          <tbody className="divide-y">
            {mappings.map((m) =>
              editingId === m.id ? (
                <tr key={m.id}>
                  <td className="px-2 py-1">
                    <input
                      value={editExternal}
                      onChange={(e) => setEditExternal(e.target.value)}
                      className="w-full rounded-md border bg-background px-2 py-1 font-mono text-xs"
                    />
                  </td>
                  <td className="px-2 py-1">
                    <select
                      value={editGroupId}
                      onChange={(e) => setEditGroupId(e.target.value)}
                      className="w-full rounded-md border bg-background px-2 py-1 text-sm"
                    >
                      {groups.map((g) => (
                        <option key={g.id} value={g.id}>
                          {g.name}
                        </option>
                      ))}
                    </select>
                  </td>
                  <td className="px-2 py-1">
                    <div className="flex justify-end gap-1">
                      <button
                        onClick={saveEdit}
                        className="rounded-md bg-primary px-2 py-0.5 text-xs text-primary-foreground"
                        disabled={updateMut.isPending}
                      >
                        Save
                      </button>
                      <button
                        onClick={() => setEditingId(null)}
                        className="rounded-md border px-2 py-0.5 text-xs"
                      >
                        Cancel
                      </button>
                    </div>
                  </td>
                </tr>
              ) : (
                <tr key={m.id}>
                  <td className="px-2 py-1 font-mono text-xs">
                    {m.external_group}
                  </td>
                  <td className="px-2 py-1">{m.internal_group_name}</td>
                  <td className="px-2 py-1">
                    <div className="flex justify-end gap-1">
                      <button
                        onClick={() => beginEdit(m)}
                        className="rounded-md p-1 text-muted-foreground hover:bg-accent"
                        title="Edit"
                      >
                        <Pencil className="h-3 w-3" />
                      </button>
                      <button
                        onClick={() => setConfirmDeleteId(m.id)}
                        className="rounded-md p-1 text-muted-foreground hover:bg-accent hover:text-destructive"
                        title="Delete"
                      >
                        <Trash2 className="h-3 w-3" />
                      </button>
                    </div>
                  </td>
                </tr>
              ),
            )}
          </tbody>
        </table>
      )}

      {groups.length === 0 ? (
        <p className="rounded-md border border-amber-500/30 bg-amber-500/10 px-3 py-2 text-xs text-amber-800 dark:text-amber-300">
          <ListEmpty error={groupsError} what="the internal groups">
            No internal groups exist yet, and a mapping needs one to point at.{" "}
            {canManageGroups ? (
              <>
                Create one on the{" "}
                <Link to="/admin/groups" className="underline">
                  Groups page
                </Link>
                , then come back to add the mapping.
              </>
            ) : (
              "Ask an administrator who can manage groups to create one, then come back to add the mapping."
            )}
          </ListEmpty>
        </p>
      ) : (
        <div className="flex items-end gap-2 border-t pt-3">
          <div className="flex-[2]">
            <label
              htmlFor="auth-providers-external-group-dn"
              className="block text-xs text-muted-foreground"
            >
              External group DN
            </label>
            <input
              id="auth-providers-external-group-dn"
              value={draftExternal}
              data-unadded={
                draftExternal.trim()
                  ? `The mapping for “${draftExternal.trim()}” is not added yet. Press Add beside it, or clear the box.`
                  : undefined
              }
              onChange={(e) => setDraftExternal(e.target.value)}
              placeholder="CN=DDI Admins,OU=Groups,DC=example,DC=com"
              className="mt-1 w-full rounded-md border bg-background px-2 py-1 font-mono text-xs"
            />
          </div>
          <div className="flex-1">
            <label
              htmlFor="auth-providers-internal-group"
              className="block text-xs text-muted-foreground"
            >
              Internal group
            </label>
            <select
              id="auth-providers-internal-group"
              value={draftGroupId}
              onChange={(e) => setDraftGroupId(e.target.value)}
              className="mt-1 w-full rounded-md border bg-background px-2 py-1 text-sm"
            >
              <option value="">Select…</option>
              {groups.map((g) => (
                <option key={g.id} value={g.id}>
                  {g.name}
                </option>
              ))}
            </select>
          </div>
          <button
            onClick={() =>
              createMut.mutate({
                external_group: draftExternal.trim(),
                internal_group_id: draftGroupId,
              })
            }
            disabled={
              !draftExternal.trim() || !draftGroupId || createMut.isPending
            }
            className="rounded-md bg-primary px-3 py-1 text-xs font-medium text-primary-foreground disabled:opacity-50"
          >
            Add
          </button>
        </div>
      )}
      {pendingStepUp && (
        <div className="space-y-2">
          <StepUpSection
            reason="This mapping routes accounts from your identity provider into a group that makes its members superadmins. Confirm it's you to save it."
            password={stepPassword}
            onPassword={setStepPassword}
            totp={stepTotp}
            onTotp={setStepTotp}
          />
          <div className="flex justify-end gap-2">
            <button
              onClick={clearStepUp}
              className="rounded-md border px-3 py-1 text-xs"
            >
              Cancel
            </button>
            <button
              onClick={confirmStepUp}
              disabled={
                (!stepPassword && !stepTotp) ||
                createMut.isPending ||
                updateMut.isPending
              }
              className="rounded-md bg-primary px-3 py-1 text-xs font-medium text-primary-foreground disabled:opacity-50"
            >
              Confirm
            </button>
          </div>
        </div>
      )}
      {error && (
        <FormError className="text-xs text-destructive">{error}</FormError>
      )}
      <ConfirmModal
        open={pendingRisk !== null}
        title="Save this mapping anyway?"
        message={pendingRisk?.message ?? ""}
        confirmLabel="Save anyway"
        tone="destructive"
        onConfirm={() => {
          if (!pendingRisk) return;
          updateMut.mutate({
            mappingId: pendingRisk.mappingId,
            body: { ...pendingRisk.body, acknowledge_sign_in_risk: true },
          });
          setPendingRisk(null);
        }}
        onClose={() => setPendingRisk(null)}
      />
      <ConfirmModal
        open={confirmDeleteId !== null}
        title="Delete mapping"
        message="Delete this mapping?"
        confirmLabel="Delete"
        tone="destructive"
        loading={deleteMut.isPending}
        error={
          deleteMut.error
            ? formatApiError(deleteMut.error, "Delete failed")
            : null
        }
        onConfirm={() => {
          if (confirmDeleteId) deleteMut.mutate(confirmDeleteId);
        }}
        onClose={() => {
          setConfirmDeleteId(null);
          deleteMut.reset();
        }}
      />
    </div>
  );
}

// ── Main modal ────────────────────────────────────────────────────────────────

function ProviderModal({
  mode,
  initial,
  initialProvider,
  onClose,
  onSave,
  saving,
  error,
  needsStepUp,
}: {
  mode: ModalMode;
  initial: ProviderForm;
  initialProvider: AuthProvider | null;
  onClose: () => void;
  onSave: (form: ProviderForm, stepUp?: StepUp) => void;
  saving: boolean;
  error?: string;
  needsStepUp: boolean;
}) {
  const [form, setForm] = useState<ProviderForm>(initial);
  const [jsonError, setJsonError] = useState<string>("");
  const [stepPassword, setStepPassword] = useState("");
  const [stepTotp, setStepTotp] = useState("");

  function set<K extends keyof ProviderForm>(key: K, value: ProviderForm[K]) {
    setForm((prev) => ({ ...prev, [key]: value }));
  }

  // #4135 — a moved host / server / discovery URL needs the stored secret
  // entered again; the same config keys the API compares.
  // Invalid JSON while typing keeps the last valid destination, so a stray
  // brace does not read as "moved".
  const lastDestination = useRef<Record<string, unknown>>({});
  const parsedDestination = destinationOf(form.config_json, form.type);
  if (parsedDestination) lastDestination.current = parsedDestination;
  const storedTls =
    mode === "edit" && form.type === "ldap"
      ? ldapTlsOf(initial.config_json)
      : null;
  const lastTls = useRef<ReturnType<typeof ldapTlsOf>>(null);
  const parsedTls = ldapTlsOf(form.config_json);
  if (parsedTls) lastTls.current = parsedTls;
  const formTls = lastTls.current;
  const reask = useCredentialReask(
    lastDestination.current,
    mode === "edit" ? destinationOf(initial.config_json, initial.type) : null,
    (moved) =>
      setForm((prev) => ({
        ...prev,
        secrets_dirty: moved,
        clear_secrets: false,
        bind_password: "",
        oidc_client_secret: "",
        saml_sp_private_key: "",
        radius_secret: "",
        tacacs_secret: "",
      })),
    storedTls &&
      formTls && {
        stored: storedTls,
        useTls: formTls.useTls,
        verifyTls: formTls.verifyTls,
        // Removing the CA path counts as a change, like replacing it.
        caBundle:
          formTls.caPath === storedTls.caPath
            ? ""
            : formTls.caPath || "(removed)",
      },
  );
  const askSecret = reask.asks(initialProvider?.has_secrets);
  const enteredSecret = form[SECRET_FIELD[form.type].field];
  const mustEnterSecret =
    askSecret && !form.clear_secrets && !enteredSecret.trim();
  const hasStoredSecret = mode === "edit" && !!initialProvider?.has_secrets;
  const storedPlaceholder =
    hasStoredSecret && !askSecret ? "(stored — leave blank to keep)" : null;

  function setClearSecrets(clear: boolean) {
    // The box disables the field, so nothing typed there is left to send.
    setForm((prev) => ({
      ...prev,
      clear_secrets: clear,
      bind_password: "",
      oidc_client_secret: "",
      saml_sp_private_key: "",
      radius_secret: "",
      tacacs_secret: "",
    }));
    setJsonError("");
  }

  const typedSettings = useRef<Record<string, unknown>>({});

  // Add only: the type of a saved provider cannot change.
  function handleTypeChange(newType: AuthProviderType) {
    const configJson = configForType(
      form.type,
      newType,
      form.config_json,
      typedSettings.current,
    );
    const secretsIsExample = Object.values(SECRETS_EXAMPLES).includes(
      form.secrets_json,
    );
    setForm((prev) => ({
      ...prev,
      type: newType,
      config_json: configJson,
      secrets_json: secretsIsExample
        ? SECRETS_EXAMPLES[newType]
        : prev.secrets_json,
      bind_password: newType === "ldap" ? prev.bind_password : "",
      oidc_client_secret: newType === "oidc" ? prev.oidc_client_secret : "",
      saml_sp_private_key: newType === "saml" ? prev.saml_sp_private_key : "",
      radius_secret: newType === "radius" ? prev.radius_secret : "",
      tacacs_secret: newType === "tacacs" ? prev.tacacs_secret : "",
    }));
  }

  // A new provider that is off, or a redirect one, is handed no password, so a
  // prompt the server raised before that no longer applies.
  const askStepUp =
    needsStepUp &&
    !(
      mode === "create" &&
      (!form.is_enabled || form.type === "oidc" || form.type === "saml")
    );

  function handleSubmit() {
    if (mustEnterSecret) {
      setJsonError(`Secrets: ${reask.hint}`);
      return;
    }
    try {
      JSON.parse(form.config_json || "{}");
    } catch {
      setJsonError("Connection config is not valid JSON.");
      return;
    }
    // A mapping typed and not added would be dropped (#6919).
    const unfinished = incompleteBoxMessage();
    if (unfinished) {
      setJsonError(unfinished);
      return;
    }
    setJsonError("");
    onSave(form, askStepUp ? stepUpBody(stepPassword, stepTotp) : undefined);
  }

  const typeHint = null;

  const { dialogProps, titleProps } = useModalDialog(onClose);

  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center">
      <div className="absolute inset-0 bg-black/50" onClick={onClose} />
      <div
        {...dialogProps}
        className="relative z-10 max-h-[90vh] w-full max-w-3xl overflow-y-auto rounded-xl border bg-card shadow-2xl focus:outline-none"
      >
        <div className="flex items-center justify-between border-b px-5 py-4">
          <h2 {...titleProps} className="font-semibold">
            {mode === "create" ? "New Auth Provider" : "Edit Auth Provider"}
          </h2>
          <button
            onClick={onClose}
            aria-label="Close dialog"
            className="rounded-md p-1 text-muted-foreground hover:bg-accent"
          >
            <X className="h-4 w-4" />
          </button>
        </div>

        <div className="space-y-4 p-5">
          {/* Basics */}
          <div className="grid grid-cols-2 gap-3">
            <div>
              <label
                htmlFor="auth-providers-name"
                className="block text-xs font-medium text-muted-foreground"
              >
                Name
              </label>
              <input
                id="auth-providers-name"
                value={form.name}
                onChange={(e) => set("name", e.target.value)}
                placeholder="Corporate AD"
                className="mt-1 w-full rounded-md border bg-background px-3 py-1.5 text-sm"
              />
            </div>
            <div>
              <label
                htmlFor="auth-providers-type"
                className="block text-xs font-medium text-muted-foreground"
              >
                Type
              </label>
              <select
                id="auth-providers-type"
                value={form.type}
                onChange={(e) =>
                  handleTypeChange(e.target.value as AuthProviderType)
                }
                disabled={mode === "edit"}
                className="mt-1 w-full rounded-md border bg-background px-3 py-1.5 text-sm disabled:opacity-60"
              >
                <option value="ldap">{TYPE_LABELS.ldap}</option>
                <option value="oidc">{TYPE_LABELS.oidc}</option>
                <option value="saml">{TYPE_LABELS.saml}</option>
                <option value="radius">{TYPE_LABELS.radius}</option>
                <option value="tacacs">{TYPE_LABELS.tacacs}</option>
              </select>
            </div>
          </div>

          <div className="grid grid-cols-2 gap-3">
            <div>
              <label
                htmlFor="auth-providers-priority"
                className="block text-xs font-medium text-muted-foreground"
              >
                Priority
              </label>
              <input
                id="auth-providers-priority"
                type="number"
                value={form.priority}
                onChange={(e) => set("priority", Number(e.target.value))}
                className="mt-1 w-full rounded-md border bg-background px-3 py-1.5 text-sm"
              />
              <p className="mt-1 text-xs text-muted-foreground">
                Lower = tried first. Local auth always runs first.
              </p>
            </div>
            <div className="flex flex-col justify-end gap-2">
              <label className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={form.is_enabled}
                  onChange={(e) => set("is_enabled", e.target.checked)}
                />
                Enabled
              </label>
              <label className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={form.auto_create_users}
                  onChange={(e) => set("auto_create_users", e.target.checked)}
                />
                Auto-create users on first login
              </label>
              <label className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={form.auto_update_users}
                  onChange={(e) => set("auto_update_users", e.target.checked)}
                />
                Auto-update email / display name on login
              </label>
            </div>
          </div>

          {/* Connection */}
          <div className="border-t pt-4">
            <h3 className="mb-3 text-sm font-semibold">Connection</h3>
            {form.type === "ldap" ? (
              <LdapConfigFields form={form} setForm={setForm} />
            ) : form.type === "oidc" ? (
              <OidcConfigFields form={form} setForm={setForm} />
            ) : form.type === "saml" ? (
              <SamlConfigFields
                form={form}
                setForm={setForm}
                providerId={initialProvider?.id ?? null}
                storedConfig={initialProvider?.config ?? null}
              />
            ) : form.type === "radius" ? (
              <RadiusConfigFields form={form} setForm={setForm} />
            ) : (
              <TacacsConfigFields form={form} setForm={setForm} />
            )}
            {typeHint && (
              <p className="mt-1 text-xs text-muted-foreground">{typeHint}</p>
            )}
          </div>

          {/* Secrets */}
          <div className="border-t pt-4">
            <div className="mb-2 flex items-center justify-between">
              <label className="flex items-center gap-1 text-sm font-semibold">
                <KeyRound className="h-3 w-3" />
                Secrets
                <span className="ml-2 text-xs font-normal text-muted-foreground">
                  encrypted at rest
                </span>
              </label>
              {mode === "edit" &&
                initialProvider?.has_secrets &&
                !form.secrets_dirty &&
                !form.clear_secrets &&
                !askSecret && (
                  <button
                    onClick={() => set("secrets_dirty", true)}
                    className="text-xs text-primary hover:underline"
                  >
                    Replace stored secrets
                  </button>
                )}
            </div>

            {askSecret && !form.clear_secrets && (
              <p className="mb-2 text-xs text-muted-foreground">
                {reask.hint} Or clear the stored secret below.
              </p>
            )}
            {mode === "edit" &&
            initialProvider?.has_secrets &&
            !form.secrets_dirty &&
            !askSecret ? (
              !form.clear_secrets && (
                <div className="rounded-md border bg-muted px-3 py-2 text-xs text-muted-foreground">
                  <ShieldCheck className="mr-1 inline h-3 w-3" /> Secrets are
                  stored. They are kept unless you replace or clear them.
                </div>
              )
            ) : form.type === "ldap" ? (
              <div>
                <label
                  htmlFor="auth-providers-service-bind-password"
                  className="block text-xs text-muted-foreground"
                >
                  Service bind password
                </label>
                <input
                  id="auth-providers-service-bind-password"
                  autoComplete="new-password"
                  type="password"
                  value={form.bind_password}
                  required={askSecret}
                  onChange={(e) => {
                    set("bind_password", e.target.value);
                    set("secrets_dirty", true);
                  }}
                  disabled={form.clear_secrets}
                  placeholder={storedPlaceholder ?? "••••••••"}
                  className="mt-1 w-full rounded-md border bg-background px-3 py-1.5 text-sm"
                />
              </div>
            ) : form.type === "oidc" ? (
              <div>
                <label
                  htmlFor="auth-providers-client-secret"
                  className="block text-xs text-muted-foreground"
                >
                  Client secret
                </label>
                <input
                  id="auth-providers-client-secret"
                  autoComplete="new-password"
                  type="password"
                  value={form.oidc_client_secret}
                  required={askSecret}
                  onChange={(e) => {
                    set("oidc_client_secret", e.target.value);
                    set("secrets_dirty", true);
                  }}
                  disabled={form.clear_secrets}
                  placeholder={storedPlaceholder ?? "••••••••"}
                  className="mt-1 w-full rounded-md border bg-background px-3 py-1.5 text-sm"
                />
              </div>
            ) : form.type === "saml" ? (
              <div>
                <label
                  htmlFor="auth-providers-sp-private-key-pem-optional-on"
                  className="block text-xs text-muted-foreground"
                >
                  SP private key (PEM, optional — the key of the SP certificate,
                  to decrypt encrypted assertions)
                </label>
                <textarea
                  id="auth-providers-sp-private-key-pem-optional-on"
                  value={form.saml_sp_private_key}
                  required={askSecret}
                  onChange={(e) => {
                    set("saml_sp_private_key", e.target.value);
                    set("secrets_dirty", true);
                  }}
                  rows={4}
                  disabled={form.clear_secrets}
                  placeholder={
                    storedPlaceholder ??
                    "-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----"
                  }
                  className="mt-1 w-full rounded-md border bg-background px-3 py-2 font-mono text-xs"
                />
              </div>
            ) : form.type === "radius" ? (
              <div>
                <label
                  htmlFor="auth-providers-radius-shared-secret"
                  className="block text-xs text-muted-foreground"
                >
                  RADIUS shared secret
                </label>
                <input
                  id="auth-providers-radius-shared-secret"
                  autoComplete="new-password"
                  type="password"
                  value={form.radius_secret}
                  required={askSecret}
                  onChange={(e) => {
                    set("radius_secret", e.target.value);
                    set("secrets_dirty", true);
                  }}
                  disabled={form.clear_secrets}
                  placeholder={storedPlaceholder ?? "••••••••"}
                  className="mt-1 w-full rounded-md border bg-background px-3 py-1.5 text-sm"
                />
              </div>
            ) : (
              <div>
                <label
                  htmlFor="auth-providers-tacacs-shared-secret"
                  className="block text-xs text-muted-foreground"
                >
                  TACACS+ shared secret
                </label>
                <input
                  id="auth-providers-tacacs-shared-secret"
                  autoComplete="new-password"
                  type="password"
                  value={form.tacacs_secret}
                  required={askSecret}
                  onChange={(e) => {
                    set("tacacs_secret", e.target.value);
                    set("secrets_dirty", true);
                  }}
                  disabled={form.clear_secrets}
                  placeholder={storedPlaceholder ?? "••••••••"}
                  className="mt-1 w-full rounded-md border bg-background px-3 py-1.5 text-sm"
                />
              </div>
            )}
            {hasStoredSecret && (
              <label className="mt-2 flex items-center gap-2 text-xs text-muted-foreground">
                <input
                  type="checkbox"
                  checked={form.clear_secrets}
                  onChange={(e) => setClearSecrets(e.target.checked)}
                />
                Clear stored secret
              </label>
            )}
            {form.clear_secrets && (
              <p role="alert" className="mt-1 text-xs text-destructive">
                Saving removes the stored {SECRET_FIELD[form.type].label}.
                Sign-in and connection tests that need it will fail until you
                enter a new one.
              </p>
            )}
          </div>

          {/* Test connection — all provider types, both create and edit, and
              always about the form as it is now. "Clear stored secret" tests
              without one, as saving would leave it. */}
          <div className="border-t pt-4">
            <TestConnectionPanel
              providerType={form.type}
              payload={{
                ...buildDryRunPayload(form),
                ...(mode === "edit" && initialProvider
                  ? {
                      provider_id: initialProvider.id,
                      clear_secrets: form.clear_secrets,
                    }
                  : {}),
              }}
              configError={
                isJson(form.config_json)
                  ? undefined
                  : "Connection config is not valid JSON."
              }
            />
          </div>

          {/* Group mappings — edit mode only */}
          {mode === "edit" && initialProvider && (
            <div className="border-t pt-4">
              <MappingsSection providerId={initialProvider.id} />
            </div>
          )}

          {askStepUp && (
            <StepUpSection
              reason={stepUpReason(form.type)}
              password={stepPassword}
              onPassword={setStepPassword}
              totp={stepTotp}
              onTotp={setStepTotp}
            />
          )}

          {(jsonError || error) && (
            <FormError className="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive">
              {jsonError || error}
            </FormError>
          )}
        </div>

        <div className="flex justify-end gap-2 border-t px-5 py-3">
          <button
            onClick={onClose}
            className="rounded-md border px-4 py-2 text-sm hover:bg-accent"
          >
            Cancel
          </button>
          <button
            onClick={handleSubmit}
            disabled={
              saving ||
              !form.name.trim() ||
              mustEnterSecret ||
              (askStepUp && !stepPassword && !stepTotp)
            }
            className="rounded-md bg-primary px-4 py-2 text-sm font-medium text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            {saving
              ? "Saving…"
              : form.clear_secrets
                ? "Save and clear secret"
                : "Save"}
          </button>
        </div>
      </div>
    </div>
  );
}

export function AuthProvidersPage() {
  const qc = useQueryClient();
  const { data: me } = useQuery({
    queryKey: ["me"],
    queryFn: authApi.me,
    staleTime: 60_000,
  });
  const isSuperadmin = me?.is_superadmin ?? false;

  const {
    data: providers = [],
    isLoading,
    error: providersError,
  } = useQuery({
    queryKey: ["auth-providers"],
    queryFn: authProvidersApi.list,
  });

  const [modalMode, setModalMode] = useState<ModalMode | null>(null);
  const [editing, setEditing] = useState<AuthProvider | null>(null);
  const [initialForm, setInitialForm] = useState<ProviderForm>(emptyForm());
  const [mutateError, setMutateError] = useState<string>("");
  // Shown once the server says the edit changes who can be a superadmin.
  const [needsStepUp, setNeedsStepUp] = useState(false);
  const [confirmDelete, setConfirmDelete] = useState<AuthProvider | null>(null);

  const createMut = useMutation({
    mutationFn: authProvidersApi.create,
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["auth-providers"] });
      setModalMode(null);
      setEditing(null);
      setMutateError("");
    },
    onError: (err: Error & { response?: { data?: { detail?: string } } }) => {
      if (isStepUpRequired(err)) {
        setNeedsStepUp(true);
        setMutateError("");
        return;
      }
      setMutateError(formatApiError(err));
    },
  });
  const [riskyUpdate, setRiskyUpdate] = useState<{
    message: string;
    id: string;
    body: AuthProviderUpdate;
  } | null>(null);
  // The edit the operator chose to save anyway. Saving the same edit again
  // (with the step-up the server asked for next) does not ask twice; a
  // changed one does.
  const [acceptedRisk, setAcceptedRisk] = useState<string | null>(null);
  const updateMut = useMutation({
    mutationFn: ({
      id,
      body,
    }: {
      id: string;
      body: Parameters<typeof authProvidersApi.update>[1];
    }) => authProvidersApi.update(id, body),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["auth-providers"] });
      setModalMode(null);
      setEditing(null);
      setMutateError("");
    },
    onError: (
      err: Error & { response?: { data?: { detail?: string } } },
      vars,
    ) => {
      const message = signInRiskMessage(err);
      if (message) {
        setRiskyUpdate({ message, ...vars });
        setMutateError("");
        return;
      }
      if (isStepUpRequired(err)) {
        setNeedsStepUp(true);
        setMutateError("");
        return;
      }
      setMutateError(formatApiError(err));
    },
  });
  const [revokeTokensOnDelete, setRevokeTokensOnDelete] = useState(false);
  const deleteMut = useMutation({
    mutationFn: (id: string) =>
      authProvidersApi.delete(id, revokeTokensOnDelete),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["auth-providers"] });
      qc.invalidateQueries({ queryKey: ["users"] });
      setConfirmDelete(null);
      setRevokeTokensOnDelete(false);
    },
  });

  function initialFormFromProvider(p: AuthProvider): ProviderForm {
    const storedConfig = p.config ?? {};
    const scaffoldConfig =
      p.type === "ldap"
        ? JSON.stringify(LDAP_DEFAULTS, null, 2)
        : p.type === "oidc"
          ? JSON.stringify(OIDC_DEFAULTS, null, 2)
          : p.type === "saml"
            ? JSON.stringify(SAML_DEFAULTS, null, 2)
            : p.type === "radius"
              ? JSON.stringify(RADIUS_DEFAULTS, null, 2)
              : JSON.stringify(TACACS_DEFAULTS, null, 2);
    const configJson =
      Object.keys(storedConfig).length > 0
        ? JSON.stringify(storedConfig, null, 2)
        : scaffoldConfig;
    return {
      name: p.name,
      type: p.type,
      is_enabled: p.is_enabled,
      priority: p.priority,
      auto_create_users: p.auto_create_users,
      auto_update_users: p.auto_update_users,
      config_json: configJson,
      secrets_json: SECRETS_EXAMPLES[p.type],
      secrets_dirty: false,
      clear_secrets: false,
      bind_password: "",
      oidc_client_secret: "",
      saml_sp_private_key: "",
      radius_secret: "",
      tacacs_secret: "",
    };
  }

  function openCreate() {
    setEditing(null);
    setInitialForm(emptyForm());
    setMutateError("");
    setNeedsStepUp(false);
    setModalMode("create");
  }

  // Edit reads the provider when it opens (#4236): the list's copy can be
  // 30 s old and the form is seeded once. A failed read opens nothing, since
  // seeding from the cached row would bring the stale values back.
  async function openEdit(listed: AuthProvider) {
    setMutateError("");
    let p: AuthProvider | undefined;
    try {
      p = await refetchRow<AuthProvider>(qc, [["auth-providers"]], listed.id);
    } catch (e) {
      setMutateError(formatApiError(e, "Couldn't read the current values"));
      return;
    }
    if (!p) {
      setMutateError("That provider was not found; it may have been deleted.");
      return;
    }
    setEditing(p);
    setNeedsStepUp(false);
    setAcceptedRisk(null);
    setInitialForm(initialFormFromProvider(p));
    setModalMode("edit");
  }

  function handleSave(form: ProviderForm, stepUp?: StepUp) {
    const config = JSON.parse(form.config_json || "{}");
    // A blank field leaves `secrets` out, which keeps the stored one; only the
    // "Clear stored secret" box sends the empty dict that removes it (#6083).
    const { field, key } = SECRET_FIELD[form.type];
    let secrets: Record<string, unknown> | undefined;
    if (form.clear_secrets) secrets = {};
    else if (form[field].trim()) secrets = { [key]: form[field] };

    if (modalMode === "create") {
      createMut.mutate({
        name: form.name.trim(),
        type: form.type,
        is_enabled: form.is_enabled,
        priority: form.priority,
        auto_create_users: form.auto_create_users,
        auto_update_users: form.auto_update_users,
        config,
        secrets: secrets ?? null,
        ...stepUp,
      });
    } else if (editing) {
      // Send only what the operator changed against what the dialog read
      // when it opened (#4236); a field another client set since is not put
      // back. The config is replaced whole, so it goes only when edited.
      const body: AuthProviderUpdate = changedFields(
        {
          name: editing.name,
          is_enabled: editing.is_enabled,
          priority: editing.priority,
          auto_create_users: editing.auto_create_users,
          auto_update_users: editing.auto_update_users,
        },
        {
          name: form.name.trim(),
          is_enabled: form.is_enabled,
          priority: form.priority,
          auto_create_users: form.auto_create_users,
          auto_update_users: form.auto_update_users,
        },
      );
      if (
        JSON.stringify(config) !==
        JSON.stringify(JSON.parse(initialForm.config_json || "{}"))
      )
        body.config = config;
      if (secrets !== undefined) body.secrets = secrets;
      if (Object.keys(body).length === 0) {
        setModalMode(null);
        setEditing(null);
        return;
      }
      updateMut.mutate({
        id: editing.id,
        body: {
          ...body,
          ...stepUp,
          ...(acceptedRisk === riskKey(body) && {
            acknowledge_sign_in_risk: true,
          }),
        },
      });
    }
  }

  function handleDelete(p: AuthProvider) {
    setConfirmDelete(p);
  }

  if (!isSuperadmin) {
    return (
      <div className="p-8 text-sm text-muted-foreground">
        Superadmin required.
      </div>
    );
  }

  return (
    <div className="space-y-4 p-6">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0 flex-1">
          <h1 className="text-2xl font-semibold">Auth Providers</h1>
          <p className="text-sm text-muted-foreground">
            Configure external authentication (LDAP / OIDC / SAML / RADIUS /
            TACACS+). Local authentication is always tried first; providers
            below are tried in priority order only after local auth fails.
          </p>
        </div>
        <button
          onClick={openCreate}
          className="flex shrink-0 items-center gap-2 rounded-md bg-primary px-3 py-2 text-sm font-medium text-primary-foreground hover:bg-primary/90"
        >
          <Plus className="h-4 w-4" />
          Add Provider
        </button>
      </div>

      <div className="rounded-lg border bg-card">
        {isLoading ? (
          <div className="p-6 text-sm text-muted-foreground">Loading…</div>
        ) : providers.length === 0 ? (
          <div className="p-8 text-center text-sm text-muted-foreground">
            <ListEmpty error={providersError} what="the auth providers">
              No providers configured. Click <strong>Add Provider</strong> to
              configure LDAP, OIDC, SAML, RADIUS, or TACACS+.
            </ListEmpty>
          </div>
        ) : (
          <table className="w-full text-sm">
            <thead className="bg-muted/40 text-xs uppercase tracking-wider text-muted-foreground">
              <tr>
                <th className="px-4 py-2 text-left font-medium">Name</th>
                <th className="px-4 py-2 text-left font-medium">Type</th>
                <th className="px-4 py-2 text-left font-medium">Enabled</th>
                <th className="px-4 py-2 text-left font-medium">Priority</th>
                <th className="px-4 py-2 text-left font-medium">Mappings</th>
                <th className="px-4 py-2 text-left font-medium">Secrets</th>
                <th className="w-24 px-4 py-2"></th>
              </tr>
            </thead>
            <tbody className="divide-y">
              {providers.map((p) => (
                <tr key={p.id}>
                  <td className="px-4 py-2 font-medium">{p.name}</td>
                  <td className="px-4 py-2">
                    <span
                      className={cn(
                        "rounded-md px-2 py-0.5 text-xs font-medium",
                        TYPE_BADGE[p.type],
                      )}
                    >
                      {TYPE_LABELS[p.type]}
                    </span>
                  </td>
                  <td className="px-4 py-2">
                    {p.is_enabled ? (
                      <span className="rounded-md bg-emerald-500/15 px-2 py-0.5 text-xs font-medium text-emerald-700 dark:text-emerald-400">
                        enabled
                      </span>
                    ) : (
                      <span className="rounded-md bg-muted px-2 py-0.5 text-xs font-medium text-muted-foreground">
                        disabled
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-2 text-muted-foreground">
                    {p.priority}
                  </td>
                  <td className="px-4 py-2 text-muted-foreground">
                    {p.mapping_count}
                  </td>
                  <td className="px-4 py-2">
                    {p.has_secrets ? (
                      <span className="text-xs text-muted-foreground">
                        stored
                      </span>
                    ) : (
                      <span className="text-xs text-amber-600">none</span>
                    )}
                  </td>
                  <td className="px-4 py-2">
                    <div className="flex justify-end gap-1">
                      <button
                        onClick={() => openEdit(p)}
                        className="rounded-md p-1.5 text-muted-foreground hover:bg-accent"
                        title="Edit"
                      >
                        <Pencil className="h-4 w-4" />
                      </button>
                      <button
                        onClick={() => handleDelete(p)}
                        className="rounded-md p-1.5 text-muted-foreground hover:bg-accent hover:text-destructive"
                        title="Delete"
                      >
                        <Trash2 className="h-4 w-4" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {modalMode && (
        <ProviderModal
          key={editing?.id ?? "new"}
          mode={modalMode}
          initial={initialForm}
          initialProvider={editing}
          onClose={() => {
            setModalMode(null);
            setMutateError("");
          }}
          onSave={handleSave}
          saving={createMut.isPending || updateMut.isPending}
          error={mutateError}
          needsStepUp={needsStepUp}
        />
      )}
      {mutateError && !modalMode && (
        <FormError className="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive">
          {mutateError}
        </FormError>
      )}
      <ConfirmModal
        open={riskyUpdate !== null}
        title="Save this provider anyway?"
        message={riskyUpdate?.message ?? ""}
        confirmLabel="Save anyway"
        tone="destructive"
        onConfirm={() => {
          if (!riskyUpdate) return;
          setAcceptedRisk(riskKey(riskyUpdate.body));
          updateMut.mutate({
            id: riskyUpdate.id,
            body: { ...riskyUpdate.body, acknowledge_sign_in_risk: true },
          });
          setRiskyUpdate(null);
        }}
        onClose={() => setRiskyUpdate(null)}
      />
      <ConfirmModal
        open={confirmDelete !== null}
        title="Delete auth provider"
        message={
          <div className="space-y-3">
            <p>
              {`Delete auth provider "${confirmDelete?.name ?? ""}"? Mappings will be deleted too; already-provisioned users remain.`}
            </p>
            <p>
              It ends the sessions of the accounts that sign in through it;
              their API tokens keep working unless you revoke them
              {confirmDelete?.api_token_count != null
                ? ` (${confirmDelete.api_token_count} active).`
                : "."}
            </p>
            <label className="flex items-start gap-2 text-sm">
              <input
                type="checkbox"
                className="mt-0.5"
                checked={revokeTokensOnDelete}
                onChange={(e) => setRevokeTokensOnDelete(e.target.checked)}
              />
              <span>Also revoke these accounts' API tokens</span>
            </label>
          </div>
        }
        confirmLabel="Delete"
        tone="destructive"
        loading={deleteMut.isPending}
        error={
          deleteMut.error
            ? formatApiError(deleteMut.error, "Delete failed")
            : null
        }
        onConfirm={() => {
          if (confirmDelete) deleteMut.mutate(confirmDelete.id);
        }}
        onClose={() => {
          setConfirmDelete(null);
          setRevokeTokensOnDelete(false);
          deleteMut.reset();
        }}
      />
    </div>
  );
}
