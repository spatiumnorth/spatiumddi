import { handOffFocusOnRemove } from "@/components/ui/focus-return";
import { pluralize } from "@/lib/count-noun";
import { useState } from "react";
import { useCredentialReask } from "@/hooks/useCredentialReask";
import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import {
  CheckCircle2,
  Loader2,
  Pencil,
  PlugZap,
  Plus,
  RefreshCw,
  Sparkles,
  Trash2,
  XCircle,
} from "lucide-react";
import {
  aiApi,
  AI_PROVIDER_KIND_AVAILABLE,
  AI_PROVIDER_KIND_LABELS,
  AI_PROVIDER_KIND_SHORT,
  type AIProvider,
  type AIProviderCreate,
  type AIProviderKind,
  type AIProviderUpdate,
  type AITestConnectionResult,
  formatApiError,
} from "@/lib/api";
import { ConfirmModal } from "@/components/ui/confirm-modal";
import { useConfirmAction } from "@/components/ui/use-confirm-action";
import { Modal, ModalTabs } from "@/components/ui/modal";
import { ListEmpty } from "@/components/ui/list-read-error";
import {
  NEEDS_SUPERADMIN,
  permissionGate,
  usePermissions,
} from "@/hooks/usePermissions";
import { FormError } from "@/components/ui/form-error";
import { changedFields, refetchRow } from "@/hooks/useFreshRow";
import { sameSettings } from "@/lib/testResult";

const inputCls =
  "w-full rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-ring";

interface ProviderForm {
  name: string;
  kind: AIProviderKind;
  base_url: string;
  // null = nothing typed: no key on create, keep the stored one on update;
  // "" = explicitly clear (update only, the field is greyed out then); any
  // other value = set / replace.
  api_key: string | null;
  // Whether the stored provider has a key (always false on create).
  has_api_key: boolean;
  default_model: string;
  is_enabled: boolean;
  priority: string;
  optionsJson: string;
  // null on edit = leave override unchanged. "" = clear (revert to
  // baked-in default). Non-empty = use as override.
  system_prompt_override: string | null;
  // null sentinel = "all enabled" (default). Set = exactly these tools.
  enabled_tools: string[] | null;
  // The operator's statement that this endpoint runs on their own
  // infrastructure. Copilot Watch uses only such providers by default.
  is_on_prem: boolean;
}

const EMPTY: ProviderForm = {
  name: "",
  kind: "openai_compat",
  base_url: "http://host.docker.internal:11434/v1",
  api_key: null,
  has_api_key: false,
  default_model: "",
  is_enabled: true,
  priority: "100",
  optionsJson: "{}",
  system_prompt_override: "",
  // Default = all tools enabled (null sentinel = "no allowlist").
  enabled_tools: null,
  // Never assumed: the default URL is local, but only the operator knows.
  is_on_prem: false,
};

function formFromProvider(p: AIProvider): ProviderForm {
  return {
    name: p.name,
    kind: p.kind,
    base_url: p.base_url,
    // Edit modal starts with api_key=null so an unchanged save leaves
    // the stored ciphertext alone. Operator can paste a new value
    // (replaces) or tick "Remove the stored key" (sets to "").
    api_key: null,
    has_api_key: p.has_api_key,
    default_model: p.default_model,
    is_enabled: p.is_enabled,
    priority: String(p.priority),
    optionsJson: JSON.stringify(p.options ?? {}, null, 2),
    // Pre-fill with whatever is stored — empty string when no
    // override is set so the textarea starts blank rather than
    // "null". The save path collapses an empty string back to
    // "no override" on the wire.
    system_prompt_override: p.system_prompt_override ?? "",
    enabled_tools: p.enabled_tools,
    is_on_prem: p.is_on_prem,
  };
}

function toCreatePayload(form: ProviderForm): AIProviderCreate {
  let options: Record<string, unknown> = {};
  try {
    options = JSON.parse(form.optionsJson || "{}");
  } catch {
    throw new Error("Options must be valid JSON.");
  }
  const priority = parseInt(form.priority, 10);
  if (!Number.isFinite(priority)) throw new Error("Priority must be a number.");
  return {
    name: form.name.trim(),
    kind: form.kind,
    base_url: form.base_url.trim(),
    api_key: form.api_key && form.api_key.length > 0 ? form.api_key : null,
    default_model: form.default_model.trim(),
    is_enabled: form.is_enabled,
    priority,
    options,
    // Empty / whitespace-only → omit so the backend stores NULL
    // (= use baked-in default). Otherwise persist verbatim.
    system_prompt_override:
      form.system_prompt_override && form.system_prompt_override.trim()
        ? form.system_prompt_override
        : null,
    enabled_tools: form.enabled_tools,
    is_on_prem: form.kind === "openai_compat" && form.is_on_prem,
  };
}

function fullUpdatePayload(form: ProviderForm): AIProviderUpdate {
  let options: Record<string, unknown> = {};
  try {
    options = JSON.parse(form.optionsJson || "{}");
  } catch {
    throw new Error("Options must be valid JSON.");
  }
  const priority = parseInt(form.priority, 10);
  if (!Number.isFinite(priority)) throw new Error("Priority must be a number.");
  // null on api_key means "do not touch" — only send when operator
  // either typed a new value or explicitly cleared.
  const update: AIProviderUpdate = {
    name: form.name.trim(),
    base_url: form.base_url.trim(),
    default_model: form.default_model.trim(),
    is_enabled: form.is_enabled,
    priority,
    options,
  };
  if (form.api_key !== null) {
    update.api_key = form.api_key;
  }
  // ``null`` here is the sentinel for "leave override unchanged".
  // We never send null on the wire — but the dirty-tracking flag on
  // the form initialises to the stored override (or "" when unset),
  // so any save will carry the operator's intent. Empty string =
  // explicit clear (revert to default).
  update.system_prompt_override = form.system_prompt_override ?? "";
  // ``enabled_tools`` carries explicit null on the wire to clear the
  // allowlist (revert to "all enabled"). Pydantic's exclude_unset
  // distinguishes that from absent on the backend.
  update.enabled_tools = form.enabled_tools;
  update.is_on_prem = form.kind === "openai_compat" && form.is_on_prem;
  return update;
}

// Only what the operator changed against what the dialog read when it opened
// (#4236), so a field another client set since is not put back. An empty
// result means the Save has nothing to send.
function toUpdatePayload(
  form: ProviderForm,
  initial: ProviderForm,
): AIProviderUpdate {
  const { api_key: apiKey, ...full } = fullUpdatePayload(form);
  const { api_key: _unused, ...base } = fullUpdatePayload(initial);
  void _unused;
  const update: AIProviderUpdate = changedFields(base, full);
  // null on api_key means "do not touch".
  if (apiKey !== undefined) update.api_key = apiKey;
  return update;
}

function ProviderEditor({
  initial,
  mode,
  onClose,
  onSave,
  saving,
  error,
  testResult: lastTestResult,
  testedForm,
  testing,
  onTest,
}: {
  initial: ProviderForm;
  mode: "create" | "edit";
  onClose: () => void;
  onSave: (form: ProviderForm) => void;
  saving: boolean;
  error?: string;
  testResult?: AITestConnectionResult | null;
  testedForm?: ProviderForm;
  testing: boolean;
  onTest: (form: ProviderForm) => void;
}) {
  const [form, setForm] = useState<ProviderForm>(initial);
  const [tab, setTab] = useState<"connection" | "system_prompt">("connection");
  const { data: defaultPrompt = "", isLoading: defaultPromptLoading } =
    useQuery({
      queryKey: ["ai-default-system-prompt"],
      queryFn: aiApi.getDefaultSystemPrompt,
      // Static text — never changes within a session.
      staleTime: Infinity,
    });

  function set<K extends keyof ProviderForm>(key: K, v: ProviderForm[K]) {
    setForm((p) => ({ ...p, [key]: v }));
  }

  // The answer stands only while the form holds what was tested (#6390). The
  // probe lists models, so the chosen default model is not part of it.
  const probed = (f: ProviderForm) => [
    f.kind,
    f.base_url,
    f.api_key,
    f.optionsJson,
  ];
  const testResult =
    testedForm && sameSettings(probed(form), probed(testedForm))
      ? lastTestResult
      : null;

  // #4135 — a moved base URL needs the stored key typed again (or removed).
  const reask = useCredentialReask(
    { base_url: form.base_url.trim() },
    mode === "edit" ? { base_url: initial.base_url.trim() } : null,
    () => set("api_key", null),
  );
  const mustEnterKey =
    mode === "edit" && reask.asks(initial.has_api_key) && form.api_key === null;

  return (
    <Modal
      title={mode === "create" ? "New AI Provider" : `Edit — ${initial.name}`}
      onClose={onClose}
      wide
    >
      <div className="space-y-4">
        {error && (
          <FormError className="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-destructive">
            {error}
          </FormError>
        )}

        <ModalTabs
          tabs={[
            { key: "connection", label: "Connection" },
            { key: "system_prompt", label: "System prompt" },
          ]}
          active={tab}
          onChange={setTab}
        />

        {tab === "connection" && (
          <div className="grid grid-cols-2 gap-4">
            <div>
              <label
                htmlFor="aiproviders-name"
                className="mb-1 block text-xs font-medium text-muted-foreground"
              >
                Name
              </label>
              <input
                id="aiproviders-name"
                value={form.name}
                onChange={(e) => set("name", e.target.value)}
                placeholder="e.g. local-ollama"
                className={inputCls}
              />
            </div>
            <div>
              <label
                htmlFor="aiproviders-kind"
                className="mb-1 block text-xs font-medium text-muted-foreground"
              >
                Kind
              </label>
              <select
                id="aiproviders-kind"
                value={form.kind}
                onChange={(e) => set("kind", e.target.value as AIProviderKind)}
                disabled={mode === "edit"}
                className={`${inputCls} disabled:opacity-60`}
              >
                {AI_PROVIDER_KIND_AVAILABLE.map((k) => (
                  <option key={k} value={k}>
                    {AI_PROVIDER_KIND_LABELS[k]}
                  </option>
                ))}
              </select>
              {mode === "edit" && (
                <p className="mt-1 text-xs text-muted-foreground">
                  Cannot change after creation.
                </p>
              )}
            </div>
            <div className="col-span-2">
              <label
                htmlFor="aiproviders-base-url"
                className="mb-1 block text-xs font-medium text-muted-foreground"
              >
                Base URL
              </label>
              <input
                id="aiproviders-base-url"
                value={form.base_url}
                onChange={(e) => {
                  set("base_url", e.target.value);
                  // The on-prem mark is a statement about one endpoint.
                  // Pointing the provider somewhere else clears it, so it
                  // has to be stated again for the new place.
                  if (form.is_on_prem) set("is_on_prem", false);
                }}
                placeholder="http://host.docker.internal:11434/v1"
                className={`${inputCls} font-mono text-xs`}
              />
              <p className="mt-1 text-xs text-muted-foreground">
                For Ollama:{" "}
                <code className="font-mono">
                  http://host.docker.internal:11434/v1
                </code>{" "}
                (note the <code>/v1</code> suffix). For OpenAI: leave empty or
                use <code>https://api.openai.com/v1</code>.
                <br />
                <span className="font-medium">
                  Recommended local model:
                </span>{" "}
                <code className="font-mono">qwen3.5:latest</code> — best
                tool-calling on the small open-weight class. Set
                <code className="font-mono">
                  {" "}
                  OLLAMA_CONTEXT_LENGTH=32768
                </code>{" "}
                on the Ollama server (default 2048 silently truncates the tool
                list).
              </p>
            </div>
            <div className="col-span-2">
              <label
                htmlFor="aiproviders-api-key"
                className="mb-1 block text-xs font-medium text-muted-foreground"
              >
                API key{" "}
                <span className="text-muted-foreground/60">
                  {mode === "edit"
                    ? initial.has_api_key
                      ? reask.reask
                        ? `(required — ${reask.hint.toLowerCase()} Or remove it.)`
                        : "(a key is stored — leave blank to keep it)"
                      : "(no key stored)"
                    : "(optional)"}
                </span>
              </label>
              <input
                id="aiproviders-api-key"
                autoComplete="new-password"
                type="password"
                value={form.api_key ?? ""}
                // Blank = leave the stored key alone; removing it is the
                // explicit checkbox below, which sends api_key "" (#2622).
                onChange={(e) =>
                  set("api_key", e.target.value === "" ? null : e.target.value)
                }
                disabled={form.api_key === ""}
                required={mustEnterKey}
                placeholder={
                  mode === "edit"
                    ? initial.has_api_key
                      ? reask.reask
                        ? reask.placeholder
                        : "Type to replace the stored key"
                      : "Type to set a key"
                    : "Optional — local providers (Ollama, LM Studio) don't need one"
                }
                className={`${inputCls} font-mono text-xs`}
              />
              {mode === "edit" && initial.has_api_key && (
                <label className="mt-1.5 flex items-center gap-2 text-xs text-muted-foreground">
                  <input
                    type="checkbox"
                    checked={form.api_key === ""}
                    onChange={(e) =>
                      set("api_key", e.target.checked ? "" : null)
                    }
                  />
                  Remove the stored key
                </label>
              )}
            </div>
            <div>
              <label
                htmlFor="aiproviders-default-model"
                className="mb-1 block text-xs font-medium text-muted-foreground"
              >
                Default model
              </label>
              <input
                id="aiproviders-default-model"
                value={form.default_model}
                onChange={(e) => set("default_model", e.target.value)}
                placeholder="e.g. llama3.1:8b or gpt-4o-mini"
                className={`${inputCls} font-mono text-xs`}
              />
              {testResult?.ok && testResult.sample_models.length > 0 && (
                <div className="mt-1.5 flex flex-wrap gap-1">
                  <span className="text-xs text-muted-foreground">
                    Detected:
                  </span>
                  {testResult.sample_models.map((m) => (
                    <button
                      key={m}
                      type="button"
                      onClick={() => set("default_model", m)}
                      className={`rounded border px-1.5 py-0.5 font-mono text-[10px] transition-colors ${
                        form.default_model === m
                          ? "border-primary bg-primary/10 text-foreground"
                          : "text-muted-foreground hover:border-foreground/30 hover:text-foreground"
                      }`}
                      title={`Use ${m}`}
                    >
                      {m}
                    </button>
                  ))}
                </div>
              )}
            </div>
            <div>
              <label
                htmlFor="aiproviders-priority"
                className="mb-1 block text-xs font-medium text-muted-foreground"
              >
                Priority{" "}
                <span className="text-muted-foreground/60">
                  (lower = preferred)
                </span>
              </label>
              <input
                id="aiproviders-priority"
                value={form.priority}
                onChange={(e) => set("priority", e.target.value)}
                className={inputCls}
              />
            </div>
            <div className="col-span-2">
              <label className="flex items-center gap-2 text-sm">
                <input
                  type="checkbox"
                  checked={form.is_enabled}
                  onChange={(e) => set("is_enabled", e.target.checked)}
                />
                Enabled
              </label>
            </div>
            {form.kind === "openai_compat" && (
              <div className="col-span-2">
                <label className="flex items-start gap-2 text-sm">
                  <input
                    type="checkbox"
                    className="mt-1"
                    checked={form.is_on_prem}
                    onChange={(e) => set("is_on_prem", e.target.checked)}
                  />
                  <span>
                    This endpoint runs on infrastructure I control (on-prem)
                    <span className="block text-xs text-muted-foreground">
                      Copilot Watch sends data with nobody watching, and by
                      default uses only providers marked this way. The chat
                      ignores the mark. Changing the base URL clears it.
                    </span>
                  </span>
                </label>
              </div>
            )}
            <div className="col-span-2">
              <label
                htmlFor="aiproviders-options-json"
                className="mb-1 block text-xs font-medium text-muted-foreground"
              >
                Options (JSON){" "}
                <span className="text-muted-foreground/60">
                  — temperature, max_tokens, request_timeout_seconds, num_ctx, …
                </span>
              </label>
              <textarea
                id="aiproviders-options-json"
                value={form.optionsJson}
                onChange={(e) => set("optionsJson", e.target.value)}
                rows={4}
                className={`${inputCls} font-mono text-xs`}
              />
              <p className="mt-1 text-xs text-muted-foreground">
                Sane Ollama defaults:{" "}
                <code className="font-mono">
                  {`{"temperature":0.2,"request_timeout_seconds":180}`}
                </code>
                . The Ollama OpenAI-compat shim ignores per-request num_ctx —
                set <code className="font-mono">OLLAMA_CONTEXT_LENGTH</code> as
                an env var on the Ollama server instead.
              </p>
            </div>
          </div>
        )}

        {tab === "connection" && testResult && (
          <div
            role={testResult.ok ? "status" : "alert"}
            className={`rounded-md border px-3 py-2 text-sm ${
              testResult.ok
                ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                : "border-destructive/30 bg-destructive/10 text-destructive"
            }`}
          >
            <div className="flex items-center gap-2">
              {testResult.ok ? (
                <CheckCircle2 className="h-4 w-4" />
              ) : (
                <XCircle className="h-4 w-4" />
              )}
              <span className="font-medium">{testResult.detail}</span>
              {testResult.latency_ms !== null && (
                <span className="text-xs opacity-70">
                  · {testResult.latency_ms} ms
                </span>
              )}
            </div>
            {testResult.sample_models.length > 0 && (
              <div className="mt-2 text-xs break-all">
                Sample models:{" "}
                <span className="font-mono">
                  {testResult.sample_models.join(", ")}
                </span>
              </div>
            )}
          </div>
        )}

        {tab === "system_prompt" && (
          <div className="space-y-4">
            <div className="rounded-md border border-amber-500/30 bg-amber-500/5 px-3 py-2 text-xs text-amber-800 dark:text-amber-300">
              The Operator Copilot system prompt steers the LLM. The baked-in
              default sets persona, tool-use rules, write-action gating, and
              formatting conventions — leaving an override empty uses that
              default. Changes take effect on{" "}
              <strong>new chat sessions only</strong>; existing sessions
              snapshot the prompt at creation time.
            </div>

            <div>
              <div className="mb-1 flex items-center justify-between text-xs font-medium text-muted-foreground">
                <label htmlFor="aiproviders-field">
                  Override (leave blank to use default)
                </label>
                {form.system_prompt_override &&
                  form.system_prompt_override.length > 0 && (
                    <button
                      type="button"
                      onClick={() => set("system_prompt_override", "")}
                      className="rounded border px-2 py-0.5 text-[11px] hover:bg-accent"
                      title="Clear the override and revert to the baked-in default"
                    >
                      Reset to default
                    </button>
                  )}
              </div>
              <textarea
                id="aiproviders-field"
                value={form.system_prompt_override ?? ""}
                onChange={(e) => set("system_prompt_override", e.target.value)}
                rows={14}
                spellCheck={false}
                placeholder="Paste a custom system prompt here, or leave blank to use the baked-in default shown below."
                className={`${inputCls} font-mono text-xs`}
              />
              <div className="mt-1 flex items-center justify-between">
                <p className="text-[11px] text-muted-foreground">
                  {form.system_prompt_override &&
                  form.system_prompt_override.length > 0
                    ? `${form.system_prompt_override.length.toLocaleString()} ${pluralize(form.system_prompt_override.length, "character")}`
                    : "Empty — Copilot will use the baked-in default."}
                </p>
                {defaultPrompt && (
                  <button
                    type="button"
                    onClick={() => set("system_prompt_override", defaultPrompt)}
                    className="rounded border px-2 py-0.5 text-[11px] hover:bg-accent"
                    title="Copy the default prompt into the override field as a starting point"
                  >
                    Start from default
                  </button>
                )}
              </div>
            </div>

            <details className="rounded-md border bg-muted/20">
              <summary className="cursor-pointer px-3 py-2 text-xs font-medium">
                View baked-in default prompt
              </summary>
              <div className="border-t p-3">
                {defaultPromptLoading ? (
                  <div className="flex items-center gap-2 text-xs text-muted-foreground">
                    <Loader2 className="h-3 w-3 animate-spin" /> Loading…
                  </div>
                ) : (
                  <pre className="whitespace-pre-wrap break-words font-mono text-[11px] leading-relaxed text-muted-foreground">
                    {defaultPrompt}
                  </pre>
                )}
              </div>
            </details>
          </div>
        )}

        <div className="flex items-center justify-between gap-2 border-t pt-3">
          <button
            disabled={testing || !form.name.trim()}
            onClick={() => onTest(form)}
            className="inline-flex items-center gap-1.5 rounded-md border bg-background px-3 py-1.5 text-sm hover:bg-accent disabled:opacity-50"
          >
            {testing ? (
              <Loader2 className="h-4 w-4 animate-spin" />
            ) : (
              <PlugZap className="h-4 w-4" />
            )}
            {testing ? "Testing…" : "Test connection"}
          </button>
          <div className="flex gap-2">
            <button
              onClick={onClose}
              className="rounded-md border px-3 py-1.5 text-sm hover:bg-accent"
            >
              Cancel
            </button>
            <button
              disabled={saving || !form.name.trim() || mustEnterKey}
              onClick={() => onSave(form)}
              className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground disabled:opacity-50"
            >
              {saving ? "Saving…" : mode === "create" ? "Create" : "Save"}
            </button>
          </div>
        </div>
      </div>
    </Modal>
  );
}

function ModelPickerModal({
  provider,
  onClose,
  onPick,
}: {
  provider: AIProvider;
  onClose: () => void;
  onPick: (model: string) => void;
}) {
  const modelsQ = useQuery({
    queryKey: ["ai-models", provider.id],
    queryFn: () => aiApi.listModels(provider.id),
  });

  return (
    <Modal title={`Models — ${provider.name}`} onClose={onClose}>
      <div className="space-y-3">
        {modelsQ.isLoading && (
          <div className="flex items-center gap-2 text-sm text-muted-foreground">
            <Loader2 className="h-4 w-4 animate-spin" /> Loading…
          </div>
        )}
        {modelsQ.error && (
          <FormError className="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-destructive">
            Failed to fetch models —{" "}
            {(modelsQ.error as Error)?.message ?? "unknown error"}
          </FormError>
        )}
        {modelsQ.data && modelsQ.data.length === 0 && (
          <div className="text-sm text-muted-foreground">
            No models available. For local providers (Ollama, LM Studio), pull a
            model first.
          </div>
        )}
        {modelsQ.data && modelsQ.data.length > 0 && (
          <div className="max-h-[60vh] overflow-y-auto rounded-md border">
            <table className="w-full text-sm">
              <thead className="border-b bg-muted/30 text-left text-xs uppercase text-muted-foreground">
                <tr>
                  <th className="px-3 py-2">Model</th>
                  <th className="px-3 py-2">Owner</th>
                  <th className="px-3 py-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody>
                {modelsQ.data.map((m) => (
                  <tr key={m.id} className="border-b last:border-b-0">
                    <td className="px-3 py-2 font-mono text-xs">{m.id}</td>
                    <td className="px-3 py-2 text-xs text-muted-foreground">
                      {m.owned_by || "—"}
                    </td>
                    <td className="px-3 py-2 text-right">
                      <button
                        onClick={() => onPick(m.id)}
                        className="rounded-md border px-2 py-1 text-xs hover:bg-accent"
                      >
                        Set as default
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
        <div className="flex justify-end border-t pt-3">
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

export function AIProvidersPage() {
  const qc = useQueryClient();
  // #2525 — the provider routes are superadmin-only whatever the grants.
  const { isSuperadmin } = usePermissions();
  const providersQ = useQuery({
    queryKey: ["ai-providers"],
    queryFn: aiApi.listProviders,
  });

  const [editor, setEditor] = useState<
    | null
    | { mode: "create"; initial: ProviderForm }
    | { mode: "edit"; provider: AIProvider; initial: ProviderForm }
  >(null);
  const [editorErr, setEditorErr] = useState<string>("");
  const [testResult, setTestResult] = useState<AITestConnectionResult | null>(
    null,
  );
  const [modelPickerFor, setModelPickerFor] = useState<AIProvider | null>(null);
  const [rowTestId, setRowTestId] = useState<string | null>(null);

  const createMut = useMutation({
    mutationFn: (body: AIProviderCreate) => aiApi.createProvider(body),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["ai-providers"] });
      setEditor(null);
      setEditorErr("");
      setTestResult(null);
    },
    onError: (err: unknown) => {
      setEditorErr(formatApiError(err, String(err)));
    },
  });

  const updateMut = useMutation({
    mutationFn: ({ id, body }: { id: string; body: AIProviderUpdate }) =>
      aiApi.updateProvider(id, body),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["ai-providers"] });
      setEditor(null);
      setEditorErr("");
      setTestResult(null);
    },
    onError: (err: unknown) => {
      setEditorErr(formatApiError(err, String(err)));
    },
  });

  const confirmDelete = useConfirmAction<{ id: string; name: string }>();
  const deleteMut = useMutation({
    mutationFn: ({ id }: { id: string; name: string }) =>
      aiApi.deleteProvider(id),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["ai-providers"] }),
    // The list is read again so a row that is already gone goes too.
    onError: () => qc.invalidateQueries({ queryKey: ["ai-providers"] }),
  });
  // A refused delete says why in the dialog that asked (#5407).
  const deleteStatus = (
    confirmDelete.error as { response?: { status?: number } } | null
  )?.response?.status;
  const deleteErr = confirmDelete.error
    ? `Couldn't delete ${confirmDelete.target?.name}: ` +
      (deleteStatus === 404
        ? "it was not found, and may have been deleted"
        : formatApiError(confirmDelete.error, "the request failed"))
    : null;

  const testEditorMut = useMutation({
    mutationFn: async (form: ProviderForm) => {
      const payload = toCreatePayload(form);
      return aiApi.testUnsaved({
        kind: payload.kind,
        base_url: payload.base_url,
        api_key: payload.api_key ?? null,
        default_model: payload.default_model,
        options: payload.options ?? {},
      });
    },
    onMutate: () => setTestResult(null),
    onSuccess: (r) => setTestResult(r),
    onError: (err: unknown) =>
      setTestResult({
        ok: false,
        detail: String(err),
        latency_ms: null,
        sample_models: [],
      }),
  });

  const testRowMut = useMutation({
    mutationFn: async (id: string) => {
      setRowTestId(id);
      try {
        return await aiApi.testProvider(id);
      } finally {
        setRowTestId(null);
      }
    },
    onMutate: () => setTestResult(null),
    onSuccess: (r) => setTestResult(r),
    onError: (err: unknown) =>
      setTestResult({
        ok: false,
        detail: String(err),
        latency_ms: null,
        sample_models: [],
      }),
  });

  function handleSave(form: ProviderForm) {
    setEditorErr("");
    if (editor?.mode === "edit") {
      try {
        const body = toUpdatePayload(form, editor.initial);
        if (Object.keys(body).length === 0) {
          setEditor(null);
          return;
        }
        updateMut.mutate({ id: editor.provider.id, body });
      } catch (e) {
        setEditorErr(e instanceof Error ? e.message : String(e));
      }
      return;
    }
    try {
      createMut.mutate(toCreatePayload(form));
    } catch (e) {
      setEditorErr(e instanceof Error ? e.message : String(e));
    }
  }

  function handleTest(form: ProviderForm) {
    setTestResult(null);
    try {
      testEditorMut.mutate(form);
    } catch (e) {
      setTestResult({
        ok: false,
        detail: e instanceof Error ? e.message : String(e),
        latency_ms: null,
        sample_models: [],
      });
    }
  }

  return (
    <div className="h-full overflow-auto p-6">
      <div className="space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 flex-1">
            <h1 className="flex items-center gap-2 text-xl font-semibold">
              <Sparkles className="h-5 w-5" /> AI Providers
            </h1>
            <p className="text-sm text-muted-foreground">
              Configure LLM providers for the Operator Copilot: any
              OpenAI-compatible server (OpenAI, Ollama, OpenWebUI, vLLM, LM
              Studio, and most local model servers), Anthropic, Google Gemini or
              Azure OpenAI.
            </p>
          </div>
          <button
            onClick={() => {
              setEditorErr("");
              setTestResult(null);
              setEditor({ mode: "create", initial: { ...EMPTY } });
            }}
            {...permissionGate(isSuperadmin, NEEDS_SUPERADMIN)}
            className="inline-flex shrink-0 items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            <Plus className="h-4 w-4" /> New provider
          </button>
        </div>

        <div className="overflow-x-auto rounded-lg border">
          <table className="w-full text-sm">
            <thead className="border-b bg-muted/30 text-left text-xs uppercase text-muted-foreground">
              <tr>
                <th className="px-3 py-2">Name</th>
                <th className="px-3 py-2">Kind</th>
                <th className="px-3 py-2">Base URL</th>
                <th className="px-3 py-2">Default model</th>
                <th className="px-3 py-2">Enabled</th>
                <th className="px-3 py-2">Priority</th>
                <th className="px-3 py-2 text-right">Actions</th>
              </tr>
            </thead>
            <tbody>
              {providersQ.isLoading && (
                <tr>
                  <td
                    colSpan={7}
                    className="px-3 py-8 text-center text-muted-foreground"
                  >
                    Loading…
                  </td>
                </tr>
              )}
              {!providersQ.isLoading &&
                (providersQ.data ?? []).length === 0 && (
                  <tr>
                    <td
                      colSpan={7}
                      className="px-3 py-8 text-center text-muted-foreground"
                    >
                      {/* A refused read is not an empty list (#2525). */}
                      <ListEmpty error={providersQ.error} what="AI providers">
                        No providers configured. Click{" "}
                        <strong>New provider</strong> to add one.
                      </ListEmpty>
                    </td>
                  </tr>
                )}
              {(providersQ.data ?? []).map((p) => (
                <tr key={p.id} className="border-b last:border-b-0">
                  <td className="px-3 py-2 align-top">
                    <div className="font-medium break-words">{p.name}</div>
                    {p.has_api_key && (
                      <div className="text-xs text-muted-foreground">
                        🔒 key stored
                      </div>
                    )}
                  </td>
                  <td
                    className="px-3 py-2 align-top text-xs"
                    title={AI_PROVIDER_KIND_LABELS[p.kind] ?? p.kind}
                  >
                    {AI_PROVIDER_KIND_SHORT[p.kind] ?? p.kind}
                  </td>
                  <td className="px-3 py-2 align-top font-mono text-xs break-all">
                    {p.base_url || "—"}
                  </td>
                  <td className="px-3 py-2 align-top font-mono text-xs break-all">
                    {p.default_model || "—"}
                  </td>
                  <td className="px-3 py-2 align-top text-xs">
                    {p.is_enabled ? (
                      <span className="rounded bg-emerald-500/15 px-2 py-0.5 text-emerald-700 dark:text-emerald-400">
                        enabled
                      </span>
                    ) : (
                      <span className="rounded bg-muted px-2 py-0.5 text-muted-foreground">
                        disabled
                      </span>
                    )}
                  </td>
                  <td className="px-3 py-2 align-top text-xs">{p.priority}</td>
                  <td className="px-3 py-2 text-right">
                    <button
                      onClick={() => testRowMut.mutate(p.id)}
                      disabled={rowTestId === p.id}
                      className="mr-1 inline-flex items-center gap-1 rounded-md border px-2 py-1 text-xs text-muted-foreground hover:bg-accent disabled:opacity-50"
                      title="Calls this provider's API with its saved key to check it answers. Sends no chat prompt."
                      aria-label="Test connection"
                    >
                      {rowTestId === p.id ? (
                        <Loader2 className="h-3 w-3 animate-spin" />
                      ) : (
                        <PlugZap className="h-3 w-3" />
                      )}
                    </button>
                    <button
                      onClick={() => setModelPickerFor(p)}
                      className="mr-1 inline-flex items-center gap-1 rounded-md border px-2 py-1 text-xs text-muted-foreground hover:bg-accent"
                      title="Fetches the provider's current model list and opens a picker. It does not change the provider."
                      aria-label="List models"
                    >
                      <RefreshCw className="h-3 w-3" />
                    </button>
                    <button
                      aria-label="Edit provider"
                      title="Edit provider"
                      onClick={async () => {
                        setEditorErr("");
                        setTestResult(null);
                        // Read the provider when Edit opens (#4236); a failed
                        // read opens nothing rather than the stale row.
                        try {
                          const fresh = await refetchRow<AIProvider>(
                            qc,
                            [["ai-providers"]],
                            p.id,
                          );
                          if (!fresh)
                            throw new Error(
                              "it was not found, and may have been deleted",
                            );
                          setEditor({
                            mode: "edit",
                            provider: fresh,
                            initial: formFromProvider(fresh),
                          });
                        } catch (e) {
                          setEditorErr(
                            "Couldn't read the current values: " +
                              formatApiError(e, "the request failed"),
                          );
                        }
                      }}
                      className="mr-1 rounded-md border px-2 py-1 text-xs text-muted-foreground hover:bg-accent"
                    >
                      <Pencil className="h-3 w-3" />
                    </button>
                    <button
                      aria-label="Delete provider"
                      title="Delete provider"
                      onClick={() => {
                        confirmDelete.ask({ id: p.id, name: p.name });
                      }}
                      className="rounded-md border px-2 py-1 text-xs text-muted-foreground hover:bg-accent hover:text-destructive"
                    >
                      <Trash2 className="h-3 w-3" />
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {editorErr && !editor && (
          <FormError className="rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-xs text-destructive">
            {editorErr}
          </FormError>
        )}

        {testResult && !editor && (
          <div
            role={testResult.ok ? "status" : "alert"}
            className={`rounded-md border px-3 py-2 text-sm ${
              testResult.ok
                ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                : "border-destructive/30 bg-destructive/10 text-destructive"
            }`}
          >
            <div className="flex items-center gap-2">
              {testResult.ok ? (
                <CheckCircle2 className="h-4 w-4" />
              ) : (
                <XCircle className="h-4 w-4" />
              )}
              <span className="font-medium">{testResult.detail}</span>
              {testResult.latency_ms !== null && (
                <span className="text-xs opacity-70">
                  · {testResult.latency_ms} ms
                </span>
              )}
              <button
                onClick={(e) => {
                  handOffFocusOnRemove(e.currentTarget);
                  setTestResult(null);
                }}
                className="ml-auto text-xs opacity-70 hover:opacity-100"
              >
                dismiss
              </button>
            </div>
            {testResult.sample_models.length > 0 && (
              <div className="mt-1 text-xs break-all">
                Sample models:{" "}
                <span className="font-mono">
                  {testResult.sample_models.join(", ")}
                </span>
              </div>
            )}
          </div>
        )}

        {editor && (
          <ProviderEditor
            mode={editor.mode}
            initial={editor.initial}
            error={editorErr}
            saving={createMut.isPending || updateMut.isPending}
            onClose={() => {
              setEditor(null);
              setEditorErr("");
              setTestResult(null);
            }}
            onSave={handleSave}
            testResult={testResult}
            testedForm={testEditorMut.variables}
            testing={testEditorMut.isPending}
            onTest={handleTest}
          />
        )}

        {modelPickerFor && (
          <ModelPickerModal
            provider={modelPickerFor}
            onClose={() => setModelPickerFor(null)}
            onPick={(model) => {
              updateMut.mutate({
                id: modelPickerFor.id,
                body: { default_model: model },
              });
              setModelPickerFor(null);
            }}
          />
        )}
        <ConfirmModal
          open={confirmDelete.open}
          title="Delete AI provider"
          message={`Delete provider "${confirmDelete.target?.name}"?`}
          confirmLabel="Delete provider"
          tone="destructive"
          autoFocusCancel
          loading={confirmDelete.loading}
          error={deleteErr}
          onConfirm={() => confirmDelete.run((p) => deleteMut.mutateAsync(p))}
          onClose={confirmDelete.close}
        />
      </div>
    </div>
  );
}
