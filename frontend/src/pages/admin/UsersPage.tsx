import { useState } from "react";
import { Field } from "@/components/ui/field";
import { useQuery, useMutation, useQueryClient } from "@tanstack/react-query";
import { ListReadError } from "@/components/ui/list-read-error";
import {
  NEEDS_SUPERADMIN,
  permissionGate,
  usePermissions,
} from "@/hooks/usePermissions";
import {
  Plus,
  Pencil,
  Trash2,
  KeyRound,
  ShieldCheck,
  ShieldOff,
  Lock,
  LockOpen,
  Ban,
  SmartphoneNfc,
} from "lucide-react";
import {
  authApi,
  authProvidersApi,
  formatApiError,
  formatDialogError,
  usersApi,
  type ApiTokenOutcome,
  type AppUser,
} from "@/lib/api";
import { apiErrorStatus } from "@/lib/refusal";
import { cn, zebraBodyCls } from "@/lib/utils";
import { Modal } from "@/components/ui/modal";
import { ConfirmModal } from "@/components/ui/confirm-modal";
import { StepUpSection } from "@/components/StepUpSection";
import { isStepUpRequired, stepUpBody } from "@/lib/stepup";
import { parsePasswordError } from "@/lib/password-policy";
import { FormError } from "@/components/ui/form-error";
import { FreshRowError } from "@/components/FreshRowError";
import { changedFields, refetchRow, useFreshRow } from "@/hooks/useFreshRow";

/** A refused user dialog says what is wrong in words (#2435, #3040). */
const userDialogError = formatDialogError;

/**
 * A password-policy refusal's rules (#3040): the 400's
 * `{reason: "password_policy", errors: [...]}`, listed one per line as
 * ChangePasswordPage lists them (#1004). Empty for any other refusal, which
 * goes through userDialogError instead.
 */
function passwordPolicyErrors(err: unknown): string[] {
  const detail = (err as { response?: { data?: { detail?: unknown } } })
    ?.response?.data?.detail;
  return detail && typeof detail === "object" && !Array.isArray(detail)
    ? parsePasswordError(detail, "").fieldErrors
    : [];
}

function PolicyErrorList({ errors }: { errors: string[] }) {
  if (errors.length === 0) return null;
  return (
    <ul
      role="alert"
      className="list-disc space-y-1 pl-5 text-xs text-destructive"
    >
      {errors.map((e) => (
        <li key={e}>{e}</li>
      ))}
    </ul>
  );
}

// ── Helpers ───────────────────────────────────────────────────────────────────

const inputCls =
  "w-full rounded-md border bg-background px-3 py-1.5 text-sm focus:outline-none focus:ring-2 focus:ring-ring";

// ── Create User Modal ─────────────────────────────────────────────────────────

function CreateUserModal({ onClose }: { onClose: () => void }) {
  const qc = useQueryClient();
  const [username, setUsername] = useState("");
  const [email, setEmail] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [password, setPassword] = useState("");
  // #1291 — "" is a local account; a provider id pre-creates one that signs
  // in through that provider, which its first sign-in claims. That is how a
  // provider with auto-create off admits a new user.
  const [providerId, setProviderId] = useState("");
  const [isSuperadmin, setIsSuperadmin] = useState(false);
  const [forceChange, setForceChange] = useState(true);
  const [stepPassword, setStepPassword] = useState("");
  const [stepTotp, setStepTotp] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [policyErrors, setPolicyErrors] = useState<string[]>([]);
  const providers = useQuery({
    queryKey: ["auth-providers"],
    queryFn: authProvidersApi.list,
  });
  const external = providerId !== "";

  const mutation = useMutation({
    mutationFn: () =>
      usersApi.create({
        username,
        email,
        display_name: displayName,
        ...(external ? { auth_provider_id: providerId } : { password }),
        is_superadmin: isSuperadmin,
        force_password_change: external ? false : forceChange,
        ...(isSuperadmin ? stepUpBody(stepPassword, stepTotp) : {}),
      }),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["users"] });
      onClose();
    },
    onError: (err: unknown) => {
      const rules = passwordPolicyErrors(err);
      setPolicyErrors(rules);
      setError(
        rules.length ? null : userDialogError(err, "Failed to create user"),
      );
    },
  });

  return (
    <Modal title="New User" onClose={onClose}>
      <div className="space-y-3">
        <Field label="Username">
          <input
            className={inputCls}
            value={username}
            onChange={(e) => setUsername(e.target.value)}
            autoFocus
          />
        </Field>
        <Field label="Display Name">
          <input
            className={inputCls}
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
          />
        </Field>
        <Field label="Email">
          <input
            className={inputCls}
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
          />
        </Field>
        <Field label="Signs in through">
          <select
            className={inputCls}
            value={providerId}
            onChange={(e) => setProviderId(e.target.value)}
          >
            <option value="">Local account (password)</option>
            {(providers.data ?? []).map((p) => (
              <option key={p.id} value={p.id}>
                {p.name} ({p.type})
              </option>
            ))}
          </select>
        </Field>
        {external ? (
          <p className="text-xs text-muted-foreground">
            The account is claimed the first time this username signs in through
            the provider, even with auto-create off. It has no password here.
          </p>
        ) : (
          <Field label="Password">
            <input
              className={inputCls}
              autoComplete="new-password"
              type="password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
            />
          </Field>
        )}
        <div className="flex flex-col gap-2">
          <label className="flex cursor-pointer items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={isSuperadmin}
              onChange={(e) => setIsSuperadmin(e.target.checked)}
            />
            Superadmin
          </label>
          {!external && (
            <label className="flex cursor-pointer items-center gap-2 text-sm">
              <input
                type="checkbox"
                checked={forceChange}
                onChange={(e) => setForceChange(e.target.checked)}
              />
              Require password change on first login
            </label>
          )}
        </div>
        {isSuperadmin && (
          <StepUpSection
            reason="A superadmin's password passes every re-confirmation, so creating one needs yours."
            password={stepPassword}
            onPassword={setStepPassword}
            totp={stepTotp}
            onTotp={setStepTotp}
          />
        )}
        {error && (
          <FormError className="text-xs text-destructive">{error}</FormError>
        )}
        <PolicyErrorList errors={policyErrors} />
        <div className="flex justify-end gap-2 pt-2">
          <button
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
          >
            Cancel
          </button>
          <button
            onClick={() => {
              setError(null);
              setPolicyErrors([]);
              mutation.mutate();
            }}
            disabled={
              !username ||
              !email ||
              (!external && !password) ||
              (isSuperadmin && !stepPassword && !stepTotp) ||
              mutation.isPending
            }
            className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            {mutation.isPending ? "Creating…" : "Create"}
          </button>
        </div>
      </div>
    </Modal>
  );
}

// ── Edit User Modal ───────────────────────────────────────────────────────────

// Edit reads the user when it opens: the row the list holds can be stale, and
// `is_active` / `is_superadmin` are access decisions another administrator may
// have changed since. The Save then sends only what was changed against the
// row read here, so an untouched field is never put back.
function EditUserModal({
  user: listed,
  onClose,
}: {
  user: AppUser;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const fresh = useFreshRow<AppUser>(listed, () =>
    refetchRow<AppUser>(qc, [["users"]], listed.id),
  );
  if (fresh.error)
    return (
      <FreshRowError
        title={`Edit ${listed.username}`}
        error={fresh.error}
        onRetry={fresh.retry}
        onClose={onClose}
      />
    );
  if (!fresh.ready || !fresh.row) return null;
  return <EditUserForm user={fresh.row} onClose={onClose} />;
}

function EditUserForm({
  user,
  onClose,
}: {
  user: AppUser;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [displayName, setDisplayName] = useState(user.display_name);
  const [email, setEmail] = useState(user.email);
  const [isSuperadmin, setIsSuperadmin] = useState(user.is_superadmin);
  const [isActive, setIsActive] = useState(user.is_active);
  const [stepPassword, setStepPassword] = useState("");
  const [stepTotp, setStepTotp] = useState("");
  const [error, setError] = useState<string | null>(null);
  const promoting = isSuperadmin && !user.is_superadmin;

  const mutation = useMutation({
    mutationFn: async () => {
      const body = changedFields(
        {
          display_name: user.display_name,
          email: user.email,
          is_superadmin: user.is_superadmin,
          is_active: user.is_active,
        },
        {
          display_name: displayName,
          email,
          is_superadmin: isSuperadmin,
          is_active: isActive,
        },
      );
      if (Object.keys(body).length === 0) return null;
      return usersApi.update(user.id, {
        ...body,
        ...(promoting ? stepUpBody(stepPassword, stepTotp) : {}),
      });
    },
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["users"] });
      onClose();
    },
    onError: (err: unknown) => {
      setError(userDialogError(err, "Failed to update"));
    },
  });

  return (
    <Modal title={`Edit ${user.username}`} onClose={onClose}>
      <div className="space-y-3">
        <Field label="Display Name">
          <input
            className={inputCls}
            value={displayName}
            onChange={(e) => setDisplayName(e.target.value)}
            autoFocus
          />
        </Field>
        <Field label="Email">
          <input
            className={inputCls}
            type="email"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
          />
        </Field>
        <div className="flex flex-col gap-2">
          <label className="flex cursor-pointer items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={isSuperadmin}
              onChange={(e) => setIsSuperadmin(e.target.checked)}
            />
            Superadmin
          </label>
          <label className="flex cursor-pointer items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={isActive}
              onChange={(e) => setIsActive(e.target.checked)}
            />
            Active
          </label>
          <p
            className={`text-xs ${isActive ? "text-muted-foreground" : "text-amber-600 dark:text-amber-400"}`}
          >
            Disabling this account ends its sessions and revokes its API tokens.
            Re-enabling it does not bring the tokens back; mint new ones.
          </p>
        </div>
        {user.auth_source !== "local" && <ProviderLink user={user} />}
        {promoting && (
          <StepUpSection
            reason="A superadmin's password passes every re-confirmation, so promoting an account needs yours."
            password={stepPassword}
            onPassword={setStepPassword}
            totp={stepTotp}
            onTotp={setStepTotp}
          />
        )}
        {error && (
          <FormError className="text-xs text-destructive">{error}</FormError>
        )}
        <div className="flex justify-end gap-2 pt-2">
          <button
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
          >
            Cancel
          </button>
          <button
            onClick={() => {
              setError(null);
              mutation.mutate();
            }}
            disabled={
              (promoting && !stepPassword && !stepTotp) || mutation.isPending
            }
            className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            {mutation.isPending ? "Saving…" : "Save"}
          </button>
        </div>
      </div>
    </Modal>
  );
}

// ── Provider link (#1235) ─────────────────────────────────────────────────────

// An external account belongs to one provider. One that predates that, or
// whose identifier at the provider changed (an LDAP DN after an OU move), is
// refused at sign-in until it is linked here: it is never adopted by
// username alone, since that is how a second provider of the same type
// could sign in as another provider's user.
function ProviderLink({ user }: { user: AppUser }) {
  const qc = useQueryClient();
  const providers = useQuery({
    queryKey: ["auth-providers"],
    queryFn: authProvidersApi.list,
  });
  const [providerId, setProviderId] = useState(user.auth_provider_id ?? "");
  const [error, setError] = useState<string | null>(null);
  // #1359 — a link ends the account's sessions, not its API tokens, unless
  // asked.
  const [revokeTokens, setRevokeTokens] = useState(false);
  // Shown once the server says the account holds superadmin.
  const [needsStepUp, setNeedsStepUp] = useState(false);
  const [stepPassword, setStepPassword] = useState("");
  const [stepTotp, setStepTotp] = useState("");
  const link = useMutation({
    mutationFn: () =>
      usersApi.linkProvider(
        user.id,
        providerId,
        revokeTokens,
        needsStepUp ? stepUpBody(stepPassword, stepTotp) : undefined,
      ),
    onSuccess: () => {
      setError(null);
      setNeedsStepUp(false);
      setStepPassword("");
      setStepTotp("");
      qc.invalidateQueries({ queryKey: ["users"] });
    },
    onError: (err: unknown) => {
      if (isStepUpRequired(err)) {
        setNeedsStepUp(true);
        setError(null);
        return;
      }
      setError(userDialogError(err, "Failed to link"));
    },
  });
  // ``user`` is the modal's snapshot, so after a link read the provider
  // from the response rather than reporting the account still unlinked.
  const linkedId = link.data?.auth_provider_id ?? user.auth_provider_id;
  const current = providers.data?.find((p) => p.id === linkedId);

  return (
    <div className="space-y-2 rounded-md border p-3">
      <div className="text-sm font-medium">Sign-in provider</div>
      <p className="text-xs text-muted-foreground">
        {current ? (
          <>
            Linked to <strong>{current.name}</strong>.
          </>
        ) : (
          <>
            Not linked to a provider. It cannot sign in until it is linked here.
          </>
        )}{" "}
        Linking clears the stored identifier: the next sign-in through the
        chosen provider as <code>{user.username}</code> claims this account. It
        ends the account's sessions; its API tokens keep working unless you
        revoke them.
      </p>
      <label className="flex items-start gap-2 text-sm">
        <input
          type="checkbox"
          className="mt-0.5"
          checked={revokeTokens}
          onChange={(e) => setRevokeTokens(e.target.checked)}
        />
        <span>Also revoke all of this user's API tokens</span>
      </label>
      {needsStepUp && (
        <StepUpSection
          reason="This account is a superadmin, and whoever signs in as it at the chosen provider gets it. Confirm it's you to link it."
          password={stepPassword}
          onPassword={setStepPassword}
          totp={stepTotp}
          onTotp={setStepTotp}
        />
      )}
      <div className="flex flex-col gap-2 sm:flex-row">
        <select
          className={inputCls}
          value={providerId}
          onChange={(e) => setProviderId(e.target.value)}
        >
          <option value="">(choose a provider)</option>
          {(providers.data ?? []).map((p) => (
            <option key={p.id} value={p.id}>
              {p.name} ({p.type})
            </option>
          ))}
        </select>
        <button
          onClick={() => link.mutate()}
          disabled={
            !providerId ||
            link.isPending ||
            (needsStepUp && !stepPassword && !stepTotp)
          }
          className="shrink-0 rounded-md border px-3 py-1.5 text-sm hover:bg-muted disabled:opacity-50"
        >
          {link.isPending ? "Linking…" : "Link"}
        </button>
      </div>
      {link.isSuccess && (
        <p
          role="status"
          className="text-xs text-emerald-700 dark:text-emerald-300"
        >
          Linked. The next sign-in as {user.username} claims the account.
          {(link.data?.api_token_count ?? 0) > 0 &&
            ` ${link.data?.api_token_count} API token(s) are still active.`}
        </p>
      )}
      {error && (
        <FormError className="text-xs text-destructive">{error}</FormError>
      )}
    </div>
  );
}

// ── Reset Password Modal ──────────────────────────────────────────────────────

function ResetPasswordModal({
  user,
  onClose,
}: {
  user: AppUser;
  onClose: () => void;
}) {
  const [password, setPassword] = useState("");
  const [confirm, setConfirm] = useState("");
  const [stepPassword, setStepPassword] = useState("");
  const [stepTotp, setStepTotp] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [policyErrors, setPolicyErrors] = useState<string[]>([]);
  // #1359 — a reset ends the user's sessions, not their API tokens, unless
  // asked. After it the modal reports how many are still live.
  const [revokeTokens, setRevokeTokens] = useState(false);
  const [outcome, setOutcome] = useState<ApiTokenOutcome | null>(null);
  const qc = useQueryClient();
  // The server asks for a step-up on an effective superadmin (flag or a
  // wildcard role), the caller's own account included.
  const needsStepUp = user.is_effective_superadmin ?? user.is_superadmin;

  const mutation = useMutation({
    mutationFn: () =>
      usersApi.resetPassword(
        user.id,
        password,
        needsStepUp ? stepUpBody(stepPassword, stepTotp) : {},
        revokeTokens,
      ),
    onSuccess: (res) => {
      qc.invalidateQueries({ queryKey: ["users"] });
      if (res && res.api_token_count > 0) setOutcome(res);
      else onClose();
    },
    onError: (err: unknown) => {
      const rules = passwordPolicyErrors(err);
      setPolicyErrors(rules);
      setError(
        rules.length ? null : userDialogError(err, "Failed to reset password"),
      );
    },
  });

  const mismatch = confirm.length > 0 && password !== confirm;

  if (outcome) {
    return (
      <Modal title={`Reset password — ${user.username}`} onClose={onClose}>
        <div className="space-y-3">
          <p role="status" className="text-sm">
            Password reset; the user's sessions were ended.{" "}
            <strong>
              {outcome.api_token_count} API token
              {outcome.api_token_count === 1 ? " is" : "s are"} blocked until
              the user sets a new password
            </strong>
            : every call with them is refused (403) until then, and a reset does
            not revoke them, so they work again after that change. Use "Revoke
            all API tokens" on the Users page to end them for good.
          </p>
          <div className="flex justify-end pt-2">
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

  return (
    <Modal title={`Reset password — ${user.username}`} onClose={onClose}>
      <div className="space-y-3">
        <Field label="New Password">
          <input
            className={inputCls}
            autoComplete="new-password"
            type="password"
            value={password}
            onChange={(e) => setPassword(e.target.value)}
            autoFocus
          />
        </Field>
        <Field label="Confirm Password">
          <input
            className={cn(inputCls, mismatch && "border-destructive")}
            autoComplete="new-password"
            type="password"
            value={confirm}
            onChange={(e) => setConfirm(e.target.value)}
          />
          {mismatch && (
            <p className="text-xs text-destructive">Passwords do not match</p>
          )}
        </Field>
        <p className="text-xs text-muted-foreground">
          The user will be required to change their password on next login.
        </p>
        <label className="flex items-start gap-2 text-sm">
          <input
            type="checkbox"
            className="mt-0.5"
            checked={revokeTokens}
            onChange={(e) => setRevokeTokens(e.target.checked)}
          />
          <span>
            Also revoke all of this user's API tokens
            <span className="block text-xs text-muted-foreground">
              A reset ends the user's sessions and leaves API tokens in place,
              but every call with them is refused (403) until the user sets a
              new password; after that they work again. Revoking them ends them
              for good and can break automation that runs on them.
            </span>
          </span>
        </label>
        {needsStepUp && (
          <StepUpSection
            reason="This account is a superadmin, and its password passes every re-confirmation, so resetting it needs yours."
            password={stepPassword}
            onPassword={setStepPassword}
            totp={stepTotp}
            onTotp={setStepTotp}
          />
        )}
        {error && (
          <FormError className="text-xs text-destructive">{error}</FormError>
        )}
        <PolicyErrorList errors={policyErrors} />
        <div className="flex justify-end gap-2 pt-2">
          <button
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
          >
            Cancel
          </button>
          <button
            onClick={() => {
              setError(null);
              setPolicyErrors([]);
              mutation.mutate();
            }}
            disabled={
              !password ||
              mismatch ||
              (needsStepUp && !stepPassword && !stepTotp) ||
              mutation.isPending
            }
            className="rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:opacity-50"
          >
            {mutation.isPending ? "Resetting…" : "Reset Password"}
          </button>
        </div>
      </div>
    </Modal>
  );
}

// ── Reset Second Factor Modal ─────────────────────────────────────────────────

function ResetMfaModal({
  user,
  onClose,
}: {
  user: AppUser;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const [stepPassword, setStepPassword] = useState("");
  const [stepTotp, setStepTotp] = useState("");
  const mutation = useMutation({
    mutationFn: () =>
      usersApi.resetMfa(user.id, stepUpBody(stepPassword, stepTotp)),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["users"] });
      onClose();
    },
    // 409: already off (another admin, or the user), so refresh the list.
    onError: (err: unknown) => {
      if (apiErrorStatus(err) === 409) {
        qc.invalidateQueries({ queryKey: ["users"] });
      }
    },
  });
  const ready = !!(stepPassword || stepTotp) && !mutation.isPending;

  return (
    <Modal title={`Reset second factor — ${user.username}`} onClose={onClose}>
      <form
        className="space-y-3"
        onSubmit={(e) => {
          e.preventDefault();
          if (ready) mutation.mutate();
        }}
      >
        <p className="text-sm text-muted-foreground">
          For someone who lost their authenticator and recovery codes. It
          removes <strong className="text-foreground">{user.username}</strong>'s
          authenticator and recovery codes and ends their sessions. Their API
          tokens keep working.
        </p>
        <p className="text-sm text-muted-foreground">
          {user.auth_source === "local"
            ? "They can then sign in with the password alone, and can set up an authenticator again under Account."
            : "Sign-in through their identity provider is unchanged. They can set up an authenticator again under Account."}
        </p>
        <StepUpSection
          reason="Confirm it's you to reset another user's second factor."
          password={stepPassword}
          onPassword={setStepPassword}
          totp={stepTotp}
          onTotp={setStepTotp}
        />
        {mutation.isError && (
          <FormError className="text-xs text-destructive">
            {formatApiError(mutation.error)}
          </FormError>
        )}
        <div className="flex justify-end gap-2 pt-2">
          <button
            type="button"
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={!ready}
            className="rounded-md bg-destructive px-3 py-1.5 text-sm text-destructive-foreground hover:bg-destructive/90 disabled:opacity-50"
          >
            {mutation.isPending ? "Resetting…" : "Reset second factor"}
          </button>
        </div>
      </form>
    </Modal>
  );
}

// ── Delete Confirm Modal ──────────────────────────────────────────────────────

function DeleteUserModal({
  user,
  onClose,
}: {
  user: AppUser;
  onClose: () => void;
}) {
  const qc = useQueryClient();
  const mutation = useMutation({
    mutationFn: () => usersApi.delete(user.id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["users"] });
      onClose();
    },
    // 404: already gone (another tab or admin), which is what was asked for,
    // so refresh the list and close. Any other refusal is shown (#2436).
    onError: (err: unknown) => {
      if (apiErrorStatus(err) === 404) {
        qc.invalidateQueries({ queryKey: ["users"] });
        onClose();
      }
    },
  });

  return (
    <Modal title="Delete User" onClose={onClose}>
      <div className="space-y-4">
        <p className="text-sm text-muted-foreground">
          Delete user{" "}
          <strong className="text-foreground">{user.username}</strong>? This
          cannot be undone.
        </p>
        {mutation.isError && apiErrorStatus(mutation.error) !== 404 && (
          <FormError className="text-xs text-destructive">
            {formatApiError(mutation.error)}
          </FormError>
        )}
        <div className="flex justify-end gap-2">
          <button
            onClick={onClose}
            className="rounded-md border px-3 py-1.5 text-sm hover:bg-muted"
          >
            Cancel
          </button>
          <button
            onClick={() => mutation.mutate()}
            disabled={mutation.isPending}
            className="rounded-md bg-destructive px-3 py-1.5 text-sm text-destructive-foreground hover:bg-destructive/90 disabled:opacity-50"
          >
            {mutation.isPending ? "Deleting…" : "Delete"}
          </button>
        </div>
      </div>
    </Modal>
  );
}

// ── Main Page ─────────────────────────────────────────────────────────────────

export function UsersPage() {
  // #1341 — every write on this page takes a superadmin (its handlers
  // take SuperAdmin), so a read-only user is offered none of them.
  const superadminGate = permissionGate(
    usePermissions().isSuperadmin,
    NEEDS_SUPERADMIN,
  );
  const [showCreate, setShowCreate] = useState(false);
  const [editUser, setEditUser] = useState<AppUser | null>(null);
  const [resetUser, setResetUser] = useState<AppUser | null>(null);
  const [deleteUser, setDeleteUser] = useState<AppUser | null>(null);
  const [revokeUser, setRevokeUser] = useState<AppUser | null>(null);
  const [mfaUser, setMfaUser] = useState<AppUser | null>(null);
  // Your own second factor is turned off under Account, with a code.
  const me = useQuery({ queryKey: ["me"], queryFn: authApi.me });
  const qc = useQueryClient();
  const revokeMut = useMutation({
    mutationFn: (u: AppUser) => usersApi.revokeApiTokens(u.id),
    onSuccess: () => {
      qc.invalidateQueries({ queryKey: ["users"] });
      qc.invalidateQueries({ queryKey: ["api-tokens"] });
      setRevokeUser(null);
    },
  });
  const closeRevoke = () => {
    setRevokeUser(null);
    revokeMut.reset();
  };

  const {
    data: users,
    isLoading,
    isError,
    error,
  } = useQuery({
    queryKey: ["users"],
    queryFn: usersApi.list,
  });

  return (
    <div className="h-full overflow-auto p-6">
      <div className="space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <h1 className="min-w-0 flex-1 text-2xl font-bold tracking-tight">
            Users
          </h1>
          <button
            onClick={() => setShowCreate(true)}
            className="flex shrink-0 items-center gap-1.5 rounded-md bg-primary px-3 py-1.5 text-sm text-primary-foreground hover:bg-primary/90 disabled:cursor-not-allowed disabled:opacity-50"
            {...superadminGate}
          >
            <Plus className="h-3.5 w-3.5" />
            New User
          </button>
        </div>

        <div className="rounded-lg border overflow-x-auto">
          <table className="w-full min-w-[640px] text-sm">
            <thead>
              <tr className="border-b bg-muted/50 text-xs">
                <th className="px-4 py-3 text-left font-medium">Username</th>
                <th className="px-4 py-3 text-left font-medium">
                  Display Name
                </th>
                <th className="px-4 py-3 text-left font-medium">Email</th>
                <th className="px-4 py-3 text-left font-medium">Source</th>
                <th className="px-4 py-3 text-left font-medium">Role</th>
                <th className="px-4 py-3 text-left font-medium">Status</th>
                <th className="px-4 py-3 text-left font-medium">Last Login</th>
                <th className="px-4 py-3" />
              </tr>
            </thead>
            <tbody className={zebraBodyCls}>
              {isLoading && (
                <tr>
                  <td
                    colSpan={8}
                    className="px-4 py-6 text-center text-muted-foreground"
                  >
                    Loading…
                  </td>
                </tr>
              )}
              {/* A refused or failed read says so, not a blank table (#1343). */}
              {!isLoading && !users?.length && isError && (
                <tr>
                  <td colSpan={8} className="px-4 py-6 text-center">
                    <ListReadError error={error} what="users" />
                  </td>
                </tr>
              )}
              {users?.map((user) => (
                <tr
                  key={user.id}
                  className="border-b last:border-0 hover:bg-muted/20"
                >
                  <td className="px-4 py-3 font-mono font-medium">
                    {user.username}
                  </td>
                  <td className="px-4 py-3">{user.display_name}</td>
                  <td className="px-4 py-3 text-muted-foreground">
                    {user.email}
                  </td>
                  <td className="px-4 py-3">
                    <span className="rounded-full bg-muted px-2 py-0.5 text-xs">
                      {user.auth_source}
                    </span>
                    {user.auth_source !== "local" && !user.auth_provider_id && (
                      <span
                        className="ml-1 rounded-full bg-amber-500/15 px-2 py-0.5 text-xs text-amber-700 dark:text-amber-300"
                        title="Not linked to a provider. It cannot sign in until an administrator links it (Edit)."
                      >
                        unlinked
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-3">
                    {(user.is_effective_superadmin ?? user.is_superadmin) ? (
                      <span
                        className="flex items-center gap-1 text-xs text-amber-600 dark:text-amber-400"
                        title={
                          user.is_superadmin
                            ? undefined
                            : "Superadmin through a group's role (#1412)"
                        }
                      >
                        <ShieldCheck className="h-3.5 w-3.5" /> superadmin
                        {!user.is_superadmin && (
                          <span className="text-muted-foreground">(role)</span>
                        )}
                      </span>
                    ) : (
                      <span className="flex items-center gap-1 text-xs text-muted-foreground">
                        <ShieldOff className="h-3.5 w-3.5" /> user
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-3">
                    <span
                      className={cn(
                        "rounded-full px-2 py-0.5 text-xs font-medium",
                        user.is_active
                          ? "bg-green-100 text-green-800 dark:bg-green-900/30 dark:text-green-400"
                          : "bg-red-100 text-red-800 dark:bg-red-900/30 dark:text-red-400",
                      )}
                    >
                      {user.is_active ? "active" : "disabled"}
                    </span>
                    {user.locked && (
                      <span
                        className="ml-2 inline-flex items-center gap-1 rounded-full bg-amber-100 px-2 py-0.5 text-xs font-medium text-amber-800 dark:bg-amber-900/30 dark:text-amber-300"
                        title={
                          user.failed_login_locked_until
                            ? `Locked until ${new Date(
                                user.failed_login_locked_until,
                              ).toLocaleString()}`
                            : "Locked"
                        }
                      >
                        <Lock className="h-3 w-3" /> locked
                      </span>
                    )}
                  </td>
                  <td className="px-4 py-3 text-xs text-muted-foreground">
                    {user.last_login_at ? (
                      new Date(user.last_login_at).toLocaleString()
                    ) : (
                      <span className="text-muted-foreground/40">never</span>
                    )}
                  </td>
                  <td className="px-4 py-3">
                    <div className="flex items-center justify-end gap-1">
                      <button
                        onClick={() => setEditUser(user)}
                        className="rounded p-1 text-muted-foreground hover:text-foreground disabled:cursor-not-allowed disabled:opacity-50"
                        title="Edit"
                        aria-label="Edit"
                        {...superadminGate}
                      >
                        <Pencil className="h-3.5 w-3.5" />
                      </button>
                      {/* #1242 — an external account's password lives in
                          its identity provider; the API refuses the reset. */}
                      {user.auth_source === "local" && (
                        <button
                          onClick={() => setResetUser(user)}
                          className="rounded p-1 text-muted-foreground hover:text-foreground disabled:cursor-not-allowed disabled:opacity-50"
                          title="Set a new password for this user, who must change it at next sign-in."
                          aria-label="Reset password"
                          {...superadminGate}
                        >
                          <KeyRound className="h-3.5 w-3.5" />
                        </button>
                      )}
                      {/* #7260 — for a lost authenticator. Not your own, and
                          only once we know which row is yours. */}
                      {user.totp_enabled &&
                        me.data &&
                        me.data.id !== user.id && (
                          <button
                            onClick={() => setMfaUser(user)}
                            className="rounded p-1 text-muted-foreground hover:text-destructive disabled:cursor-not-allowed disabled:opacity-50"
                            title="Reset second factor"
                            aria-label="Reset second factor"
                            {...superadminGate}
                          >
                            <SmartphoneNfc className="h-3.5 w-3.5" />
                          </button>
                        )}
                      {/* #1359 — revoke every API token the user holds. Shown
                          while they hold any; the route takes a superadmin. */}
                      {(user.api_token_count ?? 0) > 0 && (
                        <button
                          onClick={() => setRevokeUser(user)}
                          className="rounded p-1 text-muted-foreground hover:text-destructive disabled:cursor-not-allowed disabled:opacity-50"
                          title={
                            superadminGate.title ??
                            `Revoke all API tokens (${user.api_token_count})`
                          }
                          aria-label="Revoke all API tokens"
                          disabled={superadminGate.disabled}
                        >
                          <Ban className="h-3.5 w-3.5" />
                        </button>
                      )}
                      {user.locked && <UnlockButton userId={user.id} />}
                      <button
                        onClick={() => setDeleteUser(user)}
                        className="rounded p-1 text-muted-foreground hover:text-destructive disabled:cursor-not-allowed disabled:opacity-50"
                        title="Delete"
                        aria-label="Delete"
                        {...superadminGate}
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                      </button>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {showCreate && <CreateUserModal onClose={() => setShowCreate(false)} />}
      {editUser && (
        <EditUserModal user={editUser} onClose={() => setEditUser(null)} />
      )}
      {resetUser && (
        <ResetPasswordModal
          user={resetUser}
          onClose={() => setResetUser(null)}
        />
      )}
      {mfaUser && (
        <ResetMfaModal user={mfaUser} onClose={() => setMfaUser(null)} />
      )}
      <ConfirmModal
        open={revokeUser !== null}
        title="Revoke all API tokens"
        message={
          revokeUser && (
            <>
              Revoke the {revokeUser.api_token_count} unexpired API token(s) of{" "}
              <strong>{revokeUser.username}</strong>? Automation using them
              stops working for good. If the user still has to set a new
              password (after a reset, say), these tokens are refused until then
              anyway; revoking them means they do not work again after it. The
              account and its sessions are not affected. The user can mint new
              tokens.
            </>
          )
        }
        confirmLabel="Revoke all"
        tone="destructive"
        loading={revokeMut.isPending}
        error={
          revokeMut.error
            ? formatApiError(revokeMut.error, "Failed to revoke API tokens")
            : null
        }
        onConfirm={() => revokeUser && revokeMut.mutate(revokeUser)}
        onClose={closeRevoke}
      />
      {deleteUser && (
        <DeleteUserModal
          user={deleteUser}
          onClose={() => setDeleteUser(null)}
        />
      )}
    </div>
  );
}

function UnlockButton({ userId }: { userId: string }) {
  const qc = useQueryClient();
  const m = useMutation({
    mutationFn: () => usersApi.unlock(userId),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["users"] }),
  });
  return (
    <button
      onClick={() => m.mutate()}
      disabled={m.isPending}
      className="rounded p-1 text-amber-600 hover:text-amber-700 disabled:opacity-50 dark:text-amber-400"
      title="Unlock this account now (no confirm): clears its failed-login count so the user can sign in again."
      aria-label="Clear lockout"
    >
      <LockOpen className="h-3.5 w-3.5" />
    </button>
  );
}
