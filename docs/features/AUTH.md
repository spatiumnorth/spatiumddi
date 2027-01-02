# Auth & Permissions

> **Implementation status (shipped):** Local auth
> (JWT + rotating refresh token), TOTP MFA, API tokens with scopes,
> five external identity provider types configured at runtime from the
> admin UI (LDAP, OIDC, SAML, RADIUS, TACACS+), failover to backup
> servers on LDAP / RADIUS / TACACS+, group-based RBAC enforced on every
> API router, and a set of builtin roles seeded at startup (see
> `PERMISSIONS.md`). Deferred: SCIM provisioning.

## Overview

SpatiumDDI's auth stack has three layers:

1. **Authentication** — verifying who you are. Local password login, plus
   any mix of enabled external providers. All external providers funnel
   through a unified `sync_external_user()` that creates / updates the
   local `User` and replaces their group membership from the provider's
   group mappings (a [tenant-bound group](#tenants-and-tenant-users-4263) added
   by hand is kept). A login with **no** group mapping match is rejected.
2. **Session** — the login handler issues a short-lived JWT access token
   (15 min default) and a longer-lived rotating refresh token stored as a
   hashed row in `user_session`.
3. **Authorization** — every API router uses a permission helper
   (`require_permission` / `require_resource_permission` /
   `require_any_permission`) to check that the caller's groups carry a
   role with a matching permission entry. See [PERMISSIONS.md](../PERMISSIONS.md)
   for the grammar.

<p align="center">
  <img src="../assets/diagrams/auth-login-flow.svg" alt="Login flow — password logins on /auth/login, SSO on its own authorize and callback routes, one identity sync for external users" width="900"/>
</p>

Password logins all go to `POST /auth/login`. A username that matches a
local account is checked against the local password hash first; if that
account has TOTP enabled, the response carries `mfa_required` and a
short-lived `mfa_token` instead of an access token, and the login finishes
at `POST /auth/login/mfa`. Only a username that is not a local account
falls through to the enabled LDAP / RADIUS / TACACS+ providers. OIDC and
SAML never touch `/auth/login`: the browser starts at
`GET /auth/{provider_id}/authorize`, is redirected to the identity
provider, and returns to `/auth/{provider_id}/callback`. Only external
users pass through `sync_external_user()`; a local login never changes
group membership.

A refused sign-in costs one password-hash comparison for every kind of
name: a local account with a wrong password, a local account with no
password, a name with no account, and a directory account. With no
LDAP / RADIUS / TACACS+ provider configured those answers take about the
same time. With providers configured, a local account is answered without
contacting them, so its response is faster than a directory-backed or
unknown name, whose time also includes the round trips to the providers.

## Local auth

- `POST /auth/login` accepts JSON `{username, password}`. Returns
  `{access_token, token_type, force_password_change}`; the refresh token is
  set only as the HttpOnly `spatium_refresh` cookie and is never in the body.
- Passwords are `bcrypt` hashed. New users default `force_password_change=True`
  so the UI redirects them to `/change-password` before they can do anything
  else.
- Access token expires in 15 min. Refresh token expires in 7 days
  (`refresh_token_expire_days` default) and rotates on every use.
- **Absolute session lifetime (#1252).** Refresh slides a session's expiry,
  so an active session would never end. `session_absolute_max_days` (env
  `SESSION_ABSOLUTE_MAX_DAYS`, default 30, `0` = off) caps a session at that
  many days from sign-in: `created_at` is carried across rotations, so
  refreshing never extends it, and a refresh past it is a 401. It applies to
  every sign-in path (local, LDAP, RADIUS, TACACS+, OIDC, SAML), which all
  mint sessions the same way. API tokens are not sessions and are unaffected.
- **Refresh-token reuse detection (#1252).** Presenting a rotated-away
  refresh cookie AFTER the grace window below means a second holder of the
  cookie (RFC 9700 §4.14). The live end of that rotation chain is revoked, so
  neither holder keeps a session, a `session.refresh_reuse_detected` audit row
  is written (result `denied`), and the request gets a 401. If the live end
  cannot be found (the chain's rows are damaged), every live session of the
  account is revoked and the audit row says `chain_broken`. Inside the grace
  window it is treated as two tabs racing, not theft. Trade-off: a client
  that loses a refresh response and retries after more than 10 seconds is
  signed out and must sign in again.
- **Rotation grace window (#2941).** The tabs of one browser share the
  refresh cookie, so two tabs can refresh at the same moment with the same
  cookie. For 10 seconds after a rotation (`ROTATION_GRACE` in
  `backend/app/core/session_rotation.py`) the rotated-away session stands
  for its successor: a refresh presenting the rotated cookie gets a new
  access token for the SAME successor session (no third session and no new
  cookie, since the browser already holds the successor's), and an access
  token minted for the rotated session is still accepted. Concurrent
  refreshes serialize on a row lock, so they land on one successor. After
  the window a rotated cookie is a `401` and its access tokens are refused.
  The grace applies only to a revocation by rotation, recorded in
  `user_session.rotated_at` + `rotated_to_id`; a logout, a force-logout
  from the session viewer, a password change or disabling the account
  revokes the live session, which ends the old cookie and the old access
  token at once, with no grace.
  The API docs' spec route (`GET /api/v1/auth/openapi.json`, #2935), which
  reads the refresh cookie without rotating it, applies the same rule: a
  docs tab holding a cookie another tab rotated within the window still
  loads the schema, and one revoked any other way does not.
  - **The window is anchored to the rotation.** A refresh inside the window
    does not rotate again, so it never moves `rotated_at`; replaying the old
    cookie over and over cannot stretch the 10 seconds. The successor's own
    absolute expiry and idle timeout are checked on every grace answer, and
    a grace refresh does not count as activity.
  - **What a captured cookie is worth.** A refresh cookie captured from a
    rotated session and replayed inside those 10 seconds is answered like
    the browser it came from: with an ordinary 15-minute access token for
    the successor session. That is the trade the window makes, and why it
    is 10 seconds rather than the minute some identity providers allow:
    long enough for a concurrent refresh, and requests already in flight
    with the old access token, to land; short enough that a cookie copied
    out of a rotated session is useless almost at once. Revoking the
    successor (logout, force-logout, a password change) ends that access
    token too, since it names the successor.
  - **Revocation cannot be raced by a rotation.** The bulk revocations lock
    the account's live sessions before revoking them, so a refresh rotating
    one at the same moment either finishes first (and its successor is
    revoked with the rest) or waits and is refused. A force-logout from the
    session viewer follows a row that was rotated after the list was
    fetched to its live successor, however many rotations later, and
    revokes that; a refresh of the same user waits for it, and it waits
    for one already running. When the successor cannot be followed (the
    rows are damaged) it answers `409`, records a `session.revoked` audit
    row with result `failure`, and revokes nothing: reload the list and
    revoke the user's sessions shown there.
- **A password change or an admin reset revokes sessions, not API tokens**
  (#1359). API tokens are long-lived credentials separate from the password,
  so a self-service change (`POST /auth/change-password`) and an admin reset
  (`POST /users/{id}/reset-password`) leave them live: an operator cleaning
  up after a compromise must revoke them too, or access is not cut off. Both
  responses report `api_token_count`, the account's live tokens (active and
  unexpired), which the UI shows after the action. Passing
  `revoke_api_tokens: true` on either request revokes them in the same
  transaction (`api_tokens_revoked` in the response and the audit row, and
  one `api_token` audit row per token); it is off by default because
  revoking silently would break automation that runs on them. To revoke
  without changing a password, `POST /api-tokens/revoke-all` revokes the
  caller's own tokens and a superadmin's `POST /users/{id}/revoke-api-tokens`
  revokes a user's; the account stays active, and the Users page has a
  "Revoke all API tokens" button. Linking an external account to its
  provider (`POST /users/{id}/link-provider`) follows the same rule: it ends
  the sessions, reports `api_token_count`, and takes the same opt-in
  `revoke_api_tokens`. `GET /users` carries `api_token_count` per
  user, as does the `list_users` copilot tool. No copilot tool revokes: that
  is a broad-blast-radius credential write. `backend/app/services/api_token_revocation.py`.
- The `admin` account is seeded on first start: `admin` / `admin` with `force_password_change=True` on Compose and Helm, the installer's web UI password with no forced change on an appliance, and `admin` / `admin` with no forced change on the Codespaces demo.
  Reset the password from the CLI with the one-liner in [Resetting the admin password](../TROUBLESHOOTING.md#resetting-the-admin-password).

### Sign-in throttles

`POST /auth/login` checks three budgets, all kept in Redis, before it looks
at the password. Each refusal is a `429` with the same message, so a refusal
says nothing about whether the account exists.

| Budget | Limit | Keyed by |
|---|---|---|
| Per source | 30 attempts / 60 s (`_LOGIN_RL_MAX` in `app/core/auth_throttle.py`). Shared with `/auth/login/mfa` and the approvals break-glass | The client address: an IPv4 address as itself, an IPv4-mapped IPv6 address (`::ffff:a.b.c.d`) as its IPv4 address, any other IPv6 address as its **/64**. A single host is routinely handed a whole /64, so counting each /128 separately gave it a fresh budget per address |
| Per username | 20 failed passwords / 15 min (`LOGIN_FAIL_MAX_PER_USERNAME`) | The submitted name, whatever its letter case, **whether or not an account has it** |
| Install-wide | 500 failed passwords / 15 min (`LOGIN_FAIL_MAX_GLOBAL`) | Nothing: one counter for the install |

The per-username and install-wide budgets count failures only. The attempt
is spent before the password is checked, so concurrent guesses cannot all
read an under-budget count, and a right password gives it back. A name
already over its own budget is not charged to the install-wide one, so
hammering a single name cannot spend everyone's budget on its own. A
refusal answers `Retry-After` with the seconds left in the window that
refused it, and writes a `login` / `failure` audit row with reason
`login_throttled` and no `user_id`. Set either variable to `0` to turn
that budget off.

These budgets fail **open**: with Redis unreachable every attempt is
allowed, and account lockout plus the second factor are the bounds that
remain. Account lockout (`lockout_threshold`, Settings → Account Lockout) is a
separate, per-account setting kept on the user row, and is off by default.
When it is on, wrong passwords sent together are counted one at a time: the
password is checked first, then the user row is locked and read again, and an
account locked in the meantime is refused whatever the answer was. No more
answers than the threshold are told apart.

**The trade-off: these ceilings are a bounded denial of service.** Anyone
who can reach the sign-in page can spend them on purpose.

- Twenty wrong passwords for a name refuse that name's sign-ins, the right
  password included, for up to 15 minutes. Nothing else is affected.
- Spreading 500 wrong passwords over enough names and addresses refuses
  **every** password sign-in on the install for up to 15 minutes, a
  superadmin's included.

What it buys is a bound on password guessing that no number of source
addresses or invented names escapes. Without it, guessing spread across
many /64s and many names was limited only by how many addresses the
guesser held. The denial is bounded: it ends when the window does, it
does not touch existing sessions, API tokens, or OIDC / SAML sign-in, and
it locks no account. An install that would rather not carry it raises
`LOGIN_FAIL_MAX_GLOBAL` or sets it to `0`. To end a refusal early, delete
the counter in Redis: `login_fail:global`, or `login_fail:user:` followed
by the first 32 hex characters of the SHA-256 of the lower-cased name.

The source address is the one `TrustedProxyMiddleware` resolves (#1221):
`X-Real-IP` when the TCP peer is in `TRUSTED_PROXY_CIDRS`, otherwise the
peer itself. Behind your own reverse proxy, set
`FRONTEND_TRUSTED_PROXY_CIDRS` ([REVERSE_PROXY.md](../deployment/REVERSE_PROXY.md)),
or every client is counted as the proxy and shares one per-source budget.

## TOTP MFA (issue #69)

Local-user 2FA stacks on top of the password flow. As of #408, TOTP
enrolment is also open to external-identity users (LDAP / OIDC / SAML /
RADIUS / TACACS+) — **not for login** (they still authenticate at their
provider), but so an SSO superadmin can re-confirm sensitive reveals
(appliance kubeconfig, pairing codes, agent bootstrap keys, SNMP
community) with a TOTP code, since those reveals demand a credential the
session alone doesn't prove and an SSO account has no local password.

- **Enrolment**: Settings → Security → "Enable MFA" generates a fresh
  TOTP secret stored Fernet-encrypted in the `User.totp_secret_encrypted`
  column (recovery codes in `recovery_codes_encrypted`, `totp_enabled`
  flag flips true only after the first valid code). The
  backend emits the `otpauth://` provisioning URI via
  `pyotp.TOTP(secret).provisioning_uri(...)`; the frontend renders
  the QR code client-side from that URI. The operator scans with
  Authenticator / Authy / 1Password / Bitwarden, enters a 6-digit code
  to confirm enrolment, and the next page shows 10 single-use backup
  codes (persisted hashed). Backup codes are only shown once.
  **Starting an enrolment needs a step-up (#1241, #1354)**, because it
  decides whose authenticator the account trusts from then on. What it asks
  for depends on where the account's password lives:

  | Account | Step-up |
  |---|---|
  | Local | The local password |
  | LDAP / RADIUS / TACACS+ | The password, re-verified against **that account's own provider** (`user.auth_provider_id`). The provider's own authenticate function runs, so its backup servers and fail-over apply; the answer must resolve to the same external id the account is linked on, so the same password for a different directory account proves nothing. A wrong password spends the step-up budget below. A directory that does not answer is `503` and spends nothing |
  | OIDC / SAML | A **forced re-authentication at its own IdP**: `POST /auth/mfa/enroll/reauth` returns the IdP URL (`prompt=login` + `max_age=0` for OIDC, `ForceAuthn="true"` for SAML, which also asks for password authentication) and the Account page navigates there. The callback is the provider's ordinary callback URL, so nothing changes at the IdP, and tells itself apart by a `purpose` in the signed flow token. The OIDC ID token must carry an `auth_time` no earlier than the flow's start (30 s of skew allowed) and not in the future, and a token with no `auth_time` is refused; the SAML Assertion's `AuthnInstant` gets the same test and is spent once like a login's, and must not name an automatic sign-in (below). The IdP's subject must be the account's own. The result is a **single-use proof** in Redis (5 minutes, `GETDEL`) bound to the user and the sign-in, and `enroll/begin` takes it. A callback signs nobody in |
  | An external account whose provider is turned off | Nothing is enough. `enroll/begin`, `enroll/reauth` and `enroll/verify` answer `403` until the provider is on again, and a re-authentication that comes back after it was turned off proves nothing. An enrolment already started stays pending and can be finished if the provider is back before it expires. An authenticator set up earlier is not touched |
  | An external account whose provider is deleted, or of a type that can do neither | A sign-in within the last 10 minutes (`MFA_ENROL_SIGN_IN_WINDOW`): the session's `created_at`, which a token refresh carries forward rather than restamps, so a stolen session cannot refresh its way into looking recent; a request with no session (an API token) fails closed. This is the only place the window survives, because such an account cannot sign in again either |

  **A SAML re-authentication must be one the user took part in.** The step-up
  refuses a Response whose authentication context class (in the signed
  Assertion) says the IdP signed them in without their doing anything:

  | `AuthnContextClassRef` | What it says |
  |---|---|
  | `urn:oasis:names:tc:SAML:2.0:ac:classes:Kerberos` | A Kerberos ticket from signing in to the machine (also [Entra ID's Windows integrated authentication](https://learn.microsoft.com/en-us/entra/identity-platform/single-sign-on-saml-protocol), and Shibboleth's SPNEGO default) |
  | `urn:federation:authentication:windows` | Windows integrated authentication ([AD FS](https://learn.microsoft.com/en-us/previous-versions/adfs-2.0/hh599318(v=msdn.10)), Entra ID) |
  | `urn:oasis:names:tc:SAML:2.0:ac:classes:PreviousSession` | A session from earlier |
  | `urn:oasis:names:tc:SAML:2.0:ac:classes:InternetProtocol` | The client's address alone |

  Every other class is accepted, as is a Response that names none: `Password`
  and `PasswordProtectedTransport`, the MFA classes, `unspecified`, an IdP's
  own URI, and the certificate and smart-card classes (`X509`, `TLSClient`,
  `Smartcard`, `SmartcardPKI`, `SoftwarePKI`), which may take a PIN. An IdP
  that picks a certificate without asking is therefore accepted too. A refusal
  shows on the Account page and audits `mfa.enrol_reauth` / `denied` with
  `automatic_sign_in` and the class. To let such a user enrol, require a
  password or another step they perform for this application at the IdP.
  Signing in is not affected: it takes whatever class the IdP names.

  The proof is bound to the sign-in (its `created_at`), not to the
  `UserSession` row, because the return trip reloads the SPA and its
  refresh rotates the row. Another sign-in of the same user cannot take
  it, and a replayed callback (the same `state` + code, or the same
  Response) leaves no second one. A hijacker who shares the victim's
  refresh cookie shares the sign-in, so the proof's protection is the IdP
  login itself: they cannot produce it, only race the user to a proof the
  user just made. Redis down is `503` (the step-up fails closed), and a
  re-authentication that does not complete audits `mfa.enrol_reauth` /
  `denied` with the reason. `GET /auth/mfa/status` reports which step-up
  applies (`enrol_requires`: `password`, `provider_password`,
  `provider_reauth` or `recent_sign_in`), the provider's name
  (`enrol_provider_name`), and for the window fallback whether the current
  sign-in is still recent (`enrol_sign_in_recent`,
  `enrol_sign_in_window_minutes`). A refused attempt answers `403` and is
  audited as `mfa.enrol_begin` / `denied`. Wrong answers to any MFA step-up
  (begin, the first code at verify, disable, regenerate recovery codes)
  count toward the per-account limit described under
  **Password checks inside a session** below. A wrong answer at verify,
  disable or regenerate answers `403`, never `401` (the console reads a
  `401` as an expired session and resubmits, which spent two attempts on one
  typo, #1371). The budget lives in Redis and, unlike the login throttle,
  fails **closed**: while Redis is unreachable these step-ups answer `503`
  with `Retry-After: 60`.
  **A started enrolment lasts 15 minutes (#1354).** Verify refuses an older
  one (`400`) and discards it; sign-out, a password change and an admin
  password reset discard one too, and `GET /auth/mfa/status` reports `enrolment_pending` only while it
  is still valid. Its start time is the candidate secret's own Fernet
  timestamp, since begin encrypts a fresh secret every time it runs. An
  abandoned enrolment used to stay open indefinitely to code guesses from
  any of the user's sessions, and a hit turned MFA on with a secret the user
  never saw. The
  account lockout counts wrong sign-in answers, not step-up answers, so
  nothing else would bound the guessing; an outage pauses MFA changes and
  leaves sign-in alone.
- **Password checks inside a session**: every password check inside a
  session follows the same attempt limit and audit rule. One per-account
  budget of 5 wrong answers per 15 minutes is shared by:

  | Check | A wrong answer | Audit action (`denied`) |
  |---|---|---|
  | Change password (`POST /auth/change-password`) | `400` | `change_password` |
  | Appliance delete and permanent delete | `403` | `appliance.delete_denied`, `appliance.permanent_delete_denied` |
  | Factory reset | `401` | `factory_reset_denied` |
  | The operator step-up (secret reveals, API token mint and edit, superadmin grants, [backup and restore](SYSTEM_ADMIN.md#what-asks-you-to-confirm-again)) | `403` | the endpoint's own |
  | Approval-control break-glass | `403` | the break-glass row |
  | MFA enrolment begin, disable, recovery-code regeneration | `403` | `mfa.enrol_begin`, `mfa.disable`, `mfa.recovery_regenerate` |
  | MFA enrolment verify (the first code) | `403` | none |
  | A provider test with a user name and password (LDAP), saved or unsaved | `200` with `ok: false` | `test` on `auth_provider` |

  Once the budget is spent each of them answers `429` with `Retry-After`,
  without checking anything. An attempt is claimed before the answer is
  checked and stays counted only if it was wrong, so right answers cost
  nothing and no more than five wrong ones are checked, however many requests
  arrive together. A request that arrives while the checks already in
  progress fill the budget waits for them, so several confirmed requests sent
  at once with the right answer all pass; if they do not finish within 30
  seconds it is answered `503` with `Retry-After: 5`. A waiting request keeps
  its database connection, so when the checks ahead have not finished for 5
  seconds (a slow directory, for example), only 10 requests per API process go
  on waiting and the rest get the same `503` at once. A refusal carries its reason in
  `detail`, for example `{"detail": "Too many incorrect attempts. Try again in
  15 minute(s)."}`; a script should honour `Retry-After` and send the password
  no sooner. A request with no answer at all spends nothing. An API token of the account spends the same
  budget as its sessions. The forced change at first sign-in is a change
  password like any other: the screen shows how long to wait, and sign-in
  itself is not affected. A new password the policy refuses, sent with the
  right current one, spends nothing. An account with no local password is
  refused by change password, appliance delete and factory reset as before,
  without spending anything. While Redis is unreachable all of these answer
  `503`, the forced change included.
- **Login flow**: when MFA is enabled, the `POST /auth/login` response
  carries a short-lived **pre-token** instead of the full access token.
  The UI prompts for either a 6-digit TOTP code or a backup code and
  exchanges the pre-token via `POST /auth/login/mfa` for the
  real `{access_token, ...}` body, with the refresh token set as the `spatium_refresh` cookie. Backup codes are
  invalidated on use.
- **MFA attempt limits**: `POST /auth/login/mfa` checks three bounds
  before it looks at the code, and a TOTP code and a backup code are
  treated the same by all three.
  - **Account lockout (#71).** A locked account gets the same 403 as at
    `/auth/login`, so a correct code cannot finish the sign-in or clear
    the lock. Wrong codes count towards the lockout counter like wrong
    passwords.
  - **Per-account MFA budget**, on whether or not lockout is enabled:
    5 wrong codes within 15 minutes (`MFA_FAIL_MAX` /
    `MFA_FAIL_WINDOW_MINUTES` in `app/services/account_lockout.py`) and
    the MFA step answers 429 with `Retry-After` until 15 minutes after
    the last counted failure. Refused attempts are not counted, so
    waiting is enough. It is stored on the user row
    (`mfa_failed_count`, `mfa_last_failed_at`), read under a row lock,
    and so holds when Redis is unavailable. A successful sign-in or an
    admin unlock (`POST /users/{id}/unlock`) resets it.
  - **Per-challenge budget.** One pre-token accepts at most 3 wrong
    codes (`MFA_CHALLENGE_FAIL_MAX` in `app/core/auth_throttle.py`) and
    is single-use on success; after either, sign-in starts again at the
    password. This one is kept in Redis and is skipped when Redis is
    down; the per-account budget is the bound that still applies.

  Refusals are audited as `login` / `failure` rows with reason
  `account_locked`, `mfa_attempts_exhausted` or `mfa_challenge_spent`,
  and the wrong code that uses up the per-account budget also writes an
  `account.mfa_attempts_exhausted` row. No code, recovery code or
  pre-token is ever written to the audit log or the logs.
- **Disable**: a user clears their own MFA via `POST /auth/mfa/disable`
  (local users supply their password AND a current TOTP code;
  password-less external-auth users supply just the current TOTP code).
  The action lands in the audit log (`action="mfa.disabled"`) and the
  user can re-enrol from scratch.
- **Reset by a superadmin (#7260)**: for someone who lost their
  authenticator and recovery codes. **Users** → the *Reset second factor*
  button on an account with MFA on, or
  `POST /users/{id}/reset-mfa` (`204`). It removes the authenticator
  secret, the recovery codes, any unfinished enrolment and the MFA
  wrong-code budget, ends the user's sessions as an admin password reset
  does, and writes a `user.mfa_reset` audit row (no secrets). API tokens
  keep working, and a sign-in lockout is cleared separately (*Clear
  lockout*).
  - Superadmin only, and always behind the caller's own step-up
    (`stepup_password`, or `stepup_totp_code` for an account without a
    password). A role that grants user management is not enough. An API
    token works only if it has no scope limit and no resource binding (any
    scoped token is refused `403`), and it still needs the owner's step-up.
  - Not for your own account (`400`): turn it off under Account, which
    asks for a current code.
  - Works for external accounts too (their authenticator is only used to
    re-confirm), and for disabled ones, which stay disabled. An account
    with nothing to remove answers `409` and writes no audit row.
  - There is no platform setting that requires a second factor, so after a
    reset a local user signs in with the password alone. What still needs
    one (the step-up of an account without a password) asks for a new
    enrolment, behind the usual step-up.
  - The two-person approval module does not cover it (it covers deletes
    and feature modules), and the Operator Copilot has no tool for it.
  - If no superadmin can sign in, do it on the host: see
    [Resetting a second factor on the host](../TROUBLESHOOTING.md#resetting-a-second-factor-on-the-host).
    The password stays as it is. To set a new one as well, use
    `python -m app.core.recover_admin`: see
    [Resetting the admin password](../TROUBLESHOOTING.md#resetting-the-admin-password).
- **A stored factor that can no longer be decrypted** (the install's
  encryption key changed) answers `409` at sign-in, disable, code
  regeneration and the step-up of an account without a password, naming the
  reset above and the host recipe. It counts as no failed attempt. Recovery
  codes are under the same key.
- **Re-confirming sensitive reveals (#408)**: the secret-reveal
  endpoints (agent keys / SNMP community / appliance kubeconfig / pairing
  codes / block-sync and firewall-feed secrets) re-verify the operator right
  before handing back the cleartext, through the shared operator step-up
  (`app.api.stepup.require_operator_stepup`, #1413), so a wrong answer
  spends the same per-account budget as every other step-up and each
  refusal is audited under the endpoint's own `*_reveal_denied` action.
  The approvals break-glass keeps its own audit row and account-lockout
  count but passes the same budget gate. A **local
  user proves their password**; a **password-less external-auth user
  proves a current TOTP code** (so they must enrol MFA first, hence the
  open enrolment above). TOTP is deliberately **not** accepted in lieu of
  a local user's password — that would make the reveal step-up only as
  strong as the enrolment gate, rather than the password it exists to
  demand. Disable / regenerate-recovery-codes
  follow the same shape (password for local, TOTP-only for SSO).
- **Actions that mint a credential need the same step-up (#1355)**: reading
  an auth provider's secrets (`POST /auth-providers/{id}/secrets`, which was
  a GET with no step-up), creating a superadmin or promoting an account to
  one, resetting a superadmin's password, and minting an API token. Each
  hands out something that outlives the session or passes every later
  step-up, so without it the reveal step-up protected nothing from a stolen
  session: it could mint itself a credential and reveal anything. The body
  carries `stepup_password` / `stepup_totp_code` (`password` / `totp_code` on
  the secrets reveal). Wrong answers spend the per-account step-up budget
  (fails closed; an omitted answer is refused without spending it), a refusal is `403`, and every attempt is audited with the
  method used (`stepup_method`). Once the budget is spent the step-up
  answers `429` with `Retry-After` set to the time left on the block, and
  that refusal is audited too (`error_detail: stepup_blocked`, #1413). An account
  that signs in through a directory or SSO has no local password: it must set up
  an authenticator before it can do anything that needs the step-up, or a local
  admin does it.
- **So do approving an appliance and opening up the appliance hosts.**
  `POST /appliance/appliances/{id}/approve` and `…/reauthorize` ask, because an
  approved appliance is handed the install's agent keys. `PUT /settings` asks
  when the request adds an SSH key, loosens SSH access (password sign-in or
  root login switched on, the source restriction switched off, the allowed
  networks widened or emptied, the port changed) or changes the package
  sources, their origins, signing keys or credentials, the proxies, or whether
  APT is managed. Removing or renaming a key, tightening SSH, switching
  unattended upgrades or their automatic reboot on or off, their package
  blocklist and reboot time, sending the stored values back unchanged and every
  other setting do not ask. One change that asks makes the whole save ask. A
  credential written out in the request (an APT password, or one inside a proxy
  or source URL) always asks, even when it is the stored one. The Copilot cannot
  approve an appliance, since a proposal has nowhere to take the answer. The
  SSH keys an appliance reports from its installer are imported only once it is
  approved.
- **So does granting superadmin through a group (#1412).** A user is also
  a superadmin when one of their groups holds a role carrying `*` / `*`, or
  a live `*` / `*` time-bound grant. So the step-up is required by any
  group create / edit, role edit or time-bound grant that would make someone
  a superadmin who is not one: adding a member to such a group, giving such
  a role to a group with members, adding `*` / `*` to a role groups already
  hold, or a `*` / `*` grant. The check is on the effect, computed before
  anything is written (`app.services.superadmin_grant`), so an edit that
  touches only existing superadmins needs none, and one that reaches fifty
  users needs one. Full rights that a group holds only through time-bound
  grants lapse, so a longer `*` / `*` grant, or a `*` / `*` role given to that
  group, is judged as if it held none and asks for the time it adds. Superadmin status here ignores `is_active`: judged the
  active-only way, a stolen session could disable a role-only superadmin,
  reset its password with no step-up, and re-enable it. The dialogs learn
  that a step-up is needed from the server — a `403` carrying
  `X-Stepup-Required: true` — then ask for it and resubmit. The Copilot's
  temporary-access proposal refuses such a grant, since a chat Apply cannot
  ask for a password. An auth-provider group mapping that targets a
  superadmin group needs it too (#1476): it grants nothing at once, but the
  next sign-in from any account in the external group becomes a superadmin,
  and who that is cannot be known when the mapping is saved. So the check
  there is on the target group: creating such a mapping, re-pointing one at
  such a group, or renaming the external group of one that targets it. A
  priority change needs none, since every matching mapping applies. The other
  order asks too: a group that any provider mapping targets, a disabled
  provider's included, counts as populated, so giving it `*` / `*` needs the
  step-up before anyone has signed in to it.

  Two more changes decide who holds superadmin and ask as well. Editing a
  provider asks when one of its mappings feeds a group granting `*` / `*`, or
  an account linked to it holds superadmin, and the edit changes who signs in
  through it: its connection or attribute settings, its secrets, turning it on,
  or letting it create accounts (`app.services.provider_sign_in` lists the
  fields; timeouts, retries and profile fields ask nothing).
  Linking a superadmin account to a provider asks, as resetting its password
  does. An administrator without a local password needs an enrolled
  authenticator for these; turning a provider off asks nothing. If no
  superadmin can confirm while a directory is broken, sign in with a local
  superadmin ([recovery](../TROUBLESHOOTING.md#resetting-the-admin-password)).

  LDAP, RADIUS and TACACS+ providers are also [tried in order](#provider-priority)
  with whatever was typed at sign-in, so one placed ahead of another receives
  it first. Once any mapping of one of them feeds a group granting `*` / `*`,
  or any account that signs in with a directory password holds superadmin,
  these ask too, whichever provider is edited:

  - adding an enabled LDAP, RADIUS or TACACS+ provider, at any priority;
  - turning one on;
  - changing the connection, attribute settings or secrets of one that is on;
  - changing the order the enabled ones are tried in, by priority or by a
    rename that moves a name past another at the same priority. Moving a
    provider behind counts, since it moves the other one ahead.

  Turning a provider off or deleting it asks nothing, so a broken directory can
  always be taken out. The providers after it move up, and they were already
  set up to be tried. While no directory account or mapping reaches superadmin,
  none of this asks. A restored backup brings its providers and their order as
  they were saved.

### The last way in (#7375)

No change may take the install from having a superadmin who can sign in to
having none. "Can sign in" means an active account that holds superadmin by the
flag or a `*` / `*` role (not only a time-bound grant) and either has a local
password, or is linked to a provider that is on and has a group mapping that
can still give the right at the next sign-in.

These are refused with `409`, naming the way out (make a local account a
superadmin first): deleting, disabling or demoting an account; changing a
group's members or roles, or deleting it; editing or deleting a role; turning a
provider off or deleting it; deleting a mapping or pointing it at another group;
linking an account to another provider; and a factory reset of users, groups and
auth providers. Where a local superadmin exists, a broken provider is still
turned off with no question.

The check reads the database only and never asks a provider. It cannot know
whether the provider answers, whether it still accepts the person, or whether it
still reports the external group a mapping names. So two edits that may or may
not work ask first when every superadmin who can sign in depends on them: a
provider's connection, attribute or secret change, and a new external group name
on a mapping. The answer is `409` with `code: "sign_in_risk"`; the dialog asks
again, and an API caller repeats the request with
`acknowledge_sign_in_risk: true`.

An install already without such a superadmin is not held back: changes that do
not make it worse are allowed. A sign-in itself (which replaces an external
account's groups) and a restore (which brings back the archive's accounts) are
not checked.

## External identity providers

All providers are configured at runtime from `/admin/auth-providers`. The
`AuthProvider` row carries:

| Column | Type | Notes |
|---|---|---|
| `id` | UUID | |
| `name` | str | Display name shown on the login page. |
| `type` | str | `"ldap"`, `"oidc"`, `"saml"`, `"radius"`, or `"tacacs"`. |
| `is_enabled` | bool | Disabled providers are skipped at login. |
| `priority` | int | Lower = tried first (password-flow fallthrough). |
| `auto_create_users` | bool | Create missing users at first login. |
| `auto_update_users` | bool | Update email / display name on every login. |
| `config` | jsonb | Public config (see per-provider fields below). |
| `secrets_encrypted` | bytes | Fernet-encrypted secrets dict. |

**Secrets at rest.** Everything in `secrets_encrypted` is wrapped with
Fernet. New writes use `settings.credential_encryption_key` (a random key,
independent of `SECRET_KEY`) when it is set. The key derived as
`SHA-256(secret_key)` is always a **read** fallback while a dedicated key is
set, so values written before it existed still decrypt, and it is the only key
when none is set, so a deploy that only sets `SECRET_KEY` still works (the api
logs a `credential_encryption_key_not_set` warning, since anyone who can recover
`SECRET_KEY` can then open every stored secret). To move existing values onto
the dedicated key run `python -m app.core.rotate_credential_key` (see
[Moving stored credentials onto a dedicated key](../deployment/DOCKER.md#moving-stored-credentials-onto-a-dedicated-key)).
When the Helm chart or the appliance adds the key to an install that is
already running, it also stamps `CREDENTIAL_KEY_SINCE` with that release: while
the api runs that release it reads the key but keeps writing under the derived
one, because the rollout can still have pods (the previous image, or ones
started before the Secret had the key) that cannot read it. Writes move onto
the key from the next release, and the rotation command refuses until then
(override with `CREDENTIAL_KEY_SINCE=` in its environment once every api,
worker and beat pod has restarted).
See `backend/app/core/crypto.py`.

**Group mappings.** Each provider owns a list of `AuthGroupMapping` rows
(`external_group` → `internal_group_id`). The unified sync in
`backend/app/core/auth/user_sync.py` resolves the user's provider-reported
groups case-insensitively and **rejects the login if no mapping matches**.

**An external account belongs to one provider** ([#1235](https://github.com/spatiumnorth/spatiumddi/issues/1235)).
`user.auth_provider_id` records it, and a login matches on
`(auth_provider_id, external_id)`: the LDAP DN, OIDC `sub`, SAML `NameID`,
or `<provider id>:<username>` for RADIUS / TACACS+ (compared without regard
to letter case, see below). It used to match on
`(auth_source, external_id)`, and `auth_source` is the provider's *type*,
so with two LDAP domains or two OIDC IdPs configured a subject from the
second signed in as the first one's user of the same name, superadmin flag
included. Two providers of one type are two authorities; an identifier from
one says nothing about the other.

In order, a login through provider P as subject S with username U:

1. signs in as the account linked to P with external id S;
2. else claims the account an administrator linked to P
   (`POST /users/{id}/link-provider`), or created for P
   (`POST /users` with `auth_provider_id`, #1291), whose username is U and
   which has not signed in since;
3. else, for an account from before `auth_provider_id` existed (NULL, same
   type, external id S), refuses with `account_link_required` until an
   administrator links it. The login never links such an account itself:
   one provider of the type existing *now* does not show that only one ever
   did, and a deleted provider's accounts kept their identifiers in
   released builds;
4. else refuses with `username_collision` if any other account holds U, in
   any letter case;
5. else provisions a new account under P (if `auto_create_users`).

**Values an account cannot hold.** A subject or DN over 255 characters, a
user name over 150 or a display name over 255 is refused (`unusable_value`),
never cut: two people could then become one account. The user name is checked
only when an account is created, and the display name only when it would be
written. An email that does not fit is left empty. At the OpenID Connect
callback a user name, subject or display name claim that is not text or a
whole number, or a groups claim that is not a string, list or object, ends on
the sign-in page with `oidc_exchange_failed`.

**RADIUS and TACACS+ names and letter case.** These two protocols return no
identifier for a person, so the name typed at the sign-in form is the key,
and a directory such as Active Directory takes it in any letter case. **Two
spellings are one person when they differ only in letter case, one letter for
one letter** (`kim` and `KIM`, `müller` and `MÜLLER`; but `strauß` and
`strauss`, or a Turkish `ı` and `i`, are different people). Such spellings are
one person of that provider, at all of steps 1 to 3, and sign in to the one
account. The account keeps the name it was created with. The check that stops a
**new** account taking an existing name (steps 4 and 5) is wider on purpose and
refuses `strauss` beside `strauß` too.
Realm and domain forms (`kim@realm`, `REALM\kim`) are still separate names.
LDAP, OIDC and SAML keys are what the directory returns and are compared
exactly.

An install can hold several accounts for one person, one per spelling used
before this rule. While **any** of them is disabled, a sign-in under any
spelling is refused as a disabled account. Otherwise the oldest one is used,
whatever spelling was typed, and the others are no longer signed in to (their
open sessions and API tokens stay until they are disabled or deleted). To
tidy up:

1. On the Users page, find the accounts of that provider whose names differ
   only in letter case. A refused sign-in's audit row links to the disabled
   account and, where the person has several, lists the disabled ones
   (`disabled_accounts`).
2. To keep the person out, leave one disabled. Nothing else is needed.
3. To let the person in, delete the duplicates and re-enable the account you
   keep (or delete them all, and the next sign-in makes a new one if the
   provider auto-creates).

`POST /users/{id}/link-provider` answers `409` rather than give one person a
second account on the provider.

On the password grant (LDAP / RADIUS / TACACS+), a refusal at step 3 or 4
does not end the login: the next provider by priority still gets its turn,
so an account owned by a lower-priority provider is not locked out by a
higher-priority one that also accepts the same username and password.

An account is **never adopted by username alone**, whatever its source. So
a user whose identifier at the provider changed — an LDAP DN after an OU
move — is refused until an administrator links the account again from
**Users → Edit → Sign-in provider**. Linking clears the stored identifier,
and the next sign-in through that provider as the account's username claims
it; the link also revokes every session the account holds. Deleting a
provider clears its accounts' identifiers as well as their provider, so a
new provider of the same type issuing the same `sub` / DN never adopts one
— they wait for an administrator's link. Deleting a provider also revokes
those accounts' sessions, takes the same opt-in `revoke_api_tokens` (query
parameter) for their API tokens, which otherwise keep working (the `204` carries `X-API-Tokens-Revoked` / `X-API-Tokens-Live` headers), and is refused (`409`) for the administrator whose
own account signs in through it. A local account cannot be linked: it has a password, and linking it
would hand it to whoever holds the same username at the provider. The
upgrade attributes existing accounts where it can prove the provider (a
RADIUS / TACACS+ external id names it; an LDAP / OIDC / SAML account is
attributed when its type has exactly one provider, the account was created
after that provider, and no other provider that may have been of its type
was deleted after the account was created, read from the `audit_log`
`create` / `delete` rows; an audit log missing the survivor's own `create`
row, as after a restore without it, attributes nothing), and leaves the rest
for an administrator. A
**disabled** provider still counts as a provider of its type: with one
enabled and one disabled LDAP provider, the upgrade links no LDAP account. They show an **unlinked** chip on the Users page, and
`list_users` reports their `auth_provider` as null.

### LDAP

Driver: `backend/app/core/auth/ldap.py` (`ldap3`).

Flow per login:
1. Bind as the service account (`config.bind_dn` + `secrets.bind_password`).
2. Search under `config.user_base_dn` using
   `config.user_filter` (must contain the `{username}` placeholder).
3. Bind as the returned DN + the user's password to verify credentials.
4. Extract groups from the `memberOf` attribute (or `config.attr_member_of`).

Key config fields:

| Field | Default | Notes |
|---|---|---|
| `host` | — | FQDN or IP of the primary directory. |
| `port` | 636 (SSL) / 389 | |
| `backup_hosts` | `[]` | List of `"host"` or `"host:port"` entries. Bracketed IPv6 (`[::1]:389`) allowed. |
| `use_ssl` | `true` | `ldaps://` on port 636. |
| `start_tls` | `false` | Upgrade a plain connection to TLS before the bind; no password is sent unless that succeeds. Ignored with `use_ssl`. |
| `bind_dn` | — | Service account DN. |
| `user_base_dn` | — | Search base for user lookups. |
| `user_filter` | `(&(objectClass=user)(sAMAccountName={username}))` | Must contain `{username}`. |
| `attr_username` / `attr_email` / `attr_display_name` | `sAMAccountName` / `mail` / `displayName` | |
| `attr_member_of` | `memberOf` | |
| `tls_ca_cert_file` | — | Container path to a custom CA. |

### OIDC

Driver: `backend/app/core/auth/oidc.py` (`authlib`).

Flow:
1. Login page calls `GET /auth/{provider_id}/authorize` — 302 redirects to
   the IdP's authorization endpoint with a signed-JWT state+nonce cookie
   (`oidc_flow`).
2. IdP redirects back to `/auth/{provider_id}/callback` with an authorization
   code.
3. Backend validates the state+nonce cookie, exchanges the code, validates
   the ID token via `authlib.jose` (discovery + JWKS cached), and redirects
   to `/auth/callback#token=…&refresh=…` on the frontend.
4. Frontend's `LoginCallbackPage` consumes tokens from the URL hash and
   routes into the app.

Key config fields:

| Field | Notes |
|---|---|
| `discovery_url` | e.g. `https://accounts.google.com/.well-known/openid-configuration` |
| `client_id` | From the IdP. |
| `scopes` | Array. Defaults to `["openid", "profile", "email"]`. |
| `claim_username` / `claim_email` / `claim_display_name` / `claim_groups` | Claim names to pull from the ID token. |

Secrets: `client_secret`.

### SAML

Driver: `backend/app/core/auth/saml.py` (`python3-saml`).

Flow:
1. Login page calls `GET /auth/{provider_id}/authorize` — builds an
   HTTP-Redirect `AuthnRequest` and 302s to the IdP's SSO URL.
2. IdP POSTs the `SAMLResponse` back to `/auth/{provider_id}/callback`
   (ACS endpoint). The Assertion must be signed; it may also be encrypted to
   the SP certificate (below).
3. Backend consumes the assertion and redirects to `/auth/callback#token=…`.
4. `GET /auth/{provider_id}/metadata` returns SP metadata XML so admins
   can register SpatiumDDI at the IdP. It advertises one endpoint, the ACS
   above (HTTP-POST), and carries no `validUntil`, so a saved copy does not
   expire.

A sign-in's `AuthnRequest` asks for no authentication context: how the user
proves who they are (password, MFA, Kerberos, a certificate) is the IdP's
policy. SpatiumDDI does not read the context a Response names.

**The one exception is the re-authentication before MFA enrolment** (see the
step-up table above). Its request asks for password authentication
(`RequestedAuthnContext` `PasswordProtectedTransport`, exact) along with
`ForceAuthn`, as earlier releases did for every request. An IdP that cannot do
that for the user answers `NoAuthnContext`: the Account page says so, the audit
log has `mfa.enrol_reauth` / `denied` with `password_sign_in_unavailable`, and
signing in is not affected. Allow password authentication for this application
at the IdP to let such a user enrol.

**Providers configured before this.** Earlier releases asked for password
authentication at every sign-in. The IdP now chooses the method, so one such as
AD FS or Entra ID may use Windows integrated authentication, a certificate or a
passwordless method where it showed a password form before. If users must type
a password or pass MFA to sign in, set that in the IdP's policy for this
application. A provider that already had an SP certificate and matching key now
also advertises an encryption key, so an IdP that reloads the metadata may
start encrypting assertions.

**No single logout.** SpatiumDDI does not take part in SAML single logout
(SLO): its metadata advertises no `SingleLogoutService`, it sends no
LogoutRequest, and signing out of SpatiumDDI ends only its own session. A
logout at the IdP does not end a SpatiumDDI session, which lasts until it
expires or the user signs out (#1420: the metadata used to advertise an
`/auth/{provider_id}/slo` endpoint that no route served).

Key config fields:

| Field | Notes |
|---|---|
| `idp_metadata_url` | Optional — backend can pull IdP details automatically. |
| `idp_entity_id` / `idp_sso_url` / `idp_slo_url` | Set these when you don't provide a metadata URL. `idp_slo_url` is stored but not used: see "No single logout" above. |
| `idp_x509_cert` | Base64 or PEM — used to verify the assertion. Several PEM blocks, one after the other, are all trusted, for an IdP signing-key rollover. A block that does not load is refused at save. |
| `sp_entity_id` | Defaults to the app URL. |
| `sp_x509_cert` | Optional, PEM. With its private key in `secrets`, the SP metadata offers it for signing and encryption, and the IdP may encrypt assertions to it. Unencrypted assertions stay accepted. |
| `nameid_format` | `emailAddress` (default) or `persistent`: the NameID asked for in the `AuthnRequest` and the metadata. |
| `attr_username` / `attr_email` / `attr_display_name` / `attr_groups` | SAML attribute names. |

Secrets: `sp_private_key` (PEM, optional — the unencrypted RSA key of
`sp_x509_cert`, to decrypt encrypted assertions; a key that does not match the
certificate is refused at save). SpatiumDDI does not sign its requests.

**The IdP must release a stable NameID.** The NameID is the account's key at
its provider (`external_id`), so it must name the same user on every
sign-in: `persistent` or `emailAddress`, as `nameid_format` asks. A
**transient** NameID is new each time and is refused at the ACS with a
message saying so; without that refusal the first sign-in would create an
account that every later one is refused, since its username is then taken
and an account is never adopted by username.

**Changing `nameid_format` on a provider that has users locks their accounts
out.** The IdP then sends a different identifier, no account matches it, and
the next sign-in is refused with `username_collision` (or, if the username
changes too, a second account is created). An administrator links each account
to the provider again from **Users → Edit → Sign-in provider**. Give the IdP
the new SP metadata as well. With a `persistent` NameID, set `attr_username`:
the default, the NameID itself, is an opaque string.

**When a sign-in is refused**, the login page says only which kind of refusal
it was; the reason is in the audit log (`login`, result `error`) and the api
log. `saml_idp_refused`: the IdP answered with a failure; `idp_status` holds
its status codes, the second one usually saying why (`InvalidNameIDPolicy`,
`AuthnFailed`, ...). `saml_response_unreadable`: the Response did not decrypt,
or names no user (no NameID). `saml_assertion_rejected`: a check failed
(signature, audience, destination, timestamps, replay).

**"Test" with `idp_metadata_url`** reports the identity provider whose entity
ID is `idp_entity_id` — a federation aggregate lists many — with the SHA-256
fingerprint of each of its signing certificates. It fails if the metadata does
not list that entity ID, or lists several and none is configured.

**SAML needs HTTPS with any hosted IdP.** Step 2 above is a *cross-site
POST*: the browser is on the IdP's origin and submits the assertion to
SpatiumDDI. The short-lived `saml_flow` cookie set in step 1 — which
binds the assertion to the browser that started the flow — only rides
that POST when it is marked `SameSite=None`, and browsers honour
`SameSite=None` only when the cookie is also `Secure`. A `Lax` cookie is
withheld from every cross-site POST, which is what made all logins
against a hosted IdP fail with `error=saml_state_missing`
([#873](https://github.com/spatiumnorth/spatiumddi/issues/873)). Note the
contrast with OIDC, whose flow cookie is legitimately `SameSite=Lax`:
the OIDC provider returns the browser with a cross-site **GET**
redirect, which Lax permits.

The cookie policy is therefore picked per deployment, from the external
URL's scheme:

| External URL | Flow cookie | Works with |
|---|---|---|
| `https://…` | `SameSite=None; Secure` | any IdP |
| `http://…` | `SameSite=Lax` | only an IdP sharing SpatiumDDI's registrable domain (its POST is same-site) |

`SameSite=None` cannot be used over plain HTTP at all — the browser
drops such a cookie at *set* time — so HTTP keeps Lax rather than
losing the same-site case too. When that Lax cookie does not come back,
the ACS reports `/login?error=saml_requires_https` instead of
`saml_state_missing`, because on an HTTP deployment a missing cookie is
the signature of a cross-site IdP and the fix is TLS, not a retry.

The URL whose scheme decides all this is the admin-set **External URL**
(Settings → Application → Branding & URL, `platform_settings.app_base_url`) when configured,
otherwise the incoming request URL — the same value the SP metadata
advertises as the ACS, i.e. the origin the IdP actually posts to.
**Behind a TLS-terminating proxy, set the External URL to the public
`https://` address.** Relying on `X-Forwarded-Proto` alone is not enough:
the frontend container's nginx only keeps the `https` an outer terminator
sent when that terminator is listed in `FRONTEND_TRUSTED_PROXY_CIDRS` (unset, it
trusts no proxy and writes its own scheme, so the request looks like plain
HTTP to the API and the SP metadata would advertise an `http://` ACS URL).
The api logs `sso_external_url_not_set` whenever it falls back. See
[REVERSE_PROXY.md](../deployment/REVERSE_PROXY.md). The forwarded header does carry the real scheme where
nginx itself terminates TLS: DOCKER.md Option C, and the Helm chart's
TLS-enabled frontend.

### Shibboleth Identity Provider

Tried with Shibboleth IdP 5.3.0. SpatiumDDI needs an HTTPS **External URL**
(Settings → Application → Branding & URL) first: the SP entity ID and the
reply URL are built from it.

#### In SpatiumDDI

Make a key pair for SpatiumDDI, so the IdP can encrypt assertions to it (the
IdP does so by default):

```sh
openssl req -x509 -newkey rsa:3072 -nodes -days 3650 \
  -subj "/CN=ddi.example.edu" -keyout sp.key -out sp.crt
```

Admin → Auth Providers → Add Provider → SAML 2.0.

| Field | Value |
|---|---|
| IdP entity ID | your IdP's `entityID` |
| IdP SSO URL | `https://idp.example.edu/idp/profile/SAML2/Redirect/SSO` |
| IdP signing certificate | the content of `credentials/idp-signing.crt`. During a key rollover, the old and the new block one after the other |
| SP certificate | the content of `sp.crt` |
| Secrets: SP private key | the content of `sp.key` |
| NameID format | `Email address`, or `Persistent` (see below) |
| Attribute: username | `urn:oid:0.9.2342.19200300.100.1.1` (uid) |
| Attribute: email | `urn:oid:0.9.2342.19200300.100.1.3` (mail) |
| Attribute: display name | `urn:oid:2.16.840.1.113730.3.1.241` (displayName) |
| Attribute: groups | `urn:oid:1.3.6.1.4.1.5923.1.5.1.1` (isMemberOf), or the OID of the attribute you use |

Use the `urn:oid:` names: the short names (`mail`, `uid`) match nothing, and a
missing email or display name raises no error. Set the username attribute
**before the first sign-in**; left at `NameID`, the account is named after the
NameID and keeps that name.

Add **group mappings**: the external group is the exact value the IdP sends (a
DN such as `cn=ddi-admins,ou=groups,dc=example,dc=edu`, or a URN). Matching
ignores case; there are no wildcards. A user with no mapped value is refused.

#### On the Shibboleth IdP

1. **Metadata.** Save `https://ddi.example.edu/api/v1/auth/<provider-id>/metadata`
   to `metadata/spatiumddi.xml` and add to `conf/metadata-providers.xml`:

   ```xml
   <MetadataProvider id="spatiumddi" xsi:type="FilesystemMetadataProvider"
                     metadataFile="%{idp.home}/metadata/spatiumddi.xml"/>
   ```

   Save it again after changing the SP certificate or the NameID format.

2. **NameID.** For `Email address`, add to `shibboleth.SAML2NameIDGenerators`
   in `conf/saml-nameid.xml`:

   ```xml
   <bean parent="shibboleth.SAML2AttributeSourcedGenerator"
         p:omitQualifiers="true"
         p:format="urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"
         p:attributeSourceIds="#{ {'mail'} }"/>
   ```

   The NameID is the account's identity in SpatiumDDI: a user whose email
   address changes is refused until an administrator links the account.

   For `Persistent`, which does not change with the address, add
   `<ref bean="shibboleth.SAML2PersistentGenerator" />` to the same list and
   set `idp.persistentId.sourceAttribute` and `idp.persistentId.salt` in
   `conf/saml-nameid.properties`.

3. **Attributes.** In `conf/attribute-filter.xml`:

   ```xml
   <AttributeFilterPolicy id="spatiumddi">
       <PolicyRequirementRule xsi:type="Requester" value="https://ddi.example.edu/saml/<provider-id>"/>
       <AttributeRule attributeID="uid" permitAny="true"/>
       <AttributeRule attributeID="mail" permitAny="true"/>
       <AttributeRule attributeID="displayName" permitAny="true"/>
       <AttributeRule attributeID="isMemberOf" permitAny="true"/>
   </AttributeFilterPolicy>
   ```

   IdP 5.3 has no encoding rule for `isMemberOf`. If it is not released, add
   `conf/attributes/custom/isMemberOf.properties`:

   ```
   id=isMemberOf
   transcoder=SAML2StringTranscoder
   displayName.en=Group membership
   saml2.name=urn:oid:1.3.6.1.4.1.5923.1.5.1.1
   ```

Reload the services (or restart the IdP), then use "Sign in with <name>" on the
login page. No relying-party override is needed: assertion encryption, signing
and the authentication method can stay at the IdP's defaults. Setting up
two-factor authentication on the Account page asks for password authentication,
which the IdP's `Password` flow offers by default.

#### When it does not work

Read the audit log in SpatiumDDI, then `logs/idp-process.log` on the IdP.

| What you see | Cause |
|---|---|
| IdP log: `Failed to resolve an encryption key` | no SP certificate and key in SpatiumDDI, or the IdP holds metadata saved before you set them |
| `idp_status` ends in `InvalidNameIDPolicy` | step 2, or the NameID format does not match what the IdP offers |
| IdP page: `The application you have accessed is not registered` | step 1 |
| `saml_response_unreadable`, "failed to decrypt" | the IdP encrypts to an older SP certificate: save the metadata again |
| `Signature validation failed` | wrong IdP certificate (often the back-channel one) |
| `The Assertion of the Response is not signed` | the IdP's copy of our metadata lost `WantAssertionsSigned="true"` |
| `password_sign_in_unavailable` (two-factor setup only) | the IdP's login method does not claim `PasswordProtectedTransport` (`idp.authn.Password.supportedPrincipals`) |
| `no_group_mapping_match` | group attribute name, filter policy, or mapping value |

### RADIUS

Driver: `backend/app/core/auth/radius.py` (`pyrad`).

Flow: one UDP round-trip per login. The driver sends `Access-Request` with
`User-Name` + `User-Password` (pyrad encrypts). `Access-Accept` with group
info lifted from the reply attribute (`Filter-Id` by default) is a success;
`Access-Reject` is bad credentials; timeout / MAC mismatch raises
`RADIUSServiceError` so the caller can fall through to the next provider.

Key config fields:

| Field | Default | Notes |
|---|---|---|
| `server` | — | Primary RADIUS host. |
| `port` | `1812` | Auth port. |
| `backup_servers` | `[]` | List of `"host"` or `"host:port"` entries. |
| `timeout` | `5` | Seconds per attempt. |
| `retries` | `3` | Per server, before failing over. |
| `nas_identifier` | `"spatiumddi"` | Stamped into every Access-Request. |
| `attr_groups` | `"Filter-Id"` | Attribute that carries group info. |
| `dictionary_path` | — | Optional extra RADIUS dictionary file path. |

Secrets: `secret` (shared secret — bytes).

### TACACS+

Driver: `backend/app/core/auth/tacacs.py` (`tacacs_plus`).

Flow:
1. `client.authenticate(username, password)` over TCP; `valid=True` is a
   success.
2. `client.authorize(username)` round-trip pulls AV pairs. `priv-lvl`
   numeric values are surfaced as `priv-lvl:N` so admins can map e.g.
   `priv-lvl:15` → `Admins` in the group-mapping UI.

Key config fields:

| Field | Default | Notes |
|---|---|---|
| `server` | — | Primary TACACS+ host. |
| `port` | `49` | |
| `backup_servers` | `[]` | List of `"host"` or `"host:port"` entries. |
| `timeout` | `5` | Seconds. |
| `attr_groups` | `"priv-lvl"` | AV pair used for group mapping. |

Secrets: `secret`.

## Backup server failover (LDAP / RADIUS / TACACS+)

Each password provider accepts an optional list of backup hosts via
`config.backup_hosts` (LDAP) or `config.backup_servers` (RADIUS / TACACS+).
Entries are strings of the form `"host"` or `"host:port"`; bracketed IPv6
literals (`[::1]:389`) are supported. The admin UI exposes a "Backup hosts /
servers" textarea (one entry per line).

**LDAP failover** uses `ldap3.ServerPool(pool_strategy=FIRST, active=True,
exhaust=True)`:
- `active=True` — the pool checks reachability before issuing operations.
- `exhaust=True` — once a host fails it is removed for the lifetime of the
  pool, so subsequent binds in the same Connection don't keep retrying
  a dead host.

**RADIUS + TACACS+ failover** iterates primary → backups manually:
- A **definitive auth answer** (Access-Accept / Access-Reject,
  `valid=True` / `valid=False`) stops iteration. The first server that
  gives you an answer wins — failing over on a rejection is wrong.
- **Network / timeout / protocol errors** (pyrad's `MAC mismatch` on a
  bad shared secret, `socket.timeout`, `ConnectionError`, etc.) fail over
  to the next target.
- All backups share the primary's shared secret, `nas_identifier`,
  `timeout`, and dictionary.

## Test-connection probe

Every provider type exposes a probe under `backend/app/core/auth/` that
returns `{ok, message, details}` without raising — `test_connection` for
LDAP / RADIUS / TACACS+, `probe_discovery` for OIDC, and `probe_metadata`
for SAML. The admin UI's "Test" button tests what the dialog shows: it sends the
form to `POST /api/v1/auth-providers/test`, with `provider_id` for a saved
provider. A secret field left blank then means the stored secret, under the
rule an edit follows (`422` when the host, port, discovery URL or TLS checking
changed and the secret was not entered again). `POST
/api/v1/auth-providers/{id}/test` tests the stored settings. For LDAP + OIDC + SAML the probe does a real service bind /
discovery fetch / metadata fetch; for RADIUS + TACACS+ it sends a stub
Access-Request — a `Reject` for the bogus credentials still proves the
server is reachable and the shared secret is correct (the MAC would not
validate otherwise).

**Limit on the LDAP user test.** A test with a user name and a password says
whether the password is right, so it spends the calling administrator's
password-check budget above: after 5 wrong answers in 15 minutes it answers
`429`. Only a password the directory refused counts; a right one, a user that
is not found and a server that cannot be reached do not. A test without a
password is not limited. The count is per administrator, not per tested user
or provider, so one administrator cannot block another. Several accounts
therefore get several budgets; what each of them tried is in the audit log.

**Audit.** Every test, saved or unsaved, writes one row (`action="test"`,
`resource_type="auth_provider"`; `resource_id` is `unsaved` for a provider not
saved yet): the administrator, the provider, the address tested (host, ports,
URLs without user info or query, and the LDAP bind DN), the tested user name,
the DN it matched and the result. A refusal by the limit is a `denied` row. No password or
secret is recorded, and an unsaved test records no server message.

A SAML provider with no IdP metadata URL is checked from the fields, and the
answer names the ACS URL and entity ID that sign-in will use: built on the
**External URL**, or on the address of the request when that is blank, as the
SP metadata is. A provider that is not saved yet has no id, so no ACS URL is
named for it, and an entity ID only when one was typed.

The OIDC probe asks the discovery URL every time. Sign-in keeps the discovery
document and signing keys for an hour, per provider and address.

## Provider priority

When a password-grant login arrives at `/auth/login`:

1. Local credentials are tried first. If the `User` exists and has a
   hashed password, that wins (or loses) on its own.
2. Otherwise the handler iterates every enabled provider whose type is in
   `PASSWORD_PROVIDER_TYPES = ("ldap", "radius", "tacacs")` in
   `(priority, name)` order. Each `authenticate_*()` call runs in a worker
   thread (`asyncio.to_thread`) with a 20 s timeout.
3. The first provider that accepts wins. A rejection, or a service error
   (unreachable / misconfigured, which is logged), moves on to the next.
4. If nothing accepted, a single `401` + a `login` audit row are emitted.

OIDC and SAML are redirect flows — they are never tried at `/auth/login`.
The login page lists every enabled OIDC/SAML provider as a "Sign in with
…" button that kicks off the redirect flow directly.

## Permission enforcement

See [PERMISSIONS.md](../PERMISSIONS.md) for the full grammar + built-in
roles. In short:

- Every router has a `Depends(require_resource_permission(<type>))`
  dependency that maps HTTP method → action (`GET`=read,
  `POST`/`PUT`/`PATCH`=write, `DELETE`=delete).
- Handlers doing resource-scoped checks also call
  `user_has_permission(user, action, resource_type, resource_id)` before
  mutating.
- `Superadmin` short-circuits every check without writing a denial
  audit row.
- `Inactive` users are refused regardless of permissions.

## Audit

Every login attempt — success, failure, LDAP service error — writes an
`AuditLog` row with `action="login"`, `result="success"|"failure"`, the
auth source (`local`, `ldap`, `oidc`, `saml`, `radius`, `tacacs`), source
IP, user agent, and for failures a `new_value.reason` string. Failed
logins for unknown usernames still get a row (`user_id=NULL`,
`user_display_name=<attempted name>`) so brute-force attempts are visible
in the audit viewer.

## API tokens

Long-lived bearer credentials for scripts, CI pipelines, and
automation. As of issue #74, tokens carry an explicit `scopes` set
that **narrows** the owning user's permissions — a token can do at
most what its scope set allows AND what the owning user has
permission for. Tokens are indistinguishable from JWTs on the wire
(both use `Authorization: Bearer …`); the auth middleware peeks at
the prefix to pick the validation path.

**Scopes (issue #74).** `APIToken.scopes` is a JSONB list drawn from
a closed coarse-grained vocabulary (`backend/app/services/api_token_scopes.py`),
checked against `TOKEN_SCOPE_VOCABULARY` at create time so a typo is
rejected with `422` rather than silently locking the operator out:

- `read` — restricts the token to safe-method requests
  (`GET` / `HEAD` / `OPTIONS`), the POST routes marked read-only (a filter or
  preview body that changes nothing), and the Operator Copilot MCP endpoint;
  any other mutation gets `403`. **A `read` token never makes SpatiumDDI send
  traffic outward** (#3302): a GET that probes a host, pulls live state from
  a managed server or looks something up off-prem is refused to it with a
  `403` saying so — zone drift (`/dns/groups/{g}/zones/{z}/drift`), FortiGate
  interfaces (`/dhcp/servers/{id}/fortigate-interfaces`), backup archive
  listing / download / manifest preview (`/backup/targets/{id}/archives…`),
  the BGP lookups (`/bgp/asn/*`, `/bgp/prefix/*`), CT-log search
  (`/tls-certs/{id}/ct-log`), the GitHub release listings
  (`/appliance/releases`, `/appliance/upgrade-images/available`), an AI
  provider's model list (`/ai/providers/{id}/models`) and the appliance
  kubeapi proxy reads (`/appliance/appliances/{id}/k8s/{workloads,pods,logs}`)
  and the diagnostics bundle (`/appliance/diagnostics/bundle`). Over MCP the
  matching tools (`network_*`, `ping_host`, `forward_dns` / `reverse_dns`,
  `find_dns_zone_drift`, the WHOIS / RDAP / BGP / CT-log lookups, live import
  and cutover-parity previews, backup archive listing, available upgrade
  images, support-bundle preview) are neither listed nor callable for a
  scoped token. Those routes need a write scope covering the path, or an
  unrestricted token; over MCP the same rule holds per tool, so `dns:write`
  keeps `find_dns_zone_drift` and the DNS import preview, `dhcp:write` the
  DHCP import preview and `ipam:write` the NetBox import preview, while a
  probe or an off-prem lookup needs an unrestricted token whatever the
  scopes, as its REST route (`/tools/*`, `/bgp/*`, …) does.
- `ipam:write` — allows mutations under `/api/v1/ipam/*`, `/vlans/*`,
  `/vrfs/*`, `/network-devices/*`, and also `/address-sets/*`, `/multicast/*`,
  `/av/flows/*`, `/av/reserved-ranges/*`, `/custom-fields/*` and
  `POST /nmap/scans/{id}/stamp-discovered`.
- `dns:write` — allows mutations under `/api/v1/dns/*` (zones, records,
  groups, views, RPZ blocklists, pools). It does not cover `/api/v1/dnsbl/*`
  (IP reputation lists) or `/api/v1/dns-threat/*` (threat analytics); a token
  that writes there needs an empty scope set, with RBAC as the gate. It also
  covers `/api/v1/domains/*` (except the off-prem `refresh-whois` lookup), `POST /acme/register` and
  `DELETE /acme/accounts/{id}`.
- `dhcp:write` — allows mutations under `/api/v1/dhcp/*`, and
  `POST /api/v1/new-devices/block`.

There is no scope for the agent push surface (`/api/v1/dns/agents/*`,
`/api/v1/dhcp/agents/*`): those routes authenticate with the agent's own JWT
or pre-shared key and never accept an API token. An `agent` scope used to be
offered and reached nothing; it is retired, and create / update refuse it
with a 422. A token that already stores `agent` is still refused everywhere
(a non-empty scope list that matches nothing is not "unrestricted").

Approve-and-provision routes (`/requests`, `/change-requests/{id}/approve|reject|cancel`,
`/ai/proposals/{id}/apply`) admit any write scope, then check the scope of the
stored operation's own family at apply time (403 naming it otherwise).
Cutover, Trash restore / purge and other cross-domain routes need an
unrestricted token.

Prefixes match on a whole path segment, so `/api/v1/dns` covers
`/api/v1/dns/...` and never `/api/v1/dnsbl/...`.

**What a scope does and does not grant.**

- A write scope admits every method under its own prefixes, reads included,
  and nothing outside them: a token with only `ipam:write` can list subnets but
  is refused a `GET /dns/groups`. Combine it with `read` for a token that reads
  everywhere and writes in one domain.
- A write-only token cannot use MCP. The Operator Copilot endpoint
  (`POST /api/v1/ai/mcp`) is admitted by `read` alone, so a scoped token needs
  `read` as well. MCP never dispatches a write or `propose_*` tool, whatever the
  token holds.
- **Writes outside the scopes above need an unrestricted token** (an empty scope
  set, RBAC as the only gate). The write scopes cover IPAM, DNS and DHCP; they
  do not cover the other mutating routes, which number in the hundreds:
  integrations, ownership (customers, sites, services), settings, alerts, users
  and groups, backup, appliance and fleet, and the rest. The notable families
  that stay unrestricted-only even though they touch IPAM, DNS or DHCP data:
  every `/migration/cutover/*` route; Trash restore and purge
  (`/admin/trash/{type}/{id}/restore` and the purge `DELETE`); change-request
  policies (`/change-requests/policies*`); discarding an AI proposal
  (`POST /ai/proposals/{id}/discard`); `POST /domains/{id}/refresh-whois`;
  every `/nmap/*` write except `stamp-discovered`; every `/new-devices/*` write
  except `block`; `/av/*` outside `flows` and `reserved-ranges`; and any
  proposal or change request whose operation has no write-scope family.
  (`POST /acme/update` and the agent push routes under `/dns/agents/*` and
  `/dhcp/agents/*` are not API-token routes at all: they take the acme-dns
  credential and the agent's own JWT or pre-shared key.)
- **A scope is one domain's route prefix, not one domain's data.** The handlers
  behind a prefix do what the operation needs, in other domains:
  - `ipam:write` creates reverse DNS zones for a new subnet and publishes DNS
    records for an address (queued record ops reach the zone's servers).
  - `dhcp:write` mirrors static assignments and leases into IPAM, creating and
    removing address rows.
  - `dns:write` can move a DNS server between groups, which repoints the
    appliance's DNS group assignment and so changes which encrypted-DNS
    (DoT / DoH / DoQ) ports the appliance firewall opens.

  Grant a scope to a token as you would grant those effects.
- **`allowed_paths` is reserved and not enforced.** The `APIToken.allowed_paths`
  column cannot be set through the API and nothing reads it, so it restricts
  nothing. To limit a token use the scopes above, `resource_grants`, and the
  owning account's RBAC. None of these can limit a token to a single route; the
  narrowest token is one owned by an account holding only that permission.

Multiple scopes compose by **union** (any single match passes). An
**empty** scope set means no scope restriction at all (the token still
inherits the owning user's RBAC, which is the only gate) — equivalent
to the pre-#74 behaviour. New tokens pick scopes by ticking checkboxes in
the create dialog.

Scope enforcement runs **before** RBAC: a non-empty scope set narrows the
token, and the owning user's RBAC still applies on top, so a `read`-scoped
token owned by an IPAM Editor can list subnets but cannot create one. A scope refusal is a `403` (a revoked, expired or unknown token is the `401`). A `read` token gets the same `403` on any mutation, on any POST not marked read-only, and on any request (a GET included) that makes SpatiumDDI contact another host, while the POST routes that only read (the DNS query and DHCP activity logs, previews and dry runs) accept it, as does the MCP endpoint. A
per-token resource-instance binding (`resource_grants`, #374) can narrow
further to specific `{action, resource_type, resource_id}` grants, validated
at create time to be a subset of what the issuing user holds.

Each grant's action holds on that grant's row only. A token with `read` on
subnet A and `write` on subnet C writes C and only reads A, and `write` without
`delete` on a row does not delete it, or anything in it through a delete
request, whatever another grant allows. A write is judged by its method,
previews of a write included.

A write is also held to the rows. One that names no subnet, address or zone,
and does not take its rows from the body to check each, is refused: a bound
token creates no zone or subnet, and changes no server group, view, ACL, TSIG
key, block or space. It splits and merges no subnet, since both replace the rows
its grants name with new ones. "Populate from DNS" plans from a zone it may
read, and links addresses only to a zone it may write or one the subnet already
publishes into. Nor can it change what its row is: a zone-bound token
cannot change its zone's name, kind, type, view or linked subnet, domain or
customer (a request that sends the stored values back is fine), and a
subnet-bound token is held to the rule for a role scoped to one subnet (#2438),
so it cannot change the subnet's block, VLAN, site, customer, DHCP or DNS
server group or inherit switches, nor publish into a zone the subnet does not
already use unless it also holds that zone.

The IPAM router and the DNS zone and pool routers also check the ids a
request names before any handler runs: `subnet_id`, `address_id` and `zone_id` must be within the
token's grants, whether they appear in the path or the query string, and a
`block_id` / `space_id` must name a block or space that contains one of the
token's subnets. Routes keyed on a block or space that answer about several
subnets (DNS-sync previews, aggregation suggestions) and the IPAM reports
(stale IPs, hygiene, vendors) narrow their rows to the token's subnets.
Free-space queries over a block or space are refused to a token bound to
subnets, since free space is a fact about every subnet in the container.
`backend/tests/test_token_path_scope_sweep.py` walks the route table for
each of these rules, and `test_token_binding_action_and_row.py` for the action
and the rows of every write, so a route added later is covered without an edit.
A write that takes its rows from the body declares `@checks_bound_rows`
(`app/api/token_binding.py`).

Outside those routers a resource-scoped token is refused with `403`.
A report, dashboard or metrics series mounted elsewhere answers about
every subnet, zone or server it aggregates over, and its permission gate
sees only the resource type, so it cannot serve a token bound to one
instance. The only exceptions are routes that narrow their own answer to
the token's grants or return nothing about the estate: `GET /auth/me`,
`GET /auth/me/permissions`, global search (`GET /search`,
`GET /search/types`), the MCP endpoint (`/ai/mcp`, which applies the
per-tool rule below), and the list of default public resolvers
(`GET /dns/tools/default-resolvers`). The propagation check refuses such a
token: the caller chooses both the name and the resolvers it asks. A route joins that list by being mounted with
`include_token_scoped` (`app/api/token_path_scope.py`) or by declaring
`@honours_token_binding` (`app/api/token_binding.py`); a route added
anywhere else refuses such a token until it does. The same rule covers
`/metrics` when it is read with an API token. Sessions and tokens without
`resource_grants` are not affected.

A resource-scoped token is held to its grants beyond the URL path too. An
IPAM write that names a DNS zone in its body (`dns_zone_id`,
`extra_zone_ids`, the zone bindings of a subnet, block or space) may name
only one of the subnet's own effective zones, the row's current zone, or a
zone the token
holds a `dns_zone` `write` grant on (GHSA-875w). A MAC or host name already in
use on a row the token cannot read is reported without its address, name,
subnet or id, and a resize preview answers a subnet-bound token with the
refusal alone. Reads that belong to no grantable
resource at all, such as a DNS server's recent events and `rndc status`,
are refused to a resource-scoped token (GHSA-c4v7).

The same holds over the Operator Copilot and the MCP endpoint
(`POST /api/v1/ai/mcp`). A tool's permission check sees only the
resource type, so the tool registry additionally refuses a
resource-scoped token every tool that does not declare
`honours_token_binding` — a tool that filters its answer to the bound
zones / subnets, or gates a by-id read on them. Undeclared tools are
left out of `tools/list` and refused at dispatch, for in-app chat as well
as MCP. `backend/tests/test_copilot_tool_token_binding.py` pins the
declared set and checks each tool against a zone and subnet the token is
not bound to.

**Wire format.** Raw tokens start with `sddi_` followed by 40 bytes of
url-safe base64 entropy (`secrets.token_urlsafe(40)`). Operators typically see only the first
10 characters (`sddi_AbCdE`) in the UI as an identifier — this is
the `APIToken.prefix` column, sufficient to pick a token out of a
list without leaking entropy to an observer.

**At rest.** Only the SHA-256 hash is stored (`APIToken.token_hash`).
The raw value is returned exactly once from `POST /api/v1/api-tokens`
and never again — losing it means creating a new token.

### Scheduled rotation of tokens and webhook secrets (issue #4738)

Every API token and every webhook subscription can carry a **rotation
policy**: rotate every *N* days (1-3650), with an **overlap window** of 1-90
days (default 7). Rotation is **off** until you set one (Administration →
API Tokens / Webhooks → Rotation). The rule throughout is that a rotation
never strands a consumer: the old value keeps working through the overlap
while the new one is handed over.

**API tokens.** When a token's age reaches `rotation_days`, a Celery beat
sweep (every 5 minutes, skipped during maintenance mode, idempotent, rows
claimed `FOR UPDATE SKIP LOCKED`) issues a successor with the same owner,
scopes, resource grants and policy, and moves the old token's `expires_at`
to the end of the overlap. Both authenticate until then, then the old one
lapses through the normal expiry check. A scheduled rotation has nobody to
hand the new value to, so it is held Fernet-encrypted on the old token and
the owner collects it **once** (`POST /api-tokens/{id}/successor/reveal`,
needs the owner's step-up). An uncollected value is wiped when the old token
expires. The token list shows `successor_pickup_pending`, and the
`secret_expiring` alert keeps firing for a rotated token until its successor
is collected. **Rotate now** (`POST /api-tokens/{id}/rotate`, step-up)
returns the successor immediately. The policy is `PUT
/api-tokens/{id}/rotation-policy`.

**Webhook signing secrets.** A rotation moves the current secret to
`previous_secret_encrypted` for the overlap. While it is open, every delivery
carries `X-SpatiumDDI-Signature` signed with the **old** secret (so a receiver
that has not switched keeps verifying) and `X-SpatiumDDI-Signature-Next`
signed with the **new** one. A receiver accepts a delivery when either header
verifies against a secret it holds. When the window closes the sweep drops the
old secret, `X-SpatiumDDI-Signature` carries the new signature, and `-Next`
disappears. A scheduled rotation flags `secret_reveal_pending`; the new secret
is read once with `POST /webhooks/{id}/secret/reveal`, and a `secret_expiring`
alert fires while it is uncollected as the overlap runs out. **Rotate now** is
`POST /webhooks/{id}/rotate-secret`; the policy is `PUT
/webhooks/{id}/rotation-policy`. A subscription with no secret, or a disabled
one, is not rotated by schedule.

Every step is audited (`rotate`, `reveal`, policy `update`; the sweep writes
as the system actor) with prefixes, ids and dates only, never a secret value.
The Copilot's `find_rotation_policies` tool lists the policies, with no
secret material.

### Changing an agent pre-shared key (issue #4738)

`DNS_AGENT_KEY`, `DHCP_AGENT_KEY` and `LG_AGENT_KEY` are **never rotated on
a schedule**: they are environment variables of the control plane and of each
agent, which SpatiumDDI cannot change. What it offers is an overlap, so that
changing one by hand does not strand agents. **Settings → Agent bootstrap
keys → Changing a key** (superadmin, password or authenticator code, not an
API token):

1. **Start key change** for DNS, DHCP or Looking Glass. Do this *before*
   touching the variable: the control plane stores a sha256 of the key it has
   now (never the key).
2. **Change the key on the control plane** and restart the api:
   docker-compose `.env`; Helm `dnsAgents.agentKey.value` /
   `dhcpAgents.agentKey.value` / `lookingGlass.agentKey.value` (or the Secret
   named by `existingSecret`), then `kubectl rollout restart` the api; appliance `/etc/spatiumddi/.env` on the control
   plane, then reboot. Both the new and the previous key now register agents.
3. **Give the agents the new key.** Appliance nodes get it from the control
   plane and roll their pods by themselves. Compose, Kubernetes and other
   remote agents need their own variable changed (`DNS_AGENT_KEY`,
   `SPATIUM_AGENT_KEY`, `LG_AGENT_KEY`) and a restart.
4. **Watch them move.** Each agent sends a short fingerprint of its configured
   key on every heartbeat, so it shows as *Current key* without registering
   again. An agent on an older release sends none: it shows what it presented
   the last time it registered, or *Not reported*. To make one register again,
   delete the `agent_token.jwt` file in its state directory and restart it.
   Do that only when its key is accepted now: without the file, a DNS agent
   answers no queries until it has registered.
5. **End key change.** The previous key stops registering. This is refused
   while any agent is not on the current key, unless you tick **End anyway**.
   Nothing ends an overlap by itself.

Without step 1, a changed key stops the old one at once. That is the way to
replace a key that has been disclosed. Only one previous key is held, so end
a change before starting another. A registered agent keeps its own token
either way, so an agent left behind keeps working until it has to register
again (its server row deleted, its state lost, or its token expired after a
long outage).

**An agent that was offline for the whole overlap** keeps serving its cached
configuration. Set the current key in its environment (**Reveal keys** shows
it) and restart it. An appliance node needs nothing.

The api can be restarted one replica at a time: once any replica has started
with the new key, the others judge the change by it too. So after a change is
reverted to the previous key, ending it asks for **End anyway**.

A restore closes every open overlap, so that an archive cannot bring a
previous key back. The API is `GET /api/v1/admin/agent-keys/rotation`,
`POST /api/v1/admin/agent-keys/rotation/{dns|dhcp|lg}` and `.../end`
(`{"force": true}`); the Copilot's `find_agent_key_rotation` tool reads the
same status.

### Device enrolment QR code (issue #906)

The only way to get a token onto a phone used to be typing or pasting
it between devices. That is the worst step in the mobile sign-in flow,
and worse than merely annoying: an operator who cannot paste cleanly
emails the token to themselves or reads it aloud, and the credential
ends up somewhere it should never have been.

The reveal-token modal therefore offers a QR code in two shapes:

| Shape | Payload |
|---|---|
| **Token only** | the bare token string — no format needed |
| **Server + token** | `spatiumddi://enrol?host=…&port=…&scheme=…&token=…&fingerprint=…` |

The enrolment URI is a **contract with the mobile client**
([spatiumddi-mobile](https://github.com/spatiumnorth/spatiumddi-mobile)),
which already parses both shapes. `port` is omitted when it is the
scheme default, and `scheme` only appears when it is `http` — being
explicit about the insecure case is the right way round, since a code
that silently downgrades is the failure worth preventing. IPv6 hosts
are bracketed so the client cannot reparse them as `host:port`. The
builder lives in `frontend/src/lib/enrolment.ts`.

**The connection comes from the browser, not the server.** Behind a
reverse proxy, split DNS or NAT the control plane does not know its own
externally-reachable address, and would guess wrong on exactly the
deployments this is most useful for. The UI starts from
`window.location` and lets the operator correct it — a laptop on a VPN
and a handset on wifi routinely disagree about how to reach one server.

**Why the fingerprint is the interesting part.** A self-hosted control
plane usually presents a certificate from a private CA or the
appliance's own root, so the client has to ask the operator to confirm
it rather than blanket-trusting an unknown certificate. Comparing 64
hex characters by eye on a phone is precisely the check people skim.
Putting the fingerprint in a code the operator scans from inside an
authenticated session makes that comparison machine-checked — the
weakest step in the trust flow becomes the strongest, for one query
parameter.

`GET /api/v1/api-tokens/enrolment-context` supplies it, gated on
authentication only (matching token creation — a TLS fingerprint is not
a secret; it is what the server hands every client that connects).
It answers **only** when SpatiumDDI actually owns the TLS termination,
i.e. there is an active `ApplianceCertificate` — the row deployed to
the TLS secret the frontend serves. On a Compose or plain-Kubernetes
install an external proxy terminates TLS with a certificate this
process has never seen, and the honest answer is `null` with a reason,
not a guess: a fingerprint that disagrees with the wire would make the
client report a mismatch on a *correct* setup, training operators to
click through the one warning this exists to make meaningful. The UI
also lets the operator untick certificate pinning for the case where
something in front of SpatiumDDI re-terminates TLS.

**Exposure.** The QR is hidden behind an explicit reveal, like the
token text beside it, and is not rendered into the DOM until then. That
is not decoration: a QR makes the credential *camera-readable*, so it
is strictly easier to capture over a shoulder — or from a screen-share
— than the masked string. The code carries no exposure the displayed
token does not, but it is easier to capture at a distance.

Short-lived enrolment codes would be better still: if minting ever
moves to a device-token grant, the QR could carry a single-use code and
the token would never leave the server. The URI format above does not
preclude that.

**Validation path.** `app/api/deps.py:get_current_user` checks for the
`sddi_` prefix first; if present it hashes the bearer, looks the row
up by hash, enforces `is_active` and `expires_at`, then loads the
owning user and records the use in `last_used_at`. The write is at most
once a minute per token and commits on its own, so a token used only for
reads shows its use too (#1158). JWTs take the original path. A
missing / wrong / revoked token returns 401 (`Invalid or revoked API token`; an expired one, `API token has expired`), a different detail from an invalid JWT.

**Lifecycle.**
- Create via the Admin → API Tokens UI or `POST /api/v1/api-tokens`
  (JSON: `{name, description?, expires_at?, expires_in_days?, scopes?,
  resource_grants?, stepup_password?, stepup_totp_code?}` — the owner's step-up is required, #1355). The create
  response contains the raw `token` field **once** — the UI forces a
  "copy now" dialog before it disappears.
- List via `GET /api/v1/api-tokens` (your tokens only; superadmins
  see everyone's).
- Revoke softly via `PATCH /api/v1/api-tokens/{id}` with
  `{is_active: false}` — the row stays so `last_used_at` is still
  visible for incident forensics.
- Re-enable an inactive token with `{is_active: true}`: superadmin only,
  with the operator step-up (`stepup_password` / `stepup_totp_code`). An
  owner who needs access back creates a new token. A non-superadmin gets
  `403` and the refusal is audited (`reenable_requires_superadmin`).
- Change `scopes` with the same `PATCH`. Narrowing (dropping a scope, or
  restricting an unrestricted token) needs nothing more; widening (adding
  a scope, or sending `[]` so the token is unrestricted) needs the step-up.
  Renaming and revoking need neither.
- Delete hard via `DELETE /api/v1/api-tokens/{id}` — same outward
  behaviour (401 on next use), audit row written on both paths.

**TTL.** The UI defaults to 90 days and flags "Never" in amber so
operators have to opt into long-lived bearers. The backend accepts
both `expires_in_days` (UX-friendly) and `expires_at` (ISO timestamp,
for automation). Expired tokens 401 with a distinct detail message
so clients can detect "refresh me" vs "reconfigure me".

## Tenants and tenant users (#4263)

A managed-service provider runs one console for several customers. A **tenant** is the
boundary: it owns IP spaces, and each customer's users sign in to the same console and
work only in their own.

1. **Features & Integrations → Features → Tenants** (sidebar footer) turns on the management page (it is also on
   wherever a tenant already exists). Administration → Tenants then creates tenants and
   puts IP spaces into them. A space belongs to at most one tenant and takes its blocks,
   subnets and addresses with it, so moving a block between spaces moves its tenant too.
2. **Bind a group.** In Administration → Groups, pick the group's tenant (superadmin
   only). Its members become tenant users, and the roles the group carries apply *inside*
   the tenant: an `IPAM Editor` edits that tenant's IPAM and sees nothing else. A group
   with a `*` / `*` role cannot be bound. Only a superadmin may remove a member from a
   bound group or delete it. A sign-in through a directory or SSO keeps the membership of a
   bound group that no mapping of that provider names; one that a mapping does name follows
   the directory. Removing a group's last mapping therefore removes nobody from it: a
   superadmin removes the members.
3. **Pin a token** (optional): an API token created with a `tenant_id` sees that tenant
   only; for a tenant user it can only narrow, never widen.

Group names, like IP space names, are unique per tenant, so two customers can both have
an `Admins` group and a `Corporate` space. Names outside any tenant stay unique install
wide.

A tenant user sees the IPAM surface (the console hides navigation they have no use for, and
hides or disables the DHCP, address set, DNS alias, Sync DNS, hold, discovery, nmap, Wake
and blocklist-check controls inside IPAM, along with the DNS and DHCP settings, the
customer, site, provider, VRF, ASN, VLAN and custom field pickers, the subnet tabs and the
address panels that read refused routes; the "Inherit from parent" box stays). Populate from
DNS and the NAT count on an address follow the DNS and NAT pages, so a tenant user has
neither. A tenant user cannot turn a subnet's scheduled discovery or its profiling of new
leases on, nor, where one is on, make it run more often or change the scan preset; turning
either off or slowing it is allowed. Every route that has not been made tenant-aware answers
`403`. See [PERMISSIONS.md](../PERMISSIONS.md#tenant-users-4263) for how tenant and role
combine and what is deliberately out of scope in phase 1: DNS zones and records, DHCP scopes
and leases, audit history, alerts, dashboards and reports per tenant, a Tenant Admin role,
per-tenant quotas and webhooks, and rules for server groups shared between tenants.

Give each tenant its own DNS zone: on a zone two tenants share, a tenant user is refused a
host name the other tenant holds there.

## Open items

- **SCIM provisioning** — not planned for Phase 1.
- **Per-provider signing key rotation** — manual today; automate in a
  later wave.
- **Global-scope / service-account tokens** — the `APIToken.scope`
  column supports `global`, but validation rejects them today pending
  a proper service-account user model. Token-only `allowed_paths` and
  per-token permission overrides exist on the model but are reserved:
  nothing sets or enforces them.

## Rules & constraints

Server-side validations that reject requests with a human-readable
error. Clients should surface the response `detail` to the operator
rather than swallowing the failure. Permission-related rejections
(`403 forbidden`) are covered separately in `docs/PERMISSIONS.md`.

### Login & session

- **Another person in the same tab.** The console keeps recent searches, the
  Copilot draft, the last page of a module and open folders in the tab's
  session storage. It is emptied when somebody else signs in there; the same
  person keeps it across a reload or a sign-in after a timeout. An open tab
  whose refresh answers for another account loads afresh. Theme and pane widths
  stay with the browser.
- **Invalid credentials.** Local password verification failure returns
  `401`. Enforced at `backend/app/api/v1/auth/router.py`.
- **Account disabled.** Login is refused with `403` when
  `user.is_active` is false — regardless of auth source. For an external
  account the check is in `sync_external_user`, before any session, token
  or profile update, and the attempt is audited with reason
  `account_disabled` and result `failure` (#1242). For RADIUS / TACACS+ it covers every
  spelling of the name (see above); the OIDC / SAML redirect flows land on the
  login page with `?error=account_disabled`.
  `backend/app/api/v1/auth/router.py`, `backend/app/core/auth/user_sync.py`.
- **Must change password applies to local accounts only (#1242).** An
  external account has no password here to change, so an admin cannot set
  `force_password_change` on one (`400`), nor reset its password (`400` —
  reset it in the identity provider). A row that already carries the flag
  is not held to it: enforcement reads `User.password_change_required`.
- **Empty external ID from IdP.** External login (LDAP / OIDC / SAML /
  RADIUS / TACACS+) with no stable external identifier in the IdP
  response is rejected — we won't create a `User` row we can't
  correlate later. `backend/app/core/auth/user_sync.py`.
- **No group-mapping match.** An external user whose IdP group claim
  doesn't match any `AuthGroupMapping` row for that provider is
  rejected with `401`, even if the IdP authenticated them. This is
  deliberately strict — there is no implicit "default group" fallback.
  `backend/app/core/auth/user_sync.py`.
- **Auto-create disabled.** First external login for a new subject is
  refused with `401` if `provider.auto_create_users=False`: the provider
  then signs in only accounts already linked to it.
  `backend/app/core/auth/user_sync.py`. To admit a new user, pre-create the
  account (#1291): Users → New User → *Signs in through* the provider, or
  `POST /users` with `auth_provider_id` and no password. That makes an
  account bound to the provider with no password and no external id yet;
  the user's first sign-in through that provider as that username claims
  it, exactly as after a `link-provider`. A sign-in with the same username
  through any other provider is still refused as a collision, and creating
  such an account as a superadmin needs the operator step-up.
- **Username collision.** An external subject not linked to an account,
  whose username already belongs to any account — local, or linked to
  another provider — is rejected (`username_collision`) rather than
  adopting it (#1235). Letter case does not matter, for any provider type
  (and here `ß` / `ss` and `ı` / `i` count as the same name):
  with a local `admin`, a first sign-in as `Admin` creates no account. An
  account that already exists keeps signing in as before. `POST /users` also
  answers `409` for a name that differs from an existing one only in letter
  case. An account pre-created for LDAP, OIDC or SAML is claimed only by its
  exact name; if the provider sends another spelling, the sign-in is refused
  and the audit row names the account (`existing_account`): delete it and
  create it with the provider's spelling. `backend/app/core/auth/user_sync.py`.
- **Account not linked.** An account from before provider linking that
  the upgrade could not attribute is rejected (`account_link_required`)
  until an administrator links it; the denied audit row names the account.
  `backend/app/core/auth/user_sync.py`.
- **Refresh token invalid or expired.** Refresh is rejected with `401`
  when the token is not in the sessions table, has been revoked (other
  than by a rotation inside the grace window above), or has passed
  `expires_at`. `backend/app/api/v1/auth/router.py`.
- **Disabling an account ends its sessions (#1383).** `PUT
  /api/v1/users/{id}` that changes `is_active` revokes every session
  the account holds, as an admin password reset does, and its audit row
  records how many (`sessions_revoked`). Re-enabling revokes any that are
  left, so a re-enabled account starts with no sessions, even one disabled
  before this change. While an account is disabled, a request on one of
  its sessions is refused with `403` and is not recorded as activity
  (`last_seen_at` stays), and a refresh returns `401`. Disabling also
  revokes the account's API tokens (#3432; `api_tokens_revoked` on the
  user's audit row, and one `api_token` audit row per token). A token
  minted while the disable is saving is refused (403). Re-enabling does
  not bring them back, and revokes any token still live (one an account
  disabled before this change kept): mint new ones.
  `backend/app/api/v1/users/router.py`, `backend/app/api/deps.py`.
- **Open streams re-check their caller.** A streaming response (cluster
  health, pod logs, nmap progress, AI chat) re-runs the same session,
  account, API-token and permission checks every 15 seconds while it is
  open, and ends once any of them fails, or once the access token it was
  opened with expires. The UI reconnects with its current token.
  `backend/app/api/stream_auth.py`.

### Password management

- **One length authority, and it is the configured policy.** The
  Pydantic-validator baseline rejects only an *empty* password (`422`),
  so a legacy client still fails before reaching the handler; every
  length verdict comes from the configurable policy (length / character
  classes / history / age, issue #70), which runs server-side against
  `PlatformSettings` and returns `400` with a per-rule error list.
  `backend/app/api/v1/auth/router.py`,
  `backend/app/services/password_policy.py`.

  That baseline used to be **8 characters**
  ([#1004](https://github.com/spatiumnorth/spatiumddi/issues/1004)) — a
  second minimum, unconfigurable, contradicting the default policy's 12
  and making a relaxed 6-character policy unreachable through the API
  while the UI offered it. It also fired as a Pydantic `422`, whose
  `detail` is an error **array** rather than the `{reason, errors}`
  object the policy path returns, and the change-password screen parsed
  neither shape: a 7-character password was reported to the operator as
  "check your current password". Any new `field_validator` on these
  request models emits that same array shape, so the frontend parses it
  (`frontend/src/lib/password-policy.ts`).

- **The browser evaluates the policy too, and gates on what it
  evaluated.** `GET /auth/password-policy` is unauthenticated so the
  login and change-password forms can render the rule list before a
  token exists; the Change Password screen disables submit while any
  *evaluated* rule fails, sparing a round trip whose outcome it can
  already predict. The server stays authoritative — this never permits
  anything. Password history is excluded from the gate and rendered as
  a note, because the browser cannot check it; giving it the same green
  tick as the checkable rules made a failing password read as nearly
  complete. `frontend/src/lib/password-policy.ts`.
- **Current password required.** Change-password endpoints verify
  `current_password` before accepting the new value; a mismatch
  returns `400` rather than silently succeeding.
  `backend/app/api/v1/auth/router.py`.

### Auth providers

- **Duplicate provider name.** Two `AuthProvider` rows with the same
  `name` are rejected with `409`, regardless of type.
  `backend/app/api/v1/auth_providers/router.py`.
- **Invalid provider type.** `type` must be one of the values in
  `PROVIDER_TYPES` (`ldap`, `oidc`, `saml`, `radius`, `tacacs`).
  `backend/app/api/v1/auth_providers/router.py`.
- **Group mapping target must exist.** `AuthGroupMapping` rows reject
  `internal_group_id` values that don't resolve to an existing
  `Group`. `backend/app/api/v1/auth_providers/router.py`.

---

## Group-based RBAC and API token scoping — reference summary

_Moved here from the README feature tour (#3410), so the detail stays in the documentation._

### Providers, backup-server failover and token scoping

multi-protocol auth.

- LDAP, OIDC, SAML, RADIUS, TACACS+
- Backup-server failover for every protocol
- Delegate IP ranges and zones by role
- API tokens with auto-expiry
- **Scoped API tokens** — `scopes` JSONB column on `api_token` lists the scopes the token carries (vs. inheriting all of the user's permissions). The vocabulary is exactly `read`, `ipam:write`, `dns:write` and `dhcp:write`; anything else (`subnet:read`, `*`, …) is refused with a 422 naming the unknown scope, and the retired `agent` scope is refused with its own explanation. Scopes form a union — the first scope that matches a request passes it — and an empty list means no scope restriction. The token can do at most what its scopes allow AND what the user has permission for. The scope section above has the detail.
- **Resource-scoped API tokens** (#374) — a `resource_grants` list binds a token to specific instances (`{action, resource_type, resource_id}`, resource_type ∈ `subnet` / `dns_zone`) so a leaked CI / Terraform secret can only touch the one subnet or zone it was minted for. The binding only ever *narrows* the owner: the effective permission is the intersection of the owner's RBAC and the token grants, validated at create time to be a subset of what the issuer holds (you can't mint a token more powerful than yourself). Action and row are checked together, on every route the token can reach.
