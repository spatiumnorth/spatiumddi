import { useEffect, useRef } from "react";

/**
 * Re-ask for a stored credential once an integration's address is edited
 * (#4135).
 *
 * The API never returns a stored password / token / community, and it refuses
 * an edit that moves the destination (URL, host, port, endpoint) unless the
 * same request supplies the credential again. This hook lets an edit form say
 * so up front instead of on Save: while any destination field differs from the
 * value the row was opened with, ``reask`` is true, so the form clears the
 * credential field, shows ``hint``, marks it required and holds Save until it
 * is filled. Changing the address back flips ``reask`` off and the credential
 * returns to "stored" (``onChange(false)`` clears the field again).
 *
 * ``destination`` is the live form values, ``baseline`` what the row was
 * opened with; both keyed identically. Values compare as text, so a numeric
 * port edited to the same number is not a move. A create form passes
 * ``baseline`` as ``null`` and never re-asks.
 *
 * Usage, per credential::
 *
 *     const reask = useCredentialReask({ host, port }, row && { host: row.host, port: row.port },
 *       () => setSecret(""));
 *     const mustEnter = reask.asks(row?.secret_set);   // stored and address moved
 *     // placeholder: mustEnter ? reask.placeholder : "(stored)"
 *     // Save disabled when mustEnter && !secret.trim()
 *
 * Checking the server's certificate less strictly asks the same way: pass
 * ``tls`` with what the row holds and what the form says. That path only
 * marks the credential required; it does not call ``onChange``, so a
 * credential already typed is kept.
 *
 * The server's 422 stays the backstop.
 */
export const REASK_HINT = "Re-enter the credential for the new address.";
export const REASK_PLACEHOLDER = "re-enter for the new address";
export const REASK_TLS_HINT =
  "Re-enter the credential: the certificate will be checked less strictly.";
export const REASK_TLS_PLACEHOLDER = "re-enter to change TLS checking";

/** The TLS settings of an edit form. Leave out what the form does not have. */
export interface TlsEdit {
  stored: { useTls?: boolean; verifyTls?: boolean; transport?: string };
  useTls?: boolean;
  verifyTls?: boolean;
  /** A newly pasted CA bundle; blank keeps the stored one. */
  caBundle?: string;
  transport?: string;
}

/** Mirrors ``weakened_tls`` in the API's stored-credential guard. */
export function weakensTls(tls: TlsEdit): boolean {
  const storedUse = tls.stored.useTls ?? true;
  const storedVerify = tls.stored.verifyTls ?? true;
  const use = tls.useTls ?? storedUse;
  const verify = tls.verifyTls ?? storedVerify;
  if (storedUse && !use) return true;
  if (storedUse && storedVerify && (!verify || !!tls.caBundle?.trim()))
    return true;
  return (
    tls.transport === "basic" &&
    tls.stored.transport !== "basic" &&
    !(use && verify)
  );
}

export interface CredentialReask {
  /** A destination field differs from the value the row was opened with. */
  reask: boolean;
  /** True when the address moved and a credential is stored (so it is required). */
  asks: (stored: boolean | null | undefined) => boolean;
  hint: string;
  placeholder: string;
}

export function useCredentialReask(
  destination: Record<string, unknown>,
  baseline: Record<string, unknown> | null | undefined,
  onChange?: (moved: boolean) => void,
  tls?: TlsEdit | null,
): CredentialReask {
  const moved =
    !!baseline &&
    Object.keys(baseline).some(
      (k) => String(destination[k] ?? "") !== String(baseline[k] ?? ""),
    );

  const weaker = !!baseline && !!tls && weakensTls(tls);
  const reask = moved || weaker;

  const prev = useRef(moved);
  const cb = useRef(onChange);
  cb.current = onChange;
  useEffect(() => {
    if (prev.current !== moved) {
      prev.current = moved;
      cb.current?.(moved);
    }
  }, [moved]);

  return {
    reask,
    asks: (stored) => reask && !!stored,
    hint: moved || !weaker ? REASK_HINT : REASK_TLS_HINT,
    placeholder: moved || !weaker ? REASK_PLACEHOLDER : REASK_TLS_PLACEHOLDER,
  };
}
