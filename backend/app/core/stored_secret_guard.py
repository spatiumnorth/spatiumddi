"""One rule for rows that keep a write-only credential next to an editable
destination.

The API never returns such a credential, so an editor who changes only the
destination (URL, host, port) would otherwise have the stored credential sent
to the new place without ever being asked for it. The edit is refused with a
422 naming the changed field unless the same request supplies the credential
again (or clears it). The same rule covers a connection test that names a
stored row but overrides where it connects.

Checking the server's certificate less strictly counts the same way: see
:func:`weakened_tls`, which the rule applies to every row that has such a
setting.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from types import SimpleNamespace
from typing import Any

from fastapi import HTTPException
from pydantic import BaseModel, ValidationError


def _present(value: Any) -> bool:
    """A stored or supplied credential is "there" when it is non-empty."""
    return bool(value)


def moved_destinations(
    row: Any,
    changes: Mapping[str, Any],
    destination: Iterable[str],
    replaced: Iterable[str] = (),
) -> list[str]:
    """The destination fields ``changes`` moves away from what ``row`` holds."""
    moved = [f for f in replaced if changes.get(f)]
    for field in destination:
        if field not in changes:
            continue
        # Compared as text: an INET column reads back as a string while the
        # request may carry an ``IPv4Address``.
        if str(getattr(row, field, None)) != str(changes[field]):
            moved.append(field)
    return moved


def weakened_tls(row: Any, changes: Mapping[str, Any]) -> list[str]:
    """The TLS settings ``changes`` sets so the connection is checked less.

    Read from ``row`` and ``changes`` under the names ``use_tls``,
    ``verify_tls``, ``ca_bundle_pem`` and ``transport`` (WinRM); a row without
    one of them is taken to use TLS and verify it. A ``None`` or absent change
    keeps the stored value.

    Weakening is: turning TLS off; turning verification off; adding, replacing
    or removing the CA bundle while verification stays on; and switching WinRM
    to ``basic`` without verified TLS. Turning TLS or verification on is not.
    """

    def stored(name: str, default: Any) -> Any:
        value = getattr(row, name, None)
        return default if value is None else value

    def wanted(name: str, default: Any) -> Any:
        value = changes.get(name)
        return stored(name, default) if value is None else value

    use_tls, new_use_tls = bool(stored("use_tls", True)), bool(wanted("use_tls", True))
    verify, new_verify = bool(stored("verify_tls", True)), bool(wanted("verify_tls", True))
    out: list[str] = []
    if use_tls and not new_use_tls:
        out.append("use_tls")
    elif use_tls and verify:
        if not new_verify:
            out.append("verify_tls")
        elif "ca_bundle_pem" in changes and changes["ca_bundle_pem"] is not None:
            # ``str``: a free-form credential blob can carry a non-string.
            if str(changes["ca_bundle_pem"]).strip() != str(stored("ca_bundle_pem", "")).strip():
                out.append("ca_bundle_pem")
    if (
        wanted("transport", None) == "basic"
        and stored("transport", None) != "basic"
        and not (new_use_tls and new_verify)
    ):
        out.append("transport")
    return out


#: What the drivers assume for a TLS setting a stored blob does not carry.
WINRM_TLS_DEFAULTS: dict[str, Any] = {"use_tls": False, "verify_tls": False, "transport": "ntlm"}
VERIFY_TLS_DEFAULTS: dict[str, Any] = {"verify_tls": True}


def require_secret_for_weaker_tls(
    stored: Mapping[str, Any],
    changes: Mapping[str, Any],
    *,
    secret: str,
    defaults: Mapping[str, Any],
) -> None:
    """:func:`require_secret_with_destination_change` for TLS settings kept
    inside an encrypted credential blob (WinRM, FortiGate, Technitium).

    ``stored`` is the decrypted blob, ``defaults`` what the driver assumes for
    a setting the blob does not carry, ``changes`` the submitted part of it
    and ``secret`` the key that holds the credential (``""`` keeps it). A
    WinRM ``password`` goes with its ``username``: both are asked.
    """
    names = winrm_login_keys(secret)
    require_secret_with_destination_change(
        SimpleNamespace(**{**defaults, **stored}),
        changes,
        destination=(),
        secrets={name: stored.get(name) for name in names},
        blank_keeps=names,
    )


def winrm_login_keys(secret: str) -> tuple[str, ...]:
    """The blob keys that together are the credential named by ``secret``.
    A WinRM login is a ``password`` and its ``username``, and the API returns
    neither; a token is one value."""
    return ("password", "username") if secret == "password" else (secret,)


def winrm_port(creds: Mapping[str, Any]) -> int:
    """The port a WinRM connection with ``creds`` goes to: the stored one, else
    the default for ``use_tls`` (as ``drivers/_winrm.effective_winrm_settings``
    reads it)."""
    return int(creds.get("winrm_port") or (5986 if creds.get("use_tls") else 5985))


def require_secret_for_new_winrm_port(
    stored: Mapping[str, Any], changes: Mapping[str, Any]
) -> None:
    """422 when an edit of a stored WinRM blob moves the port the login is
    sent to (:func:`winrm_port`) without sending user name and password again.

    ``stored`` is the decrypted blob and ``changes`` the submitted part of it.
    """
    require_secret_with_destination_change(
        SimpleNamespace(winrm_port=winrm_port(stored)),
        {
            "winrm_port": winrm_port({**stored, **changes}),
            "password": changes.get("password"),
            "username": changes.get("username"),
        },
        destination=("winrm_port",),
        secrets={name: stored.get(name) for name in winrm_login_keys("password")},
        blank_keeps=winrm_login_keys("password"),
    )


def release_block_sync_credentials(
    row: Any,
    changes: Mapping[str, Any],
    *,
    destination: Iterable[str],
    credentials: Mapping[str, Any],
    label: str,
) -> bool:
    """Drop the stored block-sync write credentials when the target moves or
    its certificate is checked less strictly (:func:`weakened_tls`).

    The write credential is set from the block-sync page, not from the
    integration form, so such an edit cannot carry it again. It was entered for
    the connection as it was: it is cleared here (the operator enters it again
    for the new one), and an armed target is refused
    rather than left pushing with nothing, since disarming lifts what was
    pushed to the old destination. ``credentials`` maps each column to its
    empty value. Returns True when something was cleared.
    """
    moved = moved_destinations(row, changes, destination)
    weakened = weakened_tls(row, changes)
    if not moved and not weakened:
        return False
    if not any(getattr(row, col) for col in credentials):
        return False
    if getattr(row, "block_sync_enabled", False):
        if moved:
            detail = (
                f"{label} changed while block sync is armed: disarm block sync first, "
                "then enter its write credentials again for the new destination "
                "(stored credentials are not re-sent to a different destination)"
            )
        else:
            detail = (
                f"{weakened[0]} changed (the server's certificate is checked less strictly) "
                "while block sync is armed: disarm block sync first, then enter its "
                "write credentials again"
            )
        raise HTTPException(status_code=422, detail=detail)
    for col, empty in credentials.items():
        setattr(row, col, empty)
    return True


def require_secret_with_destination_change(
    row: Any,
    changes: Mapping[str, Any],
    *,
    destination: Iterable[str],
    secrets: Mapping[str, Any],
    replaced: Iterable[str] = (),
    transport: Iterable[str] = (),
    trust: Iterable[str] = (),
    trust_nouns: Mapping[str, str] | None = None,
    blank_keeps: Iterable[str] = (),
    labels: Mapping[str, str] | None = None,
) -> None:
    """422 when a destination field changes and a stored credential is kept.

    ``changes`` is the request's set fields (``exclude_unset``). ``destination``
    names the fields that decide where the credential is sent; a field counts
    as changed when its value differs from ``getattr(row, field)``. ``secrets``
    maps each request field that carries a credential to what is stored now
    (the encrypted column's value). Every stored credential must be present in
    ``changes`` for the edit to go through; a credential sent as ``""`` clears
    it, which also satisfies the rule since nothing is left to forward.

    ``replaced`` names destinations that are themselves stored encrypted (so
    they cannot be compared with the row): a non-empty value in ``changes``
    counts as a move.

    ``transport`` names destination fields that are settings of how the
    credential travels (not where it goes); the refusal then says the
    transport changed rather than the destination.

    ``trust`` names destination fields that decide which host keys or
    certificates are trusted (a replaced ``known_hosts``); the refusal then
    says the trusted host keys changed, which is true whether the new value is
    stricter or looser. ``trust_nouns`` names what a field trusts when that is
    not host keys.

    ``blank_keeps`` names the credential fields whose handler reads ``""`` as
    "keep the stored value" (the common integration convention) rather than
    "clear it". For those a blank is not a re-entry, so it does not satisfy the
    rule; a handler where ``""`` clears leaves the field out.

    TLS settings that weaken (:func:`weakened_tls`) count as a change too,
    without being named in ``destination``. ``labels`` maps a TLS setting's
    name to what the request calls it, for a caller that translates its own
    settings into the names :func:`weakened_tls` reads.
    """
    keeps_blank = set(blank_keeps)
    moved = moved_destinations(row, changes, destination, replaced)
    weakened = [f for f in weakened_tls(row, changes) if f not in moved]
    moved += weakened
    if not moved:
        return
    missing = [
        name
        for name, stored in secrets.items()
        if _present(stored)
        and (changes.get(name) is None or (name in keeps_blank and changes[name] == ""))
    ]
    if missing:
        # One refusal names them all (#6711).
        *others, name = missing
        if others:
            name = f"{', '.join(others)} and {name}"
        if moved[0] in set(trust):
            raise HTTPException(
                status_code=422,
                detail=(
                    f"{moved[0]} changed (the "
                    f"{(trust_nouns or {}).get(moved[0], 'trusted host keys')} are different): "
                    f"re-enter {name} in the same request"
                ),
            )
        if moved[0] in set(transport):
            raise HTTPException(
                status_code=422,
                detail=(
                    f"{moved[0]} changed to a less protected transport: "
                    f"re-enter {name} in the same request"
                ),
            )
        if moved[0] in set(weakened):
            raise HTTPException(
                status_code=422,
                detail=(
                    f"{(labels or {}).get(moved[0], moved[0])} changed "
                    "(the server's certificate is checked less "
                    f"strictly): re-enter {name} in the same request"
                ),
            )
        raise HTTPException(
            status_code=422,
            detail=(
                f"{moved[0]} changed: re-enter {name} in the same request "
                "(stored credentials are not re-sent to a different destination)"
            ),
        )


def checked_credential_block(model: type[BaseModel], value: Any) -> Any:
    """A server edit's credential block, or a ``ValueError`` saying what is
    wrong with it.

    The field is typed ``model | dict`` so that ``{}`` can mean "clear", and
    the union keeps a block that fails ``model`` as a plain dict: its password
    would count as sent again (:func:`sent_server_credential`) while nothing
    in the block is stored.
    """
    if not isinstance(value, dict) or not value:
        return value
    try:
        return model.model_validate(value)
    except ValidationError as exc:
        # Field and reason only: the submitted values hold the password.
        raise ValueError(
            "; ".join(
                f"{'.'.join(map(str, e['loc']))}: {e['msg'].removeprefix('Value error, ')}"
                for e in exc.errors()
            )
        ) from None


def sent_server_credential(windows_credentials: Any, cloud_credentials: Any) -> str | None:
    """What an agentless server edit says about its stored credential blob.

    ``None`` when the request does not re-supply it, ``""`` when it clears
    the blob, otherwise the new secret (the WinRM password or the REST API
    token). A request that carries only transport / port / TLS settings, or
    only one half of a WinRM login, keeps part of the stored credential and so
    returns ``None``.
    """
    for blob, secret_key in ((windows_credentials, "password"), (cloud_credentials, "api_token")):
        if blob is None:
            continue
        if isinstance(blob, Mapping) and not blob:
            return ""
        values = [
            blob.get(k) if isinstance(blob, Mapping) else getattr(blob, k, None)
            for k in winrm_login_keys(secret_key)
        ]
        if all(values):
            return str(values[0])
    return None


def require_secret_for_changed_connection(
    row: Any,
    supplied: Mapping[str, Any],
    *,
    destination: Iterable[str],
    secrets: Mapping[str, Any],
) -> None:
    """422 when a connection test on a stored row would use its credential
    against a destination other than the row's.

    A test that names a stored row falls back to the stored credential for
    every field it leaves blank. If it also names a different host, port or
    URL, that fallback would send the credential to the new place, so the
    request must carry the credential itself. Blank or absent fields mean "use
    the stored value" here and are not compared.
    """
    # A blank CA bundle is an override ("no CA of our own"), not "keep".
    given = {
        k: v for k, v in supplied.items() if v is not None and (v != "" or k == "ca_bundle_pem")
    }
    require_secret_with_destination_change(
        row,
        given,
        destination=destination,
        secrets=secrets,
        blank_keeps=secrets.keys(),
    )
