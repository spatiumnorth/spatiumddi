"""Shared WinRM / PowerShell execution chokepoint for the Windows drivers.

The Windows DNS and DHCP drivers both shell PowerShell to a Windows host
over WinRM (pywinrm). This module is the single place that builds the
session, picks transport/TLS, enforces timeouts, and — critically —
guards the ``powershell -EncodedCommand`` size limit so a large batch
fails *loudly and early* instead of silently overflowing the CMD.EXE
command-line cap and hard-failing an entire chunk (#426).

``run_ps`` is blocking — call it via ``asyncio.to_thread``.
"""

from __future__ import annotations

import base64
import re
import socket
import unicodedata
from typing import Any

import structlog

logger = structlog.get_logger(__name__)

# PowerShell is dispatched as ``powershell -NonInteractive -encodedcommand
# <b64>`` wrapped by CMD.EXE (``skip_cmd_shell=False``), so the whole command line
# is bound by CMD's ~8191-char limit. The encoded command is
# ``base64(utf-16-le(script))`` ≈ 2.67× the script's character count. We
# budget conservatively, leaving headroom for the ``powershell.exe
# -EncodedCommand `` prefix + CMD quoting. Dispatchers pack batches under
# this via ``encoded_command_len``.
MAX_ENCODED_COMMAND = 7800

# Timeouts: read_timeout must be strictly greater than operation_timeout
# (pywinrm asserts this). Without them a wedged call retries the
# output-receive indefinitely and ties up a worker thread forever (#426).
_OPERATION_TIMEOUT_SEC = 120
_READ_TIMEOUT_SEC = 150


# #4775 / #6169 — the connect bound for every call. pywinrm has one timeout
# (``read_timeout_sec``) that also bounds the TCP connect, so a host that answers
# nothing holds a call for the OS connect timeout (~127 s) before it fails, past
# the 60 s after which the web proxy gives up on the request. ``run_ps`` checks
# the port with this short bound first.
PROBE_CONNECT_TIMEOUT_SEC = 10.0

# #6168 — PowerShell writes stdout (and stderr) in the console's OEM code page
# (437, 850, ...) unless told otherwise, and ``run_ps`` decodes them as UTF-8, so
# every non-ASCII name, TXT value or description came back damaged, and a later
# write sent the damaged text to Windows. Prefixed to every script; the ``try``
# is for a host with no console to set.
_PS_UTF8_OUTPUT = "try{[Console]::OutputEncoding=New-Object Text.UTF8Encoding $false}catch{}\n"


# A script over the command-line budget can be handed to PowerShell on stdin
# instead: the command line then carries only this loader, and the script
# follows as base64 (ASCII, so the console's input code page cannot damage it).
_PS_STDIN_LOADER = (
    "& ([ScriptBlock]::Create([Text.Encoding]::Unicode.GetString("
    "[Convert]::FromBase64String([Console]::In.ReadToEnd()))))"
)
# One WinRM ``Send`` per this many bytes, well under the default envelope limit.
_STDIN_CHUNK = 65536


class WinRMCommandTooLong(RuntimeError):
    """The encoded PowerShell command exceeds the CMD.EXE line budget.

    Raised before dispatch so the caller can split the batch rather than
    let CMD.EXE truncate it into a cryptic parser error.
    """


# Every character PowerShell's tokenizer treats as a single quote. A
# single-quoted literal ends at any of them, and a quote is written inside
# the literal by doubling the same character, so each must be doubled.
_PS_SINGLE_QUOTES = "'\u2018\u2019\u201a\u201b"
_PS_SINGLE_QUOTE_TABLE = {ord(c): c * 2 for c in _PS_SINGLE_QUOTES}


def ps_single_quote_escape(value: str | None) -> str:
    """Escape ``value`` for the inside of a PowerShell single-quoted literal.

    The one definition of this rule: every driver, and the runbook text,
    goes through it (a sweep test fails on a private copy).
    """
    return (value or "").translate(_PS_SINGLE_QUOTE_TABLE)


def ps_single_quote(value: str | None) -> str:
    """Return ``value`` as a complete PowerShell single-quoted literal."""
    return "'" + ps_single_quote_escape(value) + "'"


def ps_one_line(value: str | None) -> str:
    """``value`` with every control or line-separator character replaced by a space.

    For a value written OUTSIDE a literal, such as in a ``#`` comment, where a
    line break would end the comment and start a statement, and for script text
    an operator copies out of a Markdown code fence, where a line break could
    close the fence. No host or zone name legitimately contains one of these
    characters, so nothing correct is lost.
    """
    return "".join(
        " " if unicodedata.category(c) in ("Cc", "Zl", "Zp") else c for c in (value or "")
    )


def encoded_command_len(script: str) -> int:
    """Length of the base64 ``-EncodedCommand`` payload ``run_ps`` would
    send for ``script`` (its output-encoding line included, UTF-16-LE →
    base64). Dispatchers use this to pack a batch under
    ``MAX_ENCODED_COMMAND``."""
    return len(base64.b64encode((_PS_UTF8_OUTPUT + script).encode("utf-16-le")))


# The WinRM transports this build can actually speak (#1128). pywinrm names
# more — ``kerberos`` among them — but Kerberos needs the ``gssapi`` package
# and the system Kerberos libraries, which have no Linux wheel and are not in
# the images, plus realm / KDC configuration the control plane has nowhere to
# take from. It was offered anyway and failed on every call, so it is not
# offered at all now. Real Kerberos support is tracked in #1128.
SUPPORTED_TRANSPORTS: tuple[str, ...] = ("ntlm", "credssp", "basic")

KERBEROS_UNSUPPORTED = (
    "The kerberos WinRM transport is not supported: the images carry no Kerberos "
    "(GSSAPI) libraries, so it has never been able to connect. Use ntlm, or credssp "
    "where the server has to reach another one (Windows DHCP failover management). "
    "Kerberos support is tracked in issue #1128."
)


def validate_transport(value: str | None) -> str | None:
    """Pydantic field-validator body shared by the DNS and DHCP credential
    inputs: refuse a transport this build cannot speak, at save rather than at
    the first call."""
    if value is None:
        return None
    if value == "kerberos":
        raise ValueError(KERBEROS_UNSUPPORTED)
    if value not in SUPPORTED_TRANSPORTS:
        raise ValueError(f"transport must be one of {', '.join(SUPPORTED_TRANSPORTS)}")
    return value


# The non-secret connection settings of a stored WinRM credential blob. The
# server responses echo these (never ``username`` / ``password``) so an edit
# dialog can show what is stored instead of a hard-coded default.
WINRM_SETTING_KEYS: tuple[str, ...] = ("winrm_port", "transport", "use_tls", "verify_tls")


def effective_winrm_settings(creds: dict[str, Any]) -> dict[str, Any]:
    """The connection settings ``run_ps`` will actually use for ``creds``.

    One reading for the session builder and the API echo, so what an edit
    dialog shows is what the next WinRM call does — including for a blob
    stored without one of the keys.
    """
    use_tls = bool(creds.get("use_tls", False))
    return {
        "winrm_port": int(creds.get("winrm_port") or (5986 if use_tls else 5985)),
        "transport": creds.get("transport") or "ntlm",
        "use_tls": use_tls,
        "verify_tls": bool(creds.get("verify_tls", False)),
    }


def winrm_settings_diff(
    before: dict[str, Any] | None, after: dict[str, Any]
) -> dict[str, dict[str, Any]]:
    """``{key: {"old": …, "new": …}}`` for each effective setting that moved.

    For the audit row: a credential update records the old and new value of
    every non-secret setting it changed, not just the key names it carried.
    ``before`` is None when nothing was stored.
    """
    new = effective_winrm_settings(after)
    old = effective_winrm_settings(before) if before is not None else None
    return {
        k: {"old": old[k] if old is not None else None, "new": new[k]}
        for k in WINRM_SETTING_KEYS
        if old is None or old[k] != new[k]
    }


def _warn_insecure_transport(host: str, transport: str, use_tls: bool, verify_tls: bool) -> None:
    """Emit a one-time-ish WARNING when the WinRM transport is insecure,
    matching the #289 hardening on the proxmox / unifi / opnsense / ftp
    clients (which previously logged nothing about disabled TLS)."""
    if use_tls and not verify_tls:
        logger.warning(
            "winrm_tls_verification_disabled",
            host=host,
            hint=(
                "WinRM over HTTPS with certificate validation OFF "
                "(verify_tls=false) — set verify_tls and install the host "
                "cert to authenticate the server."
            ),
        )
    if not use_tls and transport == "basic":
        logger.warning(
            "winrm_cleartext_basic_auth",
            host=host,
            hint=(
                "WinRM basic auth over plain HTTP ships the password "
                "effectively in cleartext — use ntlm or enable TLS."
            ),
        )


_PS_FQID = "FullyQualifiedErrorId"
# The position header of an error record ("At line:4 char:13"; the words are
# translated on a non-English Windows, the two numbers are not).
_PS_POSITION_RE = re.compile(r":\d+\s*(?:\S+\s*)?:\s*\d+$")
# One optional "(...)" inside the id. The second run of text sits inside that
# group, so an unclosed id is scanned once and not once per split point.
_PS_FQID_SUFFIX_RE = re.compile(rf" \({_PS_FQID} : [^()]*(?:\([^()]*\)[^()]*)?\)")


def _compact_ps_records(text: str) -> str:
    """Each PowerShell error record in ``text`` as its message followed by its
    ``FullyQualifiedErrorId``."""
    records: list[str] = []
    message: list[str] = []
    fqid: list[str] = []
    in_info = False

    def flush() -> None:
        said = " ".join(message)
        ident = "".join(fqid)
        # A ``throw "text"`` record names its own message as the id.
        if ident and "".join(ident.split()) not in "".join(said.split()):
            said = f"{said} ({_PS_FQID} : {ident})"
        if said:
            records.append(said)
        message.clear()
        fqid.clear()

    for line in text.splitlines():
        stripped = line.strip()
        if fqid:
            # A long id wraps onto indented lines; anything else is the next record.
            if line.startswith("   ") and stripped and not stripped.startswith("+"):
                fqid.append(stripped)
                continue
            flush()
            in_info = False
        if not in_info and stripped.startswith("+"):
            if message and _PS_POSITION_RE.search(message[-1]):
                message.pop()
            in_info = True
        if not in_info:
            if stripped:
                message.append(stripped)
        elif stripped.startswith(f"+ {_PS_FQID}"):
            fqid.append(stripped.partition(":")[2].strip())
    flush()
    # Nothing but position lines: better the text as it came than none.
    return "; ".join(records) or text


def ps_error_text(text: str, limit: int | None = None) -> str:
    """A PowerShell error fit to store or show (#6157).

    The message comes first, then the ``FullyQualifiedErrorId`` that names the
    cause (``WIN32 1722`` is "RPC server unavailable"). The position block and
    ``CategoryInfo`` are dropped: they pushed the id past every length cap, and
    the source line they quote can carry what the script was given. With
    ``limit``, the message is what gets cut and the first id is kept. Text that
    holds no error record is returned as it is, cut to ``limit``. NULs are
    dropped: the text is the server's, and Postgres refuses one.
    """
    text = text.replace("\x00", "")
    if "+ CategoryInfo" in text or f"+ {_PS_FQID}" in text:
        text = _compact_ps_records(text)
    if limit is None or len(text) <= limit:
        return text
    found = _PS_FQID_SUFFIX_RE.search(text)
    if found is None or len(found.group()) >= limit - 1:
        return text[:limit]
    head = text[: min(found.start(), limit - len(found.group()) - 1)]
    return f"{head.rstrip()}\u2026{found.group()}"


def _run_non_interactive(session: Any, script: str) -> Any:
    """``winrm.Session.run_ps`` with ``-NonInteractive``.

    Without it a cmdlet that asks for confirmation waits for an answer that
    never comes, and pywinrm keeps reading for as long as the command runs, so
    the call never returns and the PowerShell process stays on the host
    (#6175). pywinrm's ``run_ps`` takes no switches, so this repeats it,
    including the error cleaning that turns CLIXML on stderr into text.
    """
    encoded = base64.b64encode(script.encode("utf-16-le")).decode("ascii")
    result = session.run_cmd(f"powershell -NonInteractive -encodedcommand {encoded}")
    if result.std_err:
        result.std_err = session._clean_error_msg(result.std_err)
    return result


def run_ps(
    host: str,
    creds: dict[str, Any],
    script: str,
    *,
    op_label: str = "winrm",
    connect_timeout_sec: float | None = None,
    stdin_if_too_long: bool = False,
) -> str:
    """Run a PowerShell script on a Windows host over WinRM.

    Blocking — call via ``asyncio.to_thread``. Returns stdout as text.
    Raises :class:`WinRMCommandTooLong` if the encoded command would
    overflow the CMD.EXE budget (split the batch and retry), or
    ``RuntimeError`` on a non-zero exit / WinRM transport error. With
    ``stdin_if_too_long`` such a script is sent on stdin instead of refused,
    for callers whose script cannot be split.

    Before the session, a TCP connection to the WinRM port is opened with
    ``connect_timeout_sec`` (default ``PROBE_CONNECT_TIMEOUT_SEC``) and
    ``RuntimeError`` raised if it fails, so a host that answers nothing fails in
    seconds instead of after pywinrm's ~135 s (#4775, #6169). It bounds the
    connect only, never a running script. Skipped when the environment routes
    the endpoint through an HTTP proxy, which a direct connect cannot test.
    """
    # Guard the size BEFORE building a session so an oversized batch is a
    # clear, catchable error rather than a truncated-command failure.
    enc_len = encoded_command_len(script)
    over_budget = enc_len > MAX_ENCODED_COMMAND
    if over_budget and not stdin_if_too_long:
        raise WinRMCommandTooLong(
            f"{op_label}: encoded PowerShell command is {enc_len} chars, over the "
            f"{MAX_ENCODED_COMMAND} CMD.EXE budget — split the batch into smaller chunks"
        )

    # Deferred import: keeps celery-worker startup light and means hosts
    # that only run agent-based drivers don't need the pywinrm wheel.
    import winrm  # noqa: PLC0415
    from requests.utils import get_environ_proxies  # noqa: PLC0415

    settings = effective_winrm_settings(creds)
    transport = settings["transport"]
    if transport == "kerberos":
        # A server saved with Kerberos before #1128 — say why, instead of
        # letting pywinrm fail on the missing library.
        raise RuntimeError(KERBEROS_UNSUPPORTED + " Edit the server and pick another transport.")
    use_tls = settings["use_tls"]
    verify_tls = settings["verify_tls"]
    port = settings["winrm_port"]
    scheme = "https" if use_tls else "http"
    endpoint = f"{scheme}://{host}:{port}/wsman"

    _warn_insecure_transport(host, transport, use_tls, verify_tls)

    # pywinrm takes a proxy from the environment (HTTP_PROXY / HTTPS_PROXY /
    # NO_PROXY); requests' own reading of those rules says whether one applies.
    if not get_environ_proxies(endpoint):
        bound = connect_timeout_sec or PROBE_CONNECT_TIMEOUT_SEC
        try:
            socket.create_connection((host, port), timeout=bound).close()
        except OSError as exc:
            raise RuntimeError(
                f"{op_label}: cannot connect to {host}:{port} within {bound:g}s: {exc}"
            ) from exc

    session = winrm.Session(
        endpoint,
        auth=(creds.get("username", ""), creds.get("password", "")),
        transport=transport,
        server_cert_validation="validate" if verify_tls else "ignore",
        operation_timeout_sec=_OPERATION_TIMEOUT_SEC,
        read_timeout_sec=_READ_TIMEOUT_SEC,
    )
    if over_budget:
        result = _run_ps_over_stdin(session, _PS_UTF8_OUTPUT + script)
    else:
        result = _run_non_interactive(session, _PS_UTF8_OUTPUT + script)
    stdout = (result.std_out or b"").decode("utf-8-sig", errors="replace")
    stderr = (result.std_err or b"").decode("utf-8", errors="replace")
    if result.status_code != 0:
        detail = stderr.strip() or stdout.strip() or "<no output>"
        raise RuntimeError(ps_error_text(f"winrm exit={result.status_code}: {detail}"))
    return stdout


def _run_ps_over_stdin(session: Any, script: str) -> Any:
    """``session.run_ps`` for a script too long for a command line."""
    from winrm import Response  # noqa: PLC0415

    loader = base64.b64encode(_PS_STDIN_LOADER.encode("utf-16-le")).decode("ascii")
    payload = base64.b64encode(script.encode("utf-16-le"))
    protocol = session.protocol
    shell_id = protocol.open_shell()
    try:
        command_id = protocol.run_command(
            shell_id, f"powershell -NoProfile -NonInteractive -encodedcommand {loader}"
        )
        for start in range(0, len(payload), _STDIN_CHUNK):
            protocol.send_command_input(
                shell_id,
                command_id,
                payload[start : start + _STDIN_CHUNK],
                end=start + _STDIN_CHUNK >= len(payload),
            )
        result = Response(protocol.get_command_output(shell_id, command_id))
        protocol.cleanup_command(shell_id, command_id)
    finally:
        protocol.close_shell(shell_id)
    if result.std_err:
        # PowerShell serialises stderr as CLIXML; ``run_ps`` does the same.
        result.std_err = session._clean_error_msg(result.std_err)
    return result
