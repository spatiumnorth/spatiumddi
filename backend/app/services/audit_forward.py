"""External forwarding for audit-log events.

Subscribes to the SQLAlchemy ``after_commit`` lifecycle on every async
session and, for each successfully committed ``AuditLog`` row, fans
the event out to every enabled ``AuditForwardTarget`` using that
target's configured output format and transport.

Supported output formats (syslog kind):

* ``rfc5424_json``  RFC 5424 envelope, JSON body. Default — most
  modern SIEMs (Splunk, Elastic, Graylog) auto-parse embedded JSON.
* ``rfc5424_cef``   RFC 5424 envelope, CEF 0 body. ArcSight + many
  commercial SIEMs.
* ``rfc5424_leef``  RFC 5424 envelope, LEEF 2.0 body. IBM QRadar.
* ``rfc3164``       Legacy BSD syslog — short PRI + timestamp + host
  + tag. For collectors that don't speak 5424.
* ``json_lines``    No syslog wrapper, just one JSON object per line.
  For raw TCP/UDP inputs on Logstash / Fluentd / Vector.

Webhook targets always deliver compact JSON (the HTTP body); the
``format`` column is ignored for ``kind="webhook"``.

Design notes:

* **Never blocks the commit.** The hook collects audit rows inside
  ``after_flush`` while they still have IDs, then schedules delivery
  in ``after_commit`` via ``after_commit_dispatch.dispatch`` — the
  request loop in the api, a per-process background loop in a Celery
  worker, where the task's own loop cancelled it on return (#1168).
* **One task per target per row.** A dead collector isolates to its
  own target; others still see the event.
* **Legacy flat-config fallback.** When no ``AuditForwardTarget``
  rows exist (fresh install + operator hasn't migrated), we still
  read the flat ``audit_forward_*`` columns on ``PlatformSettings``
  so existing deployments keep working through the upgrade.

See ``docs/OBSERVABILITY.md`` for the operator-facing view.
"""

from __future__ import annotations

import asyncio
import ipaddress
import json
import re
import socket
import ssl
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager
from contextvars import ContextVar
from datetime import UTC, datetime
from email.message import EmailMessage
from email.utils import make_msgid, parseaddr
from typing import Any
from urllib.parse import urlsplit

import httpx
import structlog
from sqlalchemy import event, select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.config import settings as _app_settings
from app.db import task_connect_args
from app.models.audit import AuditLog
from app.models.audit_forward import AuditForwardTarget
from app.models.settings import PlatformSettings
from app.services import dispatch_db, forward_status
from app.services.after_commit_dispatch import dispatch
from app.services.audit_redact import redact_audit_payload, redact_audit_value
from app.services.forward_secrets import redact, reveal, secret_url_in_flight, url_display

logger = structlog.get_logger(__name__)

# ── RFC 5424 constants ─────────────────────────────────────────────────────

# Severity: 0=emerg, 1=alert, 2=crit, 3=err, 4=warn, 5=notice, 6=info, 7=debug
_SEVERITY_SUCCESS = 6  # info
_SEVERITY_DENIED = 4  # warning
_SEVERITY_FAILED = 3  # err
_SEVERITY_CRITICAL = 2  # crit — alert severity "critical" only (#1031)

_APP_NAME = "spatiumddi"
_MSG_ID = "AUDIT"

_SINGLETON_ID = 1

_PENDING_ATTR = "__spatium_audit_forward_pending__"

# min_severity filter — higher rank means more severe. Keeps the
# filter logic a single numeric compare.
#
# TWO vocabularies land here, and #1031 was filed because only one of
# them was ranked. Audit rows bucket to ``info`` / ``warn`` / ``error`` /
# ``denied`` (the values a target's ``min_severity`` may be set to);
# alert + digest events carry ``info`` / ``warning`` / ``critical``
# directly. Both are ranked on ONE scale so the gate is still a single
# compare and an operator's threshold means the same thing whichever
# stream the event came from.
#
# ``critical`` sits at the TOP of the scale, level with ``denied``,
# deliberately: ``denied`` is the strictest threshold an operator can
# select, and a threshold that silently opts you out of the most severe
# alerts is the exact defect #1031 is about — just narrower.
_SEVERITY_RANK = {
    "info": 0,
    "warn": 1,
    "warning": 1,
    "error": 2,
    "denied": 3,
    "critical": 3,
}


# ── Event payload ──────────────────────────────────────────────────────────


def _serialize(row: AuditLog) -> dict[str, Any]:
    """Neutral JSON shape — consumed by every formatter + the webhook."""
    ts = getattr(row, "timestamp", None) or datetime.now(UTC)
    return {
        "id": str(row.id),
        "timestamp": ts.isoformat(),
        "action": row.action,
        "resource_type": row.resource_type,
        "resource_id": row.resource_id,
        "resource_display": row.resource_display,
        "result": row.result,
        "user_id": str(row.user_id) if row.user_id else None,
        "user_display_name": row.user_display_name,
        "auth_source": row.auth_source,
        # The address the request came from, as the row holds it (#6069).
        # ``None`` when the row records none: worker and beat changes, and
        # rows written before #6076.
        "source_ip": str(row.source_ip) if row.source_ip else None,
        "changed_fields": row.changed_fields or [],
        "old_value": row.old_value,
        "new_value": row.new_value,
    }


def _severity_bucket(result: str | None, action: str | None = None) -> str:
    """Bucket an audit row's ``result`` for the PRI / CEF / LEEF severity
    and the ``min_severity`` gate.

    #1874: three result spellings used to fall through to ``info``, so a
    target filtered above info dropped them:

    * ``failure`` on a ``login`` row is a rejected sign-in (bad password,
      bad MFA code, locked or disabled account). It buckets with
      ``denied``, not ``error``: the system worked and refused an
      unauthenticated request, which is what ``denied`` means for an
      authenticated one, and RFC 5424 severity 4 (warning) is where
      authentication failures conventionally sit. ``err`` (3) means the
      system itself failed — a provider timeout on the same ``login``
      action is audited ``error`` and keeps that bucket. It also puts a
      failed sign-in through the strictest selectable threshold, which
      is the one an operator picks to see security refusals only.
    * ``failure`` on anything else (a backup run, a backup drill, a
      Wake-on-LAN send, an auth-provider test) is an operation that did
      not work, so it ranks with ``failed``.
    * ``forbidden`` is a refused request (non-superadmin break-glass or
      secret reveal, throttled supervisor registration), the same thing
      ``denied`` records under another name.
    """
    r = (result or "").lower()
    if r in ("denied", "forbidden"):
        return "denied"
    if r == "failure" and (action or "").lower() == "login":
        return "denied"
    if r in ("failed", "failure", "error"):
        return "error"
    return "info"


# ── Payload-shape adapters (issue #1031) ───────────────────────────────────
#
# THREE payload shapes reach the renderers below, and every one of them is
# delivered by the same ``_deliver_to_target``:
#
#   * audit rows   — ``timestamp`` + ``result`` + ``action`` + ``resource_*``
#   * alert events — ``fired_at``  + ``severity`` + ``rule_name`` + ``message``
#   * AI digests   — ``fired_at``  + ``severity`` + ``title`` + ``summary``
#
# Everything here used to read the AUDIT keys unconditionally, so the other
# two were mis-rendered in four separate ways at once: dropped by a
# ``min_severity`` gate that bucketed them all to ``info``, stamped with a
# syslog PRI that said "informational" on the wire whatever the alert
# actually was, given CEF severity 3 for the same reason, and — for the
# three RFC 5424 formats, ``rfc5424_json`` among them, which is the
# DEFAULT — raised ``KeyError: 'timestamp'`` and never delivered at all.
#
# The last one hid the other three: ``alerts._deliver`` catches the
# exception per-target and logs ``alert_deliver_failed``, so a syslog
# target simply received nothing. And the "Test target" button sends an
# audit-shaped payload with ``min_severity`` forced to None, so the probe
# was green on a target that could not carry a single real alert.
#
# These adapters are the one place the shapes are reconciled; every
# renderer and the delivery gate go through them.


def _payload_severity(payload: dict[str, Any]) -> str:
    """The event's severity as a string, whichever shape it arrived in.

    Audit rows expose ``result`` (which we map via ``_severity_bucket``);
    alert + digest payloads carry ``severity`` directly (``info`` /
    ``warning`` / ``critical``).
    """
    sev = payload.get("severity")
    if isinstance(sev, str) and sev:
        return sev.lower()
    action = payload.get("action")
    return _severity_bucket(payload.get("result"), action if isinstance(action, str) else None)


def _payload_timestamp(payload: dict[str, Any]) -> str:
    """The event time, as an ISO-8601 string.

    Audit rows carry ``timestamp``; alerts and digests carry ``fired_at``.
    Falls back to now() rather than raising: a syslog line stamped a
    millisecond late is a far better outcome than a delivery that fails,
    which is what the bare ``payload["timestamp"]`` lookup used to do.
    """
    for key in ("timestamp", "fired_at"):
        value = payload.get(key)
        if isinstance(value, str) and value:
            return value
    return datetime.now(UTC).isoformat()


#: CEF (0-10) and LEEF (1-10) both want a NUMBER. 3/6/9 is valid in
#: both, and the audit half of it is exactly what ``_render_cef`` has
#: always emitted — so sharing one map adds LEEF's missing ``sev``
#: without moving a single existing CEF line.
_SCALED_SEVERITY = {
    "info": 3,
    "warn": 6,
    "warning": 6,
    "error": 6,
    "denied": 9,
    "critical": 9,
}


def _payload_scaled_severity(payload: dict[str, Any]) -> int:
    """CEF / LEEF numeric severity.

    Defaults to 6 (medium) rather than 3 for an unrecognised value,
    because reporting an unknown severity as *informational* is how a
    real event gets filtered out of a SIEM.
    """
    return _SCALED_SEVERITY.get(_payload_severity(payload), 6)


def _payload_syslog_severity(payload: dict[str, Any]) -> int:
    """RFC 5424 numeric severity for the PRI field.

    The audit mappings are unchanged byte-for-byte (a change there would
    move every line an existing collector already indexes); the alert
    severities are added alongside.
    """
    sev = _payload_severity(payload)
    if sev == "critical":
        return _SEVERITY_CRITICAL
    if sev in ("denied", "warning", "warn"):
        return _SEVERITY_DENIED
    if sev == "error":
        return _SEVERITY_FAILED
    return _SEVERITY_SUCCESS


def _payload_source_address(
    payload: dict[str, Any],
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """The source address for the CEF / LEEF address keys, which a collector
    types as an IP: ``None`` when there is none or it does not parse, so the
    key is left out. An IPv6 zone id (``%eth0``) is dropped."""
    value = payload.get("source_ip")
    if not isinstance(value, str) or not value:
        return None
    try:
        return ipaddress.ip_address(value.split("%", 1)[0])
    except ValueError:
        return None


def _hostname() -> str:
    return socket.gethostname() or "spatiumddi"


# ── Formatters ─────────────────────────────────────────────────────────────


# MSGID of the log-stream events (#4545); audit rows and alerts keep ``AUDIT``.
_STREAM_MSG_IDS = {"dns_query_log": "DNSQUERY", "dhcp_activity_log": "DHCPLOG"}


def _render_rfc5424_prefix(facility: int, severity: int, ts: str, msg_id: str = _MSG_ID) -> str:
    pri = (facility << 3) | severity
    return f"<{pri}>1 {ts} {_hostname()} {_APP_NAME} - {msg_id} -"


def _render_rfc5424_json(facility: int, payload: dict[str, Any]) -> str:
    severity = _payload_syslog_severity(payload)
    msg_id = _STREAM_MSG_IDS.get(str(payload.get("stream")), _MSG_ID)
    prefix = _render_rfc5424_prefix(facility, severity, _payload_timestamp(payload), msg_id)
    return prefix + " " + json.dumps(payload, separators=(",", ":"), default=str)


def _cef_escape(s: Any) -> str:
    """Escape a CEF extension value.

    CEF reserves ``\\`` and ``=`` in extension values and ``|`` in the
    header pipe-separated fields. Per the spec any value containing
    those characters must be backslash-escaped.
    """
    v = "" if s is None else str(s)
    return v.replace("\\", "\\\\").replace("=", "\\=").replace("\n", " ").replace("\r", " ")


def _cef_header_escape(s: Any) -> str:
    v = "" if s is None else str(s)
    return v.replace("\\", "\\\\").replace("|", "\\|").replace("\n", " ")


def _render_cef(payload: dict[str, Any]) -> str:
    """ArcSight CEF 0 body.

    Fixed header: ``CEF:0|Vendor|Product|Version|SignatureID|Name|Severity``
    then key=value extension pairs. CEF severity is 0-10; we map our
    three audit buckets to 3/6/9 for info/error/denied, and the alert
    severities alongside them (#1031).
    """
    sev = _payload_scaled_severity(payload)
    action = payload.get("action") or "audit"
    resource_type = payload.get("resource_type") or ""
    signature = f"{resource_type}:{action}" if resource_type else action
    name = payload.get("resource_display") or signature
    # Alert + digest events carry none of the audit identifiers, so
    # without this they rendered as a content-free ``…|audit|audit|3|``
    # line: two different alerts were indistinguishable in the SIEM.
    if payload.get("kind") in ("alert", "digest"):
        signature = str(payload.get("rule_type") or payload.get("kind") or "alert")
        name = str(
            payload.get("rule_name") or payload.get("title") or payload.get("kind") or "alert"
        )

    header = "|".join(
        _cef_header_escape(x)
        for x in [
            "CEF:0",
            "SpatiumDDI",
            "SpatiumDDI",
            "1.0",
            signature,
            name,
            str(sev),
        ]
    )

    # CEF types ``src`` as an IPv4 address. An IPv6 one goes in the labelled
    # custom field the dictionary reserves for the source.
    address = _payload_source_address(payload)
    ipv4 = str(address) if address is not None and address.version == 4 else None
    ipv6 = str(address) if address is not None and address.version == 6 else None

    ext_fields: list[tuple[str, Any]] = [
        ("act", payload.get("action")),
        ("outcome", payload.get("result")),
        ("suser", payload.get("user_display_name")),
        ("src", ipv4),
        ("c6a2Label", "Source IPv6 Address" if ipv6 else None),
        ("c6a2", ipv6),
        ("duser", payload.get("resource_display")),
        ("cs1Label", "resource_type"),
        ("cs1", payload.get("resource_type")),
        ("cs2Label", "resource_id"),
        ("cs2", payload.get("resource_id")),
        ("cs3Label", "auth_source"),
        ("cs3", payload.get("auth_source")),
        ("cs4Label", "changed_fields"),
        ("cs4", ",".join(payload.get("changed_fields") or [])),
        ("externalId", payload.get("id") or payload.get("rule_id")),
        ("rt", _payload_timestamp(payload)),
        # Alert / digest fields. Empty on an audit row, so they drop out
        # of the extension list below exactly like the audit fields do on
        # an alert.
        ("cs5Label", "rule_name"),
        ("cs5", payload.get("rule_name") or payload.get("title")),
        ("cs6Label", "subject"),
        ("cs6", payload.get("subject_display")),
        ("msg", payload.get("message")),
    ]
    ext = " ".join(f"{k}={_cef_escape(v)}" for k, v in ext_fields if v not in (None, ""))
    return f"{header}|{ext}"


def _render_rfc5424_cef(facility: int, payload: dict[str, Any]) -> str:
    severity = _payload_syslog_severity(payload)
    prefix = _render_rfc5424_prefix(facility, severity, _payload_timestamp(payload))
    return prefix + " " + _render_cef(payload)


#: Declared in the LEEF header's DelimiterChar field. ``^`` rather than
#: the LEEF default of tab, because tab gets mangled over UDP on some
#: relays — which is why ``_leef_escape`` must escape THIS character.
_LEEF_DELIMITER = "^"


def _leef_escape(s: Any) -> str:
    v = "" if s is None else str(s)
    # ``_render_leef`` declares ``^`` as its delimiter (DelimiterChar
    # ``5e``), NOT the LEEF default of tab — so ``^`` is the character
    # that must be escaped here, and it was not. An unescaped one inside
    # a value splits the record and every field after it is lost. That
    # got sharply more likely when free-form text started coming through
    # (``msg`` carries an alert message, or the AI digest's generated
    # summary), which is why it is fixed alongside them. Tabs are still
    # flattened, since the default delimiter is what a relay may
    # re-parse against.
    return (
        v.replace("\\", "\\\\")
        .replace("=", "\\=")
        .replace(_LEEF_DELIMITER, "\\" + _LEEF_DELIMITER)
        .replace("\t", " ")
        .replace("\n", " ")
    )


def _render_leef(payload: dict[str, Any]) -> str:
    """IBM QRadar LEEF 2.0 body.

    ``LEEF:2.0|Vendor|Product|Version|EventID|DelimiterChar|key=val<delim>…``
    We use ``^`` as the delimiter (DelimiterChar hex ``5e``) because tab
    gets mangled over UDP on some relays.
    """
    action = payload.get("action") or "audit"
    resource_type = payload.get("resource_type") or ""
    event_id = f"{resource_type}:{action}" if resource_type else action
    if payload.get("kind") in ("alert", "digest"):
        event_id = str(payload.get("rule_type") or payload.get("kind") or "alert")

    # The DelimiterChar field DECLARES the delimiter; it is a header
    # control character, not a value, so it must not go through
    # ``_leef_escape`` — which now escapes ``^`` and would emit ``\^``,
    # telling a parser the delimiter is backslash-caret. Caught by the
    # pre-existing header test the moment the escape was added.
    header = (
        "|".join(_leef_escape(x) for x in ["LEEF:2.0", "SpatiumDDI", "SpatiumDDI", "1.0", event_id])
        + "|"
        + _LEEF_DELIMITER
    )

    # LEEF's ``src`` takes IPv4 or IPv6.
    address = _payload_source_address(payload)

    fields: list[tuple[str, Any]] = [
        ("devTime", _payload_timestamp(payload)),
        # NUMERIC. LEEF 2.0 defines ``sev`` as an integer 1-10, so a
        # word here ("critical") is not a value QRadar can map — it
        # leaves the event at default severity, which is the same
        # "the wire says informational" defect being fixed for the
        # syslog PRI and for CEF.
        ("sev", _payload_scaled_severity(payload)),
        ("devTimeFormat", "yyyy-MM-dd'T'HH:mm:ss.SSSXXX"),
        ("act", payload.get("action")),
        ("outcome", payload.get("result")),
        ("usrName", payload.get("user_display_name")),
        ("userId", payload.get("user_id")),
        ("src", str(address) if address is not None else None),
        ("resourceType", payload.get("resource_type")),
        ("resourceId", payload.get("resource_id")),
        ("resource", payload.get("resource_display")),
        ("authSource", payload.get("auth_source")),
        ("changedFields", ",".join(payload.get("changed_fields") or [])),
        ("externalId", payload.get("id") or payload.get("rule_id")),
        ("ruleName", payload.get("rule_name") or payload.get("title")),
        ("subject", payload.get("subject_display")),
        ("msg", payload.get("message")),
    ]
    body = _LEEF_DELIMITER.join(f"{k}={_leef_escape(v)}" for k, v in fields if v not in (None, ""))
    return f"{header}|{body}"


def _render_rfc5424_leef(facility: int, payload: dict[str, Any]) -> str:
    severity = _payload_syslog_severity(payload)
    prefix = _render_rfc5424_prefix(facility, severity, _payload_timestamp(payload))
    return prefix + " " + _render_leef(payload)


def _render_rfc3164(facility: int, payload: dict[str, Any]) -> str:
    """Legacy BSD syslog per RFC 3164.

    ``<PRI>Mmm dd HH:MM:SS host tag: msg``. Month/day/time are in the
    local system's convention — no year, no timezone. Body is compact
    JSON (keeps parsing simple for legacy collectors that index via
    regex).
    """
    severity = _payload_syslog_severity(payload)
    pri = (facility << 3) | severity
    try:
        ts = datetime.fromisoformat(_payload_timestamp(payload))
    except (KeyError, ValueError, TypeError):
        ts = datetime.now(UTC)
    # RFC 3164: single-digit days get a leading space, not zero.
    day = f"{ts.day:>2}"
    stamp = ts.strftime(f"%b {day} %H:%M:%S")
    body = json.dumps(payload, separators=(",", ":"), default=str)
    return f"<{pri}>{stamp} {_hostname()} {_APP_NAME}: {body}"


def _render_json_lines(payload: dict[str, Any]) -> str:
    """Bare JSON — no syslog framing. For raw TCP/UDP Logstash / Vector."""
    return json.dumps(payload, separators=(",", ":"), default=str)


_FORMATTERS = {
    "rfc5424_json": _render_rfc5424_json,
    "rfc5424_cef": _render_rfc5424_cef,
    "rfc5424_leef": _render_rfc5424_leef,
    "rfc3164": _render_rfc3164,
    # json_lines takes no facility — adapter below.
}


def render_for_target(fmt: str, facility: int, payload: dict[str, Any]) -> str:
    if fmt == "json_lines":
        return _render_json_lines(payload)
    formatter = _FORMATTERS.get(fmt)
    if formatter is None:
        formatter = _FORMATTERS["rfc5424_json"]
    return formatter(facility, payload)


def render_log_stream_lines(target: dict[str, Any], events: list[dict[str, Any]]) -> list[str]:
    """Syslog lines for DNS query / DHCP activity log events (#4545). The raw
    log line is the only free text in them; it is redacted on a copy like every
    other forwarded payload (#2015), so a credential-shaped string a daemon
    logged is not shipped to a collector."""
    fmt = target.get("format") or "rfc5424_json"
    facility = int(target.get("facility", 16))
    return [
        render_for_target(fmt, facility, {**e, "raw": redact_audit_value(e.get("raw"))})
        for e in events
    ]


async def _deliver_log_stream_batch(target: dict[str, Any], events: list[dict[str, Any]]) -> None:
    """Render and send one batch of log-stream events to a syslog target.
    Raises on a transport failure; the caller owns retry and drop accounting
    (``log_stream_forward``)."""
    await _send_syslog_batch(
        target["host"],
        int(target["port"]),
        target.get("protocol", "udp"),
        render_log_stream_lines(target, events),
        ca_cert_pem=target.get("ca_cert_pem"),
    )


# Legacy single-format helper — kept so alerts.py doesn't break mid-refactor.
def _render_rfc5424(facility: int, row: Any, payload: dict[str, Any]) -> str:
    return _render_rfc5424_json(facility, payload)


# ── Transport ──────────────────────────────────────────────────────────────


async def _send_syslog(
    host: str,
    port: int,
    protocol: str,
    message: str,
    ca_cert_pem: str | None = None,
) -> None:
    await _send_syslog_batch(host, port, protocol, [message], ca_cert_pem=ca_cert_pem)


async def _send_syslog_batch(
    host: str,
    port: int,
    protocol: str,
    messages: list[str],
    ca_cert_pem: str | None = None,
) -> None:
    """Send ``messages`` to one syslog collector: one datagram per message
    over UDP, one connection carrying newline-framed messages over TCP / TLS
    (the log streams, #4545, send a batch per connection)."""
    if protocol == "udp":
        # Resolve via the event loop (#1583): an ``AF_INET`` socket
        # hardcoded here meant an IPv6-literal host — or a hostname
        # with only AAAA records — failed on every event, and a plain
        # ``sendto`` with a hostname does a blocking DNS lookup on the
        # loop. ``getaddrinfo`` runs off-loop and hands back the
        # address family to open the socket with.
        loop = asyncio.get_running_loop()
        infos = await loop.getaddrinfo(host, port, type=socket.SOCK_DGRAM)
        if not infos:
            raise OSError(f"could not resolve syslog host {host!r}")
        family, _socktype, _proto, _canonname, sockaddr = infos[0]
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            for message in messages:
                sock.sendto((message + "\n").encode("utf-8"), sockaddr)
        return

    ssl_ctx: ssl.SSLContext | None = None
    if protocol == "tls":
        if ca_cert_pem:
            ssl_ctx = ssl.create_default_context(cadata=ca_cert_pem)
        else:
            ssl_ctx = ssl.create_default_context()

    reader, writer = await asyncio.wait_for(
        asyncio.open_connection(host, port, ssl=ssl_ctx),
        timeout=5.0,
    )
    try:
        writer.write("".join(m + "\n" for m in messages).encode("utf-8"))
        await writer.drain()
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:  # noqa: BLE001
            pass
        del reader


async def _send_webhook(url: str, auth_header: str, payload: dict[str, Any]) -> None:
    headers = {"Content-Type": "application/json"}
    if auth_header:
        headers["Authorization"] = auth_header
    # The URL is the credential for a chat webhook (#1502). httpx logs every
    # request with its full URL at INFO; this keeps that line to the host.
    with secret_url_in_flight(url):
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(url, json=payload, headers=headers)
    if resp.status_code >= 300:
        # Raise rather than log-and-swallow (#1577): the caller
        # turns this into a ``failed`` delivery outcome, so a
        # rejected webhook is not recorded as delivered.
        logger.warning(
            "audit_forward_webhook_non2xx",
            status=resp.status_code,
            # Redact BEFORE truncating (GHSA-5qf8-pqm4-58mj): a secret
            # straddling the 200-char cut is no longer an exact match.
            body_preview=redact(resp.text, url, auth_header)[:200],
        )
        preview = " ".join(_scrub_urls(redact(resp.text, url, auth_header))[:200].split())
        raise httpx.HTTPStatusError(
            f"webhook answered HTTP {resp.status_code}" + (f": {preview}" if preview else ""),
            request=resp.request,
            response=resp,
        )


# ── Chat-flavor webhook formatters (Slack / Teams / Discord) ───────────────
#
# Each platform's incoming-webhook URL accepts JSON in a slightly
# different shape. Operators paste the same incoming-webhook URL the
# platform issued them; we shape the body at send time based on the
# target's ``webhook_flavor``. ``generic`` keeps the original raw
# payload for downstream automation that doesn't speak chat-card JSON.

_SEVERITY_COLOURS = {
    # Generic decimal RGB colours used by Discord embeds.
    "info": 0x4FACFE,  # cyan-blue
    "warn": 0xF59E0B,  # amber
    "error": 0xEF4444,  # red
    "denied": 0xEF4444,
    # Alert framework severities (shared with email subject prefix).
    "warning": 0xF59E0B,
    "critical": 0xDC2626,  # darker red
}

#: Adaptive Cards have no free-form colour, only named text colours.
_TEAMS_TITLE_COLOURS = {
    "info": "Accent",
    "warn": "Warning",
    "warning": "Warning",
    "error": "Attention",
    "denied": "Attention",
    "critical": "Attention",
}


def _change_request_sentence(payload: dict[str, Any], what: str, user: str) -> str | None:
    """What became of a change request, in words (#7058).

    Its audit ``result`` says only that the step was recorded, so
    ``(success)`` behind the request's sentence reads as "done" on a request
    that was refused or still waits. ``None`` for an unknown action.
    """
    new = payload.get("new_value") or {}
    requester = new.get("requested_by_name")
    by = f" (asked for by {requester})" if requester and requester != user else ""
    note = f" Reason: {new['note']}" if new.get("note") else ""
    # A request about the approval controls says what it changes (#7250).
    what = str(new.get("change") or what).rstrip(".")
    action = payload.get("action")
    if action == "requested":
        return f"{user} asks for: {what}. It waits for approval."
    if action == "approved":
        return f"Approved by {user}: {what}{by}.{note}"
    if action == "rejected":
        return f"Refused by {user}, not carried out: {what}{by}.{note}"
    if action == "cancelled":
        return f"Withdrawn by {user}, not carried out: {what}{by}.{note}"
    if action == "executed":
        outcome = new.get("result") or {}
        if outcome.get("not_made"):
            return (
                f"Approved by {user}, but the change was not made: {what}{by}."
                f" Reason: {outcome['not_made']}."
            )
        if outcome.get("idempotent"):
            return f"Approved by {user}, nothing left to change: {what}{by}."
        return f"Carried out, approved by {user}: {what}{by}."
    if action == "failed":
        reason = f" Reason: {new['error']}" if new.get("error") else ""
        return f"Approved by {user} but it failed, not carried out: {what}{by}.{reason}"
    if action == "expired":
        return f"Expired without a decision, not carried out: {what}{by}."
    return None


# Chat cards are markup, and much of what goes into one is text somebody else
# chose: a name typed at a refused sign-in, an object's name. Each value is
# escaped for the card's format, so it shows as written. The plain formats
# (generic webhook, syslog, mail) carry values as they are.

# What opens markup in each format. A single underscore inside a word is left:
# it emphasises nothing, and it is in half the resource types.
_WORD_EDGE_UNDERSCORE = r"(?<![^\W_])_|_(?![^\W_])"
_DISCORD_MARKUP = re.compile(rf"[\\`*~|\[\]<>#]|{_WORD_EDGE_UNDERSCORE}")
_TEAMS_MARKUP = re.compile(rf"[\\`*\[\]]|{_WORD_EDGE_UNDERSCORE}")
#: A digest is prose with its own emphasis and lists: only links and tags.
_DIGEST_MARKUP = re.compile(r"[\\\[\]<>]")


def _escape_slack(text: str) -> str:
    """Slack's rule for text an app did not write: these three, as entities."""
    return text.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def _backslash(pattern: re.Pattern[str]) -> Callable[[str], str]:
    return lambda text: pattern.sub(lambda m: "\\" + m.group(0), text)


def _escaped_values(value: Any, escape: Callable[[str], str]) -> Any:
    if isinstance(value, str):
        return escape(value)
    if isinstance(value, dict):
        return {k: _escaped_values(v, escape) for k, v in value.items()}
    if isinstance(value, list):
        return [_escaped_values(v, escape) for v in value]
    return value


def _card_lines(payload: dict[str, Any], markup: re.Pattern[str]) -> tuple[str, str]:
    """``_payload_summary_lines`` for a Markdown card."""
    pattern = _DIGEST_MARKUP if payload.get("kind") == "digest" else markup
    return _payload_summary_lines(_escaped_values(payload, _backslash(pattern)))


def _payload_summary_lines(payload: dict[str, Any]) -> tuple[str, str]:
    """Return ``(short_title, longer_body)`` for chat-card rendering.

    Audit rows carry ``action`` + ``resource_type`` + ``resource_display``;
    alert events carry ``rule_name`` + ``subject_display`` + ``message``;
    digests (issue #90 Phase 2) carry ``title`` + ``summary``. Each
    flavor lands in the same chat / SMTP renderers so a single target
    can receive all three.
    """
    if payload.get("kind") == "alert":
        rule_name = payload.get("rule_name") or "alert"
        subject = payload.get("subject_display") or payload.get("subject_id", "")
        msg = payload.get("message") or ""
        title = f"[{payload.get('severity', 'warning').upper()}] {rule_name}"
        body = subject if not msg else f"{subject}\n{msg}" if subject else msg
        return title, body
    if payload.get("kind") == "digest":
        title = payload.get("title") or "Operator Daily Digest"
        body = payload.get("summary") or payload.get("message") or "(no summary)"
        return title, body
    action = payload.get("action") or "audit"
    rtype = payload.get("resource_type") or ""
    rid = payload.get("resource_display") or payload.get("resource_id", "")
    user = payload.get("user_display_name") or "system"
    result = payload.get("result") or "success"
    title = f"{action} · {rtype}".strip(" ·")
    body = f"{rid} ({result}) by {user}".strip()
    if rtype == "change_request":
        body = _change_request_sentence(payload, str(rid), str(user)) or body
    if payload.get("source_ip"):
        body = f"{body} from {payload['source_ip']}"
    return title, body


#: Slack rejects a Block Kit ``section`` whose text exceeds 3,000
#: characters with ``invalid_blocks`` (#1582). The top-level ``text``
#: fallback gets the same cap.
_SLACK_TEXT_LIMIT = 3000


def _truncate_with_ellipsis(text: str, limit: int) -> str:
    """Cap ``text`` at ``limit`` chars, marking the cut with ``…``."""
    if len(text) <= limit:
        return text
    return text[: limit - 1] + "…"


def _slack_payload(payload: dict[str, Any]) -> dict[str, Any]:
    title, body = _payload_summary_lines(_escaped_values(payload, _escape_slack))
    sev = _payload_severity(payload)
    icon = {
        "info": ":information_source:",
        "warn": ":warning:",
        "warning": ":warning:",
        "error": ":rotating_light:",
        "denied": ":no_entry:",
        "critical": ":rotating_light:",
    }.get(sev, ":information_source:")
    # Long bodies (the AI daily digest is the realistic case) used to
    # go out whole, so Slack rejected the whole message (#1582).
    # Truncate like the Discord flavor caps its fields.
    header = _truncate_with_ellipsis(f"{icon} *{title}*", _SLACK_TEXT_LIMIT)
    section_body = _truncate_with_ellipsis(body or "—", _SLACK_TEXT_LIMIT)
    # ``verbatim``: plain words in a value stay words; the markup written here
    # still works.
    return {
        "text": _truncate_with_ellipsis(f"{icon} *{title}*\n{body}", _SLACK_TEXT_LIMIT),
        "blocks": [
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": header, "verbatim": True},
            },
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": section_body, "verbatim": True},
            },
        ],
    }


#: Teams refuses a message over ~28 KB. The caps are on the JSON-escaped
#: text (``\uXXXX`` for non-ASCII, the worst case), leaving room for
#: the card around it.
_TEAMS_TITLE_LIMIT = 2_000
_TEAMS_BODY_LIMIT = 20_000


def _cap_json_escaped(text: str, limit: int) -> str:
    """Cut ``text`` so ``json.dumps(text)`` fits ``limit`` bytes, marking the cut."""
    if len(json.dumps(text)) <= limit:
        return text
    lo, hi = 0, len(text)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if len(json.dumps(text[:mid] + "…")) <= limit:
            lo = mid
        else:
            hi = mid - 1
    return text[:lo] + "…"


def _teams_payload(payload: dict[str, Any]) -> dict[str, Any]:
    """An Adaptive Card in the envelope a Teams Workflows webhook takes (#1504).

    The Office 365 "Incoming Webhook" connector, which took the old
    ``MessageCard`` body, has been retired. Its replacement, a Workflows
    webhook ("When a Teams webhook request is received" / "Send webhook
    alerts to a channel"), posts the cards in ``attachments``. A
    MessageCard has none: depending on the flow it is accepted with 202
    and never posted.
    """
    title, body = _card_lines(payload, _TEAMS_MARKUP)
    sev = _payload_severity(payload)
    # Card text is Markdown, where a single newline is only a soft break.
    paragraphs = "\n\n".join(line for line in (body or "").splitlines() if line.strip())
    return {
        "type": "message",
        "attachments": [
            {
                "contentType": "application/vnd.microsoft.card.adaptive",
                "contentUrl": None,
                "content": {
                    "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                    "type": "AdaptiveCard",
                    "version": "1.4",
                    "msteams": {"width": "Full"},
                    "body": [
                        {
                            "type": "TextBlock",
                            "text": _cap_json_escaped(title, _TEAMS_TITLE_LIMIT),
                            "weight": "Bolder",
                            "size": "Medium",
                            "color": _TEAMS_TITLE_COLOURS.get(sev, "Accent"),
                            "wrap": True,
                        },
                        {
                            "type": "TextBlock",
                            "text": _cap_json_escaped(paragraphs or "—", _TEAMS_BODY_LIMIT),
                            "wrap": True,
                        },
                    ],
                },
            }
        ],
    }


def _discord_payload(payload: dict[str, Any]) -> dict[str, Any]:
    title, body = _card_lines(payload, _DISCORD_MARKUP)
    sev = _payload_severity(payload)
    colour = _SEVERITY_COLOURS.get(sev, _SEVERITY_COLOURS["info"])
    return {
        "username": "SpatiumDDI",
        "embeds": [
            {
                "title": title[:256],
                "description": (body or "—")[:4096],
                "color": colour,
            }
        ],
    }


def _shape_webhook_body(flavor: str, payload: dict[str, Any]) -> dict[str, Any]:
    if flavor == "slack":
        return _slack_payload(payload)
    if flavor == "teams":
        return _teams_payload(payload)
    if flavor == "discord":
        return _discord_payload(payload)
    return payload


# ── SMTP transport ─────────────────────────────────────────────────────────


class MailCertificateError(Exception):
    """The mail server's certificate could not be checked. The message is
    written for the operator: it says why and what to do."""


def mail_tls_context(ca_cert_pem: str | None = None) -> ssl.SSLContext:
    """The TLS context for every mail connection: certificate and host name
    are checked, TLS 1.2 or newer. ``ca_cert_pem`` replaces the system CA
    store, as it does for a TLS syslog target."""
    ctx = ssl.create_default_context(cadata=ca_cert_pem or None)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    return ctx


# OpenSSL ``X509_V_ERR_*`` codes.
_CERT_NOT_YET_VALID = 9
_CERT_EXPIRED = 10
_CERT_UNKNOWN_CA = (2, 18, 19, 20, 21)
_CERT_NAME_MISMATCH = 62
_CERT_IP_MISMATCH = 64


def _certificate_problem(exc: ssl.SSLCertVerificationError, host: str, has_ca: bool) -> str:
    code = exc.verify_code
    if code in _CERT_UNKNOWN_CA and has_ca:
        why = (
            "unknown CA: it is not signed by the CA in this target's CA Certificate field. "
            "Paste the CA that signed it, with any intermediate certificates, or clear the "
            "field if a public CA issued it (the field replaces the system CA store)."
        )
    elif code in _CERT_UNKNOWN_CA:
        why = (
            "unknown CA: it is self-signed or signed by a private CA. Paste that CA "
            "certificate (for a self-signed certificate, the certificate itself) into "
            "this target's CA Certificate field."
        )
    elif code == _CERT_NAME_MISMATCH:
        why = (
            f"name mismatch: it was not issued for {host!r}. Set SMTP Host to a name "
            "listed in the certificate (Subject Alternative Name)."
        )
    elif code == _CERT_IP_MISMATCH:
        why = (
            f"name mismatch: SMTP Host is the IP address {host}, which the certificate "
            "does not list. Use a name from the certificate, or a certificate that "
            "lists this IP address."
        )
    elif code == _CERT_EXPIRED:
        why = "it has expired. Renew the certificate on the mail server."
    elif code == _CERT_NOT_YET_VALID:
        why = "it is not valid yet. Check the clock on the mail server and on SpatiumDDI."
    else:
        why = f"{exc.verify_message or exc.reason}."
    return f"The mail server's certificate could not be verified: {why}"


def build_mail(
    from_address: str,
    to_addresses: list[str],
    subject: str,
    body: str,
    reply_to: str | None = None,
) -> EmailMessage:
    """Every mail the product sends. ``smtplib`` adds neither ``Date`` nor
    ``Message-ID``, and some providers refuse a mail without them (#6681)."""
    msg = EmailMessage()
    msg["From"] = from_address
    msg["To"] = ", ".join(to_addresses)
    msg["Subject"] = subject
    if reply_to:
        msg["Reply-To"] = reply_to
    msg["Date"] = datetime.now(UTC)
    # The sender's domain, which the mail already shows. ``make_msgid``
    # would otherwise take this host's name.
    _, at, domain = parseaddr(from_address)[1].rpartition("@")
    try:
        domain = domain.encode("idna").decode("ascii") if at else ""
    except UnicodeError:
        domain = ""
    msg["Message-ID"] = make_msgid(domain=domain or "spatiumddi.invalid")
    msg.set_content(body)
    return msg


async def _send_smtp(
    host: str,
    port: int,
    security: str,
    username: str,
    password: str,
    from_address: str,
    to_addresses: list[str],
    subject: str,
    body: str,
    reply_to: str | None = None,
    attachments: list[tuple[str, str, bytes]] | None = None,
    ca_cert_pem: str | None = None,
) -> dict[str, tuple[int, bytes]]:
    """Send a single text email via stdlib ``smtplib`` in a thread.

    ``attachments`` is a list of ``(filename, mime_subtype, data)`` text
    attachments (scheduled reports, #4494); alert and audit mail sends none.

    Async-friendly via ``asyncio.to_thread`` — alert volumes are low
    enough that a dedicated async SMTP client (``aiosmtplib``) doesn't
    earn its dep weight. ``security`` picks the connect mode:
    ``ssl`` = implicit TLS on connect (port 465 typical),
    ``starttls`` = upgrade plain socket to TLS after EHLO (port 587),
    ``none`` = no encryption (trusted-network relays only).

    Both TLS modes check the server's certificate and host name against the
    system CA store, or ``ca_cert_pem`` when set (``mail_tls_context``).
    A failed check raises :class:`MailCertificateError`.

    Returns the recipients the server refused while it took the others, as
    ``{address: (code, text)}`` (#7579). ``smtplib`` raises only when all are
    refused.
    """
    if not to_addresses:
        return {}

    import smtplib

    def _sync_send() -> dict[str, tuple[int, bytes]]:
        msg = build_mail(from_address, to_addresses, subject, body, reply_to)
        for filename, subtype, data in attachments or []:
            msg.add_attachment(data, maintype="text", subtype=subtype, filename=filename)

        context: ssl.SSLContext | None = None
        if security != "none":
            try:
                context = mail_tls_context(ca_cert_pem)
            except (ssl.SSLError, ValueError) as exc:
                raise MailCertificateError(
                    "The mail server's certificate could not be verified: this target's "
                    "CA Certificate field is not a readable PEM certificate."
                ) from exc

        if security == "ssl":
            with smtplib.SMTP_SSL(host, port, timeout=10, context=context) as smtp:
                if username and password:
                    smtp.login(username, password)
                return smtp.send_message(msg) or {}

        with smtplib.SMTP(host, port, timeout=10) as smtp:
            smtp.ehlo()
            if security == "starttls":
                smtp.starttls(context=context)
                smtp.ehlo()
            if username and password:
                smtp.login(username, password)
            return smtp.send_message(msg) or {}

    try:
        return await asyncio.to_thread(_sync_send)
    except ssl.SSLCertVerificationError as exc:
        raise MailCertificateError(_certificate_problem(exc, host, bool(ca_cert_pem))) from exc


def _refused_reason(refused: dict[str, tuple[int, bytes]]) -> str:
    """A part delivery in words: who got nothing, and why the server says so."""
    who = "; ".join(
        f"{address} ({code} {text.decode(errors='replace')})"
        for address, (code, text) in refused.items()
    )
    return f"The mail server refused {who}. The other recipients got the mail."


async def deliver_report_mail(
    target: dict[str, Any],
    recipients: list[str],
    subject: str,
    body: str,
    attachments: list[tuple[str, str, bytes]],
) -> str | None:
    """Mail a scheduled report (#4494) through an SMTP target dict. The one
    sender outside ``_deliver_to_target``: report content is aggregate rows
    from the Top-N helpers, not an audit payload, so it needs no payload
    redaction, but the relay's own failure text is scrubbed of the target's
    password exactly as ``_deliver_to_target`` does. Returns an error string,
    or None when the relay accepted the message. Never raises."""
    password = target.get("smtp_password") or ""
    try:
        await _send_smtp(
            target["smtp_host"],
            int(target.get("smtp_port", 587)),
            target.get("smtp_security", "starttls"),
            target.get("smtp_username", ""),
            password,
            target["smtp_from_address"],
            recipients,
            subject,
            body,
            reply_to=target.get("smtp_reply_to") or None,
            attachments=attachments,
        )
    except Exception as exc:  # noqa: BLE001 — a relay refusal is a run outcome
        return _failure_reason(exc, password)[:500]
    return None


def _smtp_subject_body(payload: dict[str, Any]) -> tuple[str, str]:
    """Render a plain-text subject + body for an audit or alert payload.

    Default templates are deliberately simple — Jinja overrides are a
    follow-up if operators ask for per-rule customisation. Subject is
    prefixed with the severity for inbox-side filtering / colouring.
    """
    title, summary = _payload_summary_lines(payload)
    sev = _payload_severity(payload)
    subject = f"[SpatiumDDI {sev.upper()}] {title}"

    if payload.get("kind") == "alert":
        body_lines = [
            f"Rule: {payload.get('rule_name', '?')} ({payload.get('rule_type', '?')})",
            f"Severity: {sev}",
            f"Subject: {payload.get('subject_display') or payload.get('subject_id', '')}",
            f"Fired at: {payload.get('fired_at', '')}",
            "",
            payload.get("message") or "(no message)",
        ]
    elif payload.get("kind") == "digest":
        body_lines = [
            f"Window: {payload.get('rollup', {}).get('window_start_utc', '?')}"
            f" → {payload.get('rollup', {}).get('window_end_utc', '?')} (UTC)",
            "",
            payload.get("summary") or payload.get("message") or "(no summary)",
        ]
    else:
        body_lines = [
            f"Action: {payload.get('action', '?')}",
            f"Resource: {payload.get('resource_type', '?')} — "
            f"{payload.get('resource_display') or payload.get('resource_id', '')}",
            f"User: {payload.get('user_display_name') or 'system'}",
            f"Result: {payload.get('result', 'success')}",
            f"Timestamp: {payload.get('timestamp', '')}",
        ]
        if payload.get("resource_type") == "change_request":
            # The summary says what became of the request (#7058).
            body_lines = [line for line in body_lines if not line.startswith("Result: ")]
        if payload.get("source_ip"):
            body_lines.insert(3, f"Source IP: {payload['source_ip']}")
        if summary:
            body_lines.extend(["", summary])
    return subject, "\n".join(body_lines)


# ── Per-target delivery ────────────────────────────────────────────────────


def _target_accepts(target: dict[str, Any], payload: dict[str, Any]) -> bool:
    """Filter gate: honour min_severity + resource_types on the target."""
    ms = target.get("min_severity")
    if ms:
        needed = _SEVERITY_RANK.get(ms.lower())
        # #1031: this read ``payload["result"]``, a key only AUDIT rows
        # carry, so every alert bucketed to ``info`` and any target with a
        # threshold above ``info`` dropped the lot — criticals included.
        got = _SEVERITY_RANK.get(_payload_severity(payload))
        # Unknown on either side is fail-OPEN, deliberately: a severity
        # string we cannot rank says nothing about whether the operator
        # wanted the event, and silently swallowing it is the failure
        # being fixed here.
        if needed is not None and got is not None and got < needed:
            return False
    rtypes = target.get("resource_types") or []
    if rtypes:
        # Alerts name their subject as ``subject_type``, drawn from the
        # same vocabulary as an audit row's ``resource_type``
        # (``appliance``, ``dns_zone``, …). Without this fallback a
        # target with an allowlist dropped every alert for want of a
        # key — the #1031 failure again, in a different field. Digests
        # set ``resource_type`` themselves and are unaffected.
        #
        # ONE rule NAMESPACES it: ``compliance_change`` fires against an
        # audit row and reports ``audit:<resource_type>``. Matching only
        # the raw string would leave exactly those alerts failing every
        # allowlist — the bug this fallback exists to fix, surviving in
        # the one rule whose subject IS an audited resource. Both forms
        # are accepted, so an operator scoping a target to ``dns_zone``
        # gets the compliance alerts about dns_zones too.
        candidates = [payload.get("resource_type"), payload.get("subject_type")]
        subject = payload.get("subject_type")
        if isinstance(subject, str) and ":" in subject:
            candidates.append(subject.split(":", 1)[1])
        if not any(c in rtypes for c in candidates if c):
            return False
    return True


# ── Delivery outcomes (#1577) ──────────────────────────────────────
#
# ``_deliver_to_target`` used to return ``None`` in every case, so
# callers stamped "delivered" whenever delivery was *attempted*:
# filter-rejected events, misconfigured SMTP targets, transport
# errors, and webhooks answering 4xx/5xx all recorded as delivered.
# It now reports what actually happened.

DELIVERED = "delivered"
FILTERED = "filtered"
FAILED = "failed"


_URL_IN_TEXT = re.compile(r"\b[A-Za-z][A-Za-z0-9+.-]*://[^\s'\"<>]+")


def _scrub_urls(text: str) -> str:
    """Collapse every URL in ``text`` to scheme + host. httpx quotes the full
    request URL ("for url '…'"), which for a chat webhook IS the credential;
    exact-match redaction misses a re-normalised or partly-echoed one (#3931)."""
    return _URL_IN_TEXT.sub(lambda m: url_display(m.group(0)), text)


def _failure_reason(exc: Exception, *secrets: str) -> str:
    """A failure's own words for the operator (#3931), secrets redacted. An
    exception with no message (a timeout) is named by its type; a
    :class:`MailCertificateError` already is a sentence and gets no type name."""
    extra: list[str] = []
    for secret in secrets:
        try:
            parts = urlsplit(secret)
            extra += [x for x in (parts.username, parts.password) if x]
        except ValueError:
            continue
    text = _scrub_urls(redact(str(exc), *secrets, *extra)).strip()
    if isinstance(exc, MailCertificateError):
        return text
    name = type(exc).__name__
    return f"{name}: {text}" if text else name


async def _deliver_to_target(
    target: dict[str, Any], payload: dict[str, Any], reasons: list[str] | None = None
) -> str:
    """Deliver ``payload`` to one target; return DELIVERED / FILTERED /
    FAILED. Never raises — a transport failure is a FAILED outcome,
    logged here exactly as it was when the exception was swallowed. When
    ``reasons`` is given, the failure's redacted reason is appended to it
    (the "Test target" probe shows it, #3931). A mail that some recipients
    were refused is DELIVERED, so it is not sent again to the others, and it
    carries a reason all the same (#7579). The outcome of a target that
    has a row is stored on it through ``forward_status`` (#6036), with that
    same reason.

    This is the ONE function every forwarded event reaches a transport
    through — audit rows, alert events, the AI digest and the "Test
    target" probe alike — so the read-side redaction the audit API applies
    (#2009) is applied here, on a copy, before any renderer sees the
    payload (#2015). Doing it in ``_serialize`` instead would cover audit
    rows only, and a new caller of this function would bypass it.
    """
    payload = redact_audit_payload(payload)
    if not _target_accepts(target, payload):
        return FILTERED
    kind = target.get("kind")

    def _failed(reason: str) -> str:
        if reasons is not None:
            reasons.append(reason)
        forward_status.report(target, ok=False, error=reason)
        return FAILED

    refused: dict[str, tuple[int, bytes]] = {}
    try:
        if kind == "syslog":
            message = render_for_target(
                target.get("format", "rfc5424_json"),
                int(target.get("facility", 16)),
                payload,
            )
            await _send_syslog(
                target["host"],
                int(target["port"]),
                target.get("protocol", "udp"),
                message,
                ca_cert_pem=target.get("ca_cert_pem"),
            )
        elif kind == "webhook":
            flavor = (target.get("webhook_flavor") or "generic").lower()
            body = _shape_webhook_body(flavor, payload)
            # Slack / Teams / Discord incoming-webhook URLs accept
            # unauthenticated POSTs by design; forwarding the
            # ``Authorization`` header would just confuse them. Keep
            # auth_header for ``generic`` only.
            auth = target.get("auth_header") or "" if flavor == "generic" else ""
            await _send_webhook(target["url"], auth, body)
        elif kind == "smtp":
            password = target.get("smtp_password") or ""
            to_addrs = target.get("smtp_to_addresses") or []
            if not target.get("smtp_host") or not target.get("smtp_from_address") or not to_addrs:
                logger.warning(
                    "audit_forward_smtp_missing_config",
                    target=target.get("name"),
                )
                return _failed("SMTP host, sender address and recipients must all be set")
            subject, email_body = _smtp_subject_body(payload)
            refused = await _send_smtp(
                target["smtp_host"],
                int(target.get("smtp_port", 587)),
                target.get("smtp_security", "starttls"),
                target.get("smtp_username", ""),
                password,
                target["smtp_from_address"],
                list(to_addrs),
                subject,
                email_body,
                reply_to=target.get("smtp_reply_to") or None,
                ca_cert_pem=target.get("ca_cert_pem"),
            )
        else:
            logger.warning(
                "audit_forward_unknown_kind",
                target=target.get("name"),
                kind=kind,
            )
            return _failed(f"unknown target kind {kind!r}")
    except Exception as exc:  # noqa: BLE001
        reason = _failure_reason(
            exc,
            target.get("url") or "",
            target.get("auth_header") or "",
            target.get("smtp_password") or "",
        )
        logger.warning(
            "audit_forward_target_failed",
            target=target.get("name"),
            kind=kind,
            # An httpx error can quote the URL, which for a chat webhook is
            # the credential (#1502).
            error=redact(str(exc), target.get("url") or "", target.get("auth_header") or ""),
        )
        return _failed(reason)
    if refused:
        # #7579: the target reads as failing and names who got nothing.
        logger.warning(
            "audit_forward_smtp_recipients_refused",
            target=target.get("name"),
            refused=sorted(refused),
        )
        _failed(redact(_scrub_urls(_refused_reason(refused)), target.get("smtp_password") or ""))
        return DELIVERED
    forward_status.report(target, ok=True)
    return DELIVERED


# ── Legacy deliver helper (alerts.py still calls _deliver_one indirectly) ──


async def _deliver_one(
    payload: dict[str, Any],
    row_summary: dict[str, Any],  # noqa: ARG001 — retained for call compat
    syslog_cfg: dict[str, Any] | None,
    webhook_cfg: dict[str, Any] | None,
) -> None:
    """Legacy path — shape-compatible with pre-multi-target callers."""
    if syslog_cfg is not None:
        await _deliver_to_target(
            {
                "kind": "syslog",
                "format": "rfc5424_json",
                "host": syslog_cfg["host"],
                "port": syslog_cfg["port"],
                "protocol": syslog_cfg["protocol"],
                "facility": syslog_cfg["facility"],
            },
            payload,
        )
    if webhook_cfg is not None:
        await _deliver_to_target(
            {
                "kind": "webhook",
                "url": webhook_cfg["url"],
                "auth_header": webhook_cfg.get("auth_header", ""),
            },
            payload,
        )


# ── Config loading ─────────────────────────────────────────────────────────


# The session the current task already holds, so the loaders below share ONE
# connection instead of taking up to three in a row (#2782).
_held_session: ContextVar[AsyncSession | None] = ContextVar("audit_forward_session", default=None)
# True on the after-commit dispatch path, which uses the shared capped engine;
# other callers (Celery tasks, alerts) run on a throwaway loop of their own and
# keep a NullPool engine, which has no loop-bound state to leak.
_on_dispatch_path: ContextVar[bool] = ContextVar("audit_forward_on_dispatch", default=False)

# Nothing to forward to: no enabled target and no legacy flat config.
# Invalidated by the settings routes that write targets / the legacy columns;
# another process sees a new target within the TTL.
targets_cache = dispatch_db.NegativeCache()


@asynccontextmanager
async def _ephemeral_session() -> AsyncIterator[AsyncSession]:
    """Session for audit-forward config reads; re-entrant (the held session
    is reused).

    On the dispatch path it comes from the shared, capped engine
    (``app.services.dispatch_db``, #2782). Otherwise: short-lived engine +
    ``NullPool``, because those callers' loop is per-task (``asyncio.run``)
    and an asyncpg connection from a previous loop would race
    ("another operation is in progress")."""
    held = _held_session.get()
    if held is not None:
        yield held
        return
    if _on_dispatch_path.get():
        async with dispatch_db.session() as session:
            token = _held_session.set(session)
            try:
                yield session
            finally:
                _held_session.reset(token)
        return
    engine = create_async_engine(
        _app_settings.database_url, poolclass=NullPool, connect_args=task_connect_args()
    )
    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            token = _held_session.set(session)
            try:
                yield session
            finally:
                _held_session.reset(token)
    finally:
        await engine.dispose()


async def _load_forward_config() -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    """Back-compat shim: return *one* syslog + *one* webhook config dict.

    Used by alerts.py. Prefers the first enabled row of each kind from
    ``audit_forward_target``; falls back to the flat settings columns
    when the table is empty.
    """
    async with _ephemeral_session() as session:  # held: the fallback reuses it
        res = await session.execute(
            select(AuditForwardTarget).where(AuditForwardTarget.enabled.is_(True))
        )
        rows = list(res.scalars().all())
        return await _forward_config_from(session, rows)


async def _forward_config_from(
    session: AsyncSession, rows: list[AuditForwardTarget]
) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:

    syslog_cfg: dict[str, Any] | None = None
    webhook_cfg: dict[str, Any] | None = None
    for t in rows:
        if syslog_cfg is None and t.kind == "syslog" and t.host:
            syslog_cfg = {
                "host": t.host,
                "port": int(t.port or 514),
                "protocol": t.protocol or "udp",
                "facility": int(t.facility or 16),
            }
        elif webhook_cfg is None and t.kind == "webhook" and t.url_encrypted:
            url = reveal(t.url_encrypted, field="url", target=t.name)
            if url:
                webhook_cfg = {
                    "url": url,
                    "auth_header": reveal(
                        t.auth_header_encrypted, field="auth_header", target=t.name
                    ),
                }
        if syslog_cfg is not None and webhook_cfg is not None:
            break

    if syslog_cfg is not None or webhook_cfg is not None:
        return syslog_cfg, webhook_cfg

    # No targets configured — fall back to legacy flat columns so a
    # pre-multi-target deployment keeps forwarding after upgrade without
    # the operator having to re-create the row.
    ps = await session.get(PlatformSettings, _SINGLETON_ID)
    if ps is None:
        return None, None
    if (
        ps.audit_forward_syslog_enabled
        and ps.audit_forward_syslog_host
        and ps.audit_forward_syslog_port
    ):
        syslog_cfg = {
            "host": ps.audit_forward_syslog_host,
            "port": int(ps.audit_forward_syslog_port),
            "protocol": ps.audit_forward_syslog_protocol or "udp",
            "facility": int(ps.audit_forward_syslog_facility),
        }
    legacy_url = reveal(ps.audit_forward_webhook_url_encrypted, field="audit_forward_webhook_url")
    if ps.audit_forward_webhook_enabled and legacy_url:
        webhook_cfg = {
            "url": legacy_url,
            "auth_header": reveal(
                ps.audit_forward_webhook_auth_header_encrypted,
                field="audit_forward_webhook_auth_header",
            ),
        }
    return syslog_cfg, webhook_cfg


def _report_unreadable(t: AuditForwardTarget, what: str) -> None:
    """A target skipped because its stored secret will not decrypt delivers
    nothing, so it is failing (#6036)."""
    forward_status.report(
        {"id": str(t.id), "rev": t.modified_at, "kind": t.kind},
        ok=False,
        error=f"The stored {what} cannot be decrypted. Enter it again and save.",
    )


async def _load_targets() -> list[dict[str, Any]]:
    """Return every enabled target as a dict. Includes a fallback from
    the legacy flat settings when the targets table is empty, so existing
    deployments keep forwarding across the upgrade boundary.

    One connection for the whole call (#2782): the legacy fallback used to
    open a second and third in sequence."""
    async with _ephemeral_session():
        return await _load_targets_held()


async def _load_targets_held() -> list[dict[str, Any]]:
    async with _ephemeral_session() as session:  # re-entrant: the held one
        res = await session.execute(
            select(AuditForwardTarget).where(AuditForwardTarget.enabled.is_(True))
        )
        rows = list(res.scalars().all())

    out: list[dict[str, Any]] = []
    for t in rows:
        if t.kind == "syslog" and t.host:
            out.append(
                {
                    "id": str(t.id),
                    "rev": t.modified_at,
                    "name": t.name,
                    "kind": "syslog",
                    "format": t.format,
                    "host": t.host,
                    "port": int(t.port),
                    "protocol": t.protocol,
                    "facility": int(t.facility),
                    "ca_cert_pem": t.ca_cert_pem,
                    "min_severity": t.min_severity,
                    "resource_types": t.resource_types,
                }
            )
        elif t.kind == "webhook" and t.url_encrypted:
            # Encrypted at rest (#1502). One that won't decrypt is skipped,
            # like an SMTP password below.
            url = reveal(t.url_encrypted, field="url", target=t.name)
            if not url:
                _report_unreadable(t, "webhook URL")
                continue
            out.append(
                {
                    "id": str(t.id),
                    "rev": t.modified_at,
                    "name": t.name,
                    "kind": "webhook",
                    "webhook_flavor": t.webhook_flavor or "generic",
                    "url": url,
                    "auth_header": reveal(
                        t.auth_header_encrypted, field="auth_header", target=t.name
                    ),
                    "min_severity": t.min_severity,
                    "resource_types": t.resource_types,
                }
            )
        elif t.kind == "smtp" and t.smtp_host and t.smtp_from_address:
            # Decrypt the password lazily here so the cleartext stays
            # off the in-memory target dict any longer than necessary —
            # ``_send_smtp`` is the only consumer.
            password = ""
            if t.smtp_password_encrypted:
                try:
                    from app.core.crypto import decrypt_str

                    password = decrypt_str(t.smtp_password_encrypted)
                except Exception as exc:  # noqa: BLE001
                    logger.warning(
                        "audit_forward_smtp_decrypt_failed",
                        target=t.name,
                        error=str(exc),
                    )
                    _report_unreadable(t, "SMTP password")
                    continue
            out.append(
                {
                    "id": str(t.id),
                    "rev": t.modified_at,
                    "name": t.name,
                    "kind": "smtp",
                    "smtp_host": t.smtp_host,
                    "smtp_port": int(t.smtp_port),
                    "smtp_security": t.smtp_security,
                    "smtp_username": t.smtp_username,
                    "smtp_password": password,
                    "smtp_from_address": t.smtp_from_address,
                    "smtp_to_addresses": list(t.smtp_to_addresses or []),
                    "smtp_reply_to": t.smtp_reply_to or None,
                    "ca_cert_pem": t.ca_cert_pem,
                    "min_severity": t.min_severity,
                    "resource_types": t.resource_types,
                }
            )
    if out:
        return out

    # Legacy flat-config fallback.
    syslog_cfg, webhook_cfg = await _load_forward_config()  # reuses the held session
    if syslog_cfg is not None:
        out.append(
            {
                "name": "Legacy Syslog",
                "kind": "syslog",
                "format": "rfc5424_json",
                **syslog_cfg,
                "ca_cert_pem": None,
                "min_severity": None,
                "resource_types": None,
            }
        )
    if webhook_cfg is not None:
        out.append(
            {
                "name": "Legacy Webhook",
                "kind": "webhook",
                **webhook_cfg,
                "min_severity": None,
                "resource_types": None,
            }
        )
    return out


# ── Dispatch ───────────────────────────────────────────────────────────────


async def _dispatch(rows: list[dict[str, Any]]) -> None:
    if targets_cache.known_empty():
        return
    token = _on_dispatch_path.set(True)
    try:
        targets = await _load_targets()
    finally:
        _on_dispatch_path.reset(token)
    if not targets:
        targets_cache.mark_empty()
        return

    tasks: list[Any] = []
    for r in rows:
        payload = r["payload"]
        for t in targets:
            tasks.append(_deliver_to_target(t, payload))
    if tasks:
        await asyncio.gather(*tasks, return_exceptions=True)


# ── Listener wiring ────────────────────────────────────────────────────────


def _register_session_listener() -> None:
    """Install the ``after_flush`` + ``after_commit`` listeners.

    Runs once at import time — idempotent because SQLAlchemy's event
    system de-dups listener identity.
    """

    @event.listens_for(AsyncSession.sync_session_class, "after_flush")
    def _after_flush(session: Any, flush_context: Any) -> None:  # noqa: ARG001
        new_audits = [obj for obj in session.new if isinstance(obj, AuditLog)]
        if not new_audits:
            return
        snapshots = getattr(session, _PENDING_ATTR, None) or []
        for row in new_audits:
            snapshots.append(
                {
                    "payload": _serialize(row),
                    "result": row.result,
                    "timestamp": getattr(row, "timestamp", None) or datetime.now(UTC),
                }
            )
        setattr(session, _PENDING_ATTR, snapshots)

    @event.listens_for(AsyncSession.sync_session_class, "after_commit")
    def _after_commit(session: Any) -> None:
        snapshots = getattr(session, _PENDING_ATTR, None)
        if not snapshots:
            return
        setattr(session, _PENDING_ATTR, [])
        # #1168 — see ``event_publisher``: a Celery task's loop cancelled
        # this delivery as the task returned.
        dispatch("audit_forward", lambda: _dispatch(snapshots), count=len(snapshots))

    @event.listens_for(AsyncSession.sync_session_class, "after_rollback")
    def _after_rollback(session: Any) -> None:
        if getattr(session, _PENDING_ATTR, None):
            setattr(session, _PENDING_ATTR, [])


_register_session_listener()


__all__: list[str] = [
    "render_for_target",
    "DELIVERED",
    "FILTERED",
    "FAILED",
    "_send_syslog",
    "_send_webhook",
    "_deliver_to_target",
    "_load_targets",
]
