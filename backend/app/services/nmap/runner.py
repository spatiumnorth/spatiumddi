"""Async nmap scan runner.

The runner is intentionally side-effect-light: it owns the subprocess
lifecycle, line-buffers stdout into the database row, and persists a
parsed summary on completion. It does not own the celery task wrapper
(see :mod:`app.tasks.nmap`) nor the HTTP surface (see
:mod:`app.api.v1.nmap`).

Security model:

* Argv is built via ``shlex``-aware tokenisation; we never invoke a
  shell — the subprocess is spawned with ``create_subprocess_exec``.
* Operator-supplied ``extra_args`` is split with ``shlex.split`` and
  every token must be an option on an ALLOWLIST (#1223): timing, port
  selection, scan type, host discovery, service / OS detection, and
  ``--script`` with named scripts nmap itself classifies as
  non-intrusive. Anything else is refused, including every option that
  reads or writes a file (``-iL``, ``-o*``, ``--datadir``, ``--resume``,
  ``--script-args``), adds targets (a bare address, ``-iR``), or spoofs
  (``-S``, ``-D``, ``-e``). The gate is ``manage_nmap_scans``, which the
  builtin Network Editor role holds, so this is a delegated user's
  input, not a superadmin's.
* The API container runs as a non-root user, so privileged scan
  modes (raw SYN ``-sS``, OS detection ``-O`` without privilege) just
  fall back to TCP-connect / refuse — that's fine; we surface the
  exit code so the operator knows.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import os
import re
import shlex
import socket
import tempfile
import time
import uuid
import xml.etree.ElementTree as ET
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime
from typing import Any, Final

import structlog
from sqlalchemy import func, select, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from app.config import settings
from app.db import task_connect_args
from app.models.audit import AuditLog
from app.models.nmap import NmapScan
from app.services.ipam import sweep_budget, sweep_queue
from app.services.ipam.probe_policy import check_probe_target
from app.services.nmap import pacing

logger = structlog.get_logger(__name__)


PRESETS: dict[str, list[str]] = {
    # ``quick`` formerly used ``-F`` (top 100 ports). Bumped to top
    # 1000 — same wall-clock under -T4 on modern networks, but
    # catches a meaningfully bigger slice of services (everything in
    # IANA's well-known + the bulk of registered ports). Operators
    # who genuinely need the original tiny scan can fall back to
    # ``custom`` with ``--top-ports 100`` in extra_args.
    "quick": ["-T4", "--top-ports", "1000"],
    "service_version": ["-T4", "-sV", "--version-light"],
    "os_fingerprint": ["-T4", "-O"],
    # service_and_os combines service detection + OS fingerprinting in
    # one pass — the right default for device profiling, since the IP
    # detail modal renders both. ``-A`` would also do this but adds NSE
    # scripts + traceroute which are heavyweight; this preset stays
    # comparable to ``service_version`` in runtime, just with ``-O`` on
    # top to fill the OS guess panel.
    "service_and_os": ["-T4", "-sV", "-O", "--version-light"],
    # Subnet sweep — accepts CIDR targets and reports alive hosts only
    # (no port scan). ``-sn`` is nmap's "ping scan" mode: ICMP echo +
    # TCP SYN to 80/443 + ARP for local subnets. Output is a list of
    # alive IPs the operator can use for discovery + IPAM seeding.
    "subnet_sweep": ["-sn", "-T4"],
    "default_scripts": ["-T4", "-sC"],
    "udp_top1000": ["-T4", "-sU", "--top-ports", "1000"],
    "aggressive": ["-T4", "-A"],
    "custom": [],
}

# nmap can only emit one format to stdout, but it accepts ``-oX <file>``
# alongside ``-oN -`` — so we get human-readable text streaming live to
# the SSE viewer AND a structured XML artefact on disk for parsing into
# ``summary_json`` once the process exits. The XML path is supplied per
# scan in :func:`run_scan` (NamedTemporaryFile); ``_BASE_ARGS`` only
# carries the format-independent flags.
_BASE_ARGS = ["nmap", "-oN", "-", "--stats-every", "2s"]

_PORT_SPEC_RE = re.compile(r"^[0-9,\-UTSI:]+$")

# CIDR-target safety limits. /16 IPv4 is 65k hosts which is at the
# upper end of "I know what I'm doing" — anything larger than this
# almost always means the operator typo'd a prefix. The
# ``MAX_CIDR_HOST_BITS`` value is just a derived display string used
# in the error message so operators know the equivalent prefix.
MAX_CIDR_HOST_BITS = 16
MAX_CIDR_HOST_COUNT = 1 << MAX_CIDR_HOST_BITS

# Maximum time we'll let nmap run for one scan, mostly so a forgotten
# ``aggressive`` against a /16 doesn't pin a worker indefinitely. For a subnet
# scanned in parts it is the parts' time added up: waiting for room in the
# neighbour budget does not count.
_SCAN_TIMEOUT_SECONDS = 8 * 60
# The same, waits included, for a scan in parts. A /20 where every address
# answers takes about 7 minutes of this on the smallest budget. Below the
# broker's one-hour redelivery of an unacknowledged task.
_SCAN_WALL_SECONDS = 30 * 60
# How long the live output stream may stay open: past the longest scan.
STREAM_CAP_SECONDS = _SCAN_WALL_SECONDS + 60
# One subnet scan in several parts runs at a time. It waits for the neighbour
# budget for minutes while holding its worker slot, and several would take every
# slot from the other tasks; side by side they would only share the same budget.
# The others stay queued and ask again this often.
QUEUE_RETRY_SECONDS = 10
_QUEUED_NOTICE = "# Waiting for another subnet scan to finish\n"
# A scan in any other status has ended, and is not run by a job that comes late.
OPEN_STATUSES = ("queued", "running")
_CANCEL_CHECK_SECONDS = 1.0
# How often a running scan looks for a do-not-probe mark (#6363). Less often
# than for a cancel: the check walks every subnet under the target.
_MARK_CHECK_SECONDS = 5.0
# Past this a subnet may not fit: an empty part of 256 addresses takes 5 to 20 s
# of nmap, so 8,192 addresses already take up to 11 of the 8 minutes.
_LARGE_SUBNET_ADDRESSES = 1 << 13
_RENEW_SECONDS = 5.0
_WAITING_NOTICE_SECONDS = 15.0

# stdout flush cadence. The DB write throughput here is trivial
# compared to nmap's output rate (small payloads, no fsync), so 2 s is
# generous; the SSE consumer polls the DB at 500 ms.
_STDOUT_FLUSH_INTERVAL_SECONDS = 2.0


class NmapArgError(ValueError):
    """Raised when operator-supplied arguments fail validation."""


class NmapScanRowMissing(LookupError):
    """The NmapScan row wasn't visible when the worker picked up the task.

    Almost always the dispatcher committed *after* the worker started (the
    row is flushed but the caller's transaction hasn't committed yet, #510).
    The Celery wrapper retries a few times; if the row never appears the
    caller's transaction rolled back and there is nothing to run."""


_HOSTNAME_RE: Final = re.compile(
    # RFC 1123 / 952 hostname: labels of [A-Za-z0-9-] up to 63 chars,
    # joined by dots, no leading/trailing hyphen per label, total
    # length <= 253. We deliberately allow a trailing dot (FQDN form)
    # which nmap accepts. Operator can target a bare host
    # (``router1``) or an FQDN (``router1.lan``).
    r"^(?=.{1,253}\.?$)(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)*"
    r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.?$"
)


_NUMERIC_LABEL_RE: Final = re.compile(r"^[0-9-]+$")


_BLOCKED_TARGET_MESSAGE = (
    "target is in a blocked range (loopback / link-local / cloud-metadata) " "and cannot be scanned"
)


def _blocked_networks() -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
    from app.services.nettools.schemas import _BLOCKED_NETWORKS

    return _BLOCKED_NETWORKS


_MAPPED_TARGET_MESSAGE = (
    "IPv4-mapped IPv6 targets (::ffff:0:0/96) are not scanned; use the IPv4 address"
)


def _refuse_mapped(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> None:
    """A connect scan of ``::ffff:a.b.c.d`` reaches the IPv4 host, which a
    do-not-probe mark on its IPv4 subnet does not see. Without ``-6``, which is
    now added by itself (#6371), nmap could use no such target."""
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped is not None:
        raise NmapArgError(_MAPPED_TARGET_MESSAGE)


def _refuse_blocked(value: str) -> None:
    from app.services.nettools.schemas import is_blocked_target

    if is_blocked_target(value):
        raise NmapArgError(_BLOCKED_TARGET_MESSAGE)


async def resolve_target(target: str, *, ipv6: bool = False) -> str:
    """Resolve a hostname target once, refuse a blocked answer, and return the
    address to scan.

    A literal address or a CIDR passes through unchanged. For a name, every
    address of the one lookup is checked against the blocked ranges and the
    first is returned (the first IPv6 one with ``ipv6``, for a scan asked for
    with ``-6``), so the address that was checked is the address nmap
    scans: handing nmap the name would make it resolve a second time, and the
    two answers can differ. Runs on the loop's resolver, not a blocking call.
    """
    target = target.strip()
    try:
        ipaddress.ip_address(target)
        return target
    except ValueError:
        pass
    if "/" in target or not _HOSTNAME_RE.match(target):
        return target
    loop = asyncio.get_running_loop()
    try:
        infos = await loop.getaddrinfo(target, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError) as exc:
        raise NmapArgError(f"target {target!r} does not resolve") from exc
    addrs = [str(i[4][0]).split("%", 1)[0] for i in infos if isinstance(i[4][0], str)]
    if not addrs:
        raise NmapArgError(f"target {target!r} does not resolve")
    for addr in addrs:
        _refuse_blocked(addr)
        _refuse_mapped(ipaddress.ip_address(addr))
    if ipv6:
        return next((a for a in addrs if ":" in a), addrs[0])
    return addrs[0]


def _validate_target(target: str) -> str:
    """Accept a literal IPv4/IPv6 address, a CIDR range, or a hostname / FQDN.

    Hostname mode is a deliberate extension over the original IP-only
    contract — operators routinely want to scan ``router1.lan``
    without first looking up its IP. The name is resolved once, by
    :func:`resolve_target`, and nmap is handed that address; here we
    only validate the syntax tightly enough that the value is safe
    to pass on. The hostname regex rejects shell metachars,
    spaces, slashes, and anything else that isn't a valid DNS label
    character.

    CIDR mode powers the ``subnet_sweep`` preset (and operator-driven
    multi-host scans of any preset). The CIDR is canonicalised through
    ``ipaddress.ip_network(strict=False)`` and the number of host bits
    is capped at ``MAX_CIDR_HOST_COUNT`` so a stray ``-sn 10.0.0.0/8``
    can't pin a worker for hours.
    """
    target = target.strip()
    if not target:
        raise NmapArgError("target is required")
    try:
        addr = ipaddress.ip_address(target)
    except ValueError:
        pass
    else:
        _refuse_blocked(target)
        _refuse_mapped(addr)
        return str(addr)
    if "/" in target:
        try:
            net = ipaddress.ip_network(target, strict=False)
        except ValueError as exc:
            raise NmapArgError(f"target is not a valid CIDR: {target!r} ({exc})") from exc
        if net.num_addresses > MAX_CIDR_HOST_COUNT:
            raise NmapArgError(
                f"CIDR is too large ({net.num_addresses} hosts) — limit is "
                f"{MAX_CIDR_HOST_COUNT} "
                f"(≤ /{net.max_prefixlen - MAX_CIDR_HOST_BITS} for IPv{net.version})"
            )
        _refuse_blocked(str(net.network_address))
        _refuse_blocked(str(net.broadcast_address))
        if any(blocked.overlaps(net) for blocked in _blocked_networks()):
            raise NmapArgError(_BLOCKED_TARGET_MESSAGE)
        # The size cap keeps a range either wholly inside ::ffff:0:0/96 or out.
        _refuse_mapped(net.network_address)
        return str(net)
    if _HOSTNAME_RE.match(target):
        # nmap reads dotted digit / dash spellings (``10.0.0.1-20``,
        # ``10.0-255.0-255.0-255``) as octet ranges, expanding to many hosts.
        # A real name's final label is never made of digits and dashes only
        # (RFC 3696 section 2), so refuse that shape instead of passing it on.
        if _NUMERIC_LABEL_RE.match(target.rstrip(".").rsplit(".", 1)[-1]):
            raise NmapArgError(
                f"target looks like an address range, which is not supported (got {target!r}); "
                "use a single address, a CIDR, or a hostname"
            )
        _refuse_blocked(target)
        return target
    raise NmapArgError(
        f"target must be a valid IPv4/IPv6 address, CIDR, or hostname (got {target!r})"
    )


# Keep the old name as an alias for callers that import it directly.
_validate_target_ip = _validate_target


def _validate_port_spec(spec: str | None) -> str | None:
    if spec is None:
        return None
    spec = spec.strip()
    if not spec:
        return None
    if not _PORT_SPEC_RE.match(spec):
        raise NmapArgError(
            "port_spec must be digits / commas / dashes / 'U:'/'T:'/'S:' "
            f"prefixes only (got {spec!r})"
        )
    return spec


# ── extra_args allowlist (#1223) ─────────────────────────────────────
#
# A blocklist cannot work here: nmap has well over a hundred options and
# the dangerous ones are ordinary-looking (``-iL /etc/passwd`` reads a
# file and echoes the unresolvable "targets" back into the scan output the
# caller streams; ``-oN <path>`` writes one as the api user). So every
# token must be an option listed below, and every value must match its
# option's shape. Anything else, including a bare positional token (which
# nmap would scan as an extra target, past target validation and the #722
# do-not-probe policy), is refused.

_DURATION_RE: Final = re.compile(r"^\d+(?:\.\d+)?(?:ms|s|m|h)?$")
_INT_RE: Final = re.compile(r"^\d{1,6}$")
_NUMBER_RE: Final = re.compile(r"^(?:\d{1,6}(?:\.\d+)?|\.\d+)$")
_TIMING_VALUES: Final = frozenset(
    {"0", "1", "2", "3", "4", "5", "paranoid", "sneaky", "polite", "normal", "aggressive", "insane"}
)

# Options that take no value.
_EXTRA_FLAGS: Final = frozenset(
    {
        # scan technique (raw-socket ones degrade to connect() unprivileged)
        "-sS",
        "-sT",
        "-sA",
        "-sW",
        "-sM",
        "-sU",
        "-sN",
        "-sF",
        "-sX",
        "-sY",
        "-sZ",
        "-sO",
        "-sn",
        "-sL",
        # host discovery
        "-Pn",
        "-PE",
        "-PP",
        "-PM",
        "-PR",
        "-n",
        "-R",
        "--system-dns",
        "--disable-arp-ping",
        "--traceroute",
        # port selection
        "-F",
        "-r",
        "--allports",
        # service / OS detection
        "-sV",
        "-O",
        "--version-light",
        "--version-all",
        "--version-trace",
        "--osscan-limit",
        "--osscan-guess",
        # timing
        "--defeat-rst-ratelimit",
        "--defeat-icmp-ratelimit",
        # output detail (stdout only; the output FILE options are refused)
        "--reason",
        "--open",
        "--packet-trace",
        "--script-trace",
        # address family
        "-6",
    }
)


def _is_port_spec(value: str) -> bool:
    return bool(_PORT_SPEC_RE.match(value))


# Options that take exactly one value, and what the value must look like.
_EXTRA_VALUE_OPTIONS: Final[dict[str, Any]] = {
    "-p": _is_port_spec,
    "--exclude-ports": _is_port_spec,
    "--top-ports": _INT_RE.match,
    "--port-ratio": _NUMBER_RE.match,
    "-T": _TIMING_VALUES.__contains__,
    "--max-retries": _INT_RE.match,
    "--host-timeout": _DURATION_RE.match,
    "--scan-delay": _DURATION_RE.match,
    "--max-scan-delay": _DURATION_RE.match,
    "--min-rate": _NUMBER_RE.match,
    "--max-rate": _NUMBER_RE.match,
    "--min-parallelism": _INT_RE.match,
    "--max-parallelism": _INT_RE.match,
    "--min-hostgroup": _INT_RE.match,
    "--max-hostgroup": _INT_RE.match,
    "--min-rtt-timeout": _DURATION_RE.match,
    "--max-rtt-timeout": _DURATION_RE.match,
    "--initial-rtt-timeout": _DURATION_RE.match,
    "--script-timeout": _DURATION_RE.match,
    "--version-intensity": re.compile(r"^[0-9]$").match,
    "--max-os-tries": _INT_RE.match,
    # Validated separately: see _validate_script_value.
    "--script": None,
}

# Short options nmap accepts with the value attached (``-p22``, ``-T4``,
# ``-PS22,80``, ``-vv``).
_ATTACHED_SHORT: Final = (
    (re.compile(r"^-p(.+)$"), _is_port_spec),
    (re.compile(r"^-T(.+)$"), _TIMING_VALUES.__contains__),
    (re.compile(r"^-P[SAUY]([0-9,\-]*)$"), lambda v: v == "" or _is_port_spec(v)),
    (re.compile(r"^-(v+|d+)$"), lambda v: True),
)

# nmap's own script database, written by ``nmap --script-updatedb`` and
# shipped with the package.
_NMAP_SCRIPT_DB = "/usr/share/nmap/scripts/script.db"

# A script in any of these categories is refused. ``external`` is here for
# non-negotiable #17 as much as for safety: those scripts send data about
# the target to third parties (WHOIS, ASN lookups, DNS blocklists, ...).
# No category NAME is accepted in ``--script``, because none is clean:
# nmap's own ``safe`` category holds 33 scripts that are also ``external``
# or ``intrusive``, and ``default`` holds two open-proxy probes.
_FORBIDDEN_SCRIPT_CATEGORIES: Final = frozenset(
    {"intrusive", "exploit", "dos", "brute", "external", "malware", "fuzzer"}
)
_SCRIPT_NAME_RE: Final = re.compile(r"^[a-z0-9][a-z0-9_.-]*$")
_SCRIPT_ENTRY_RE: Final = re.compile(r'filename = "([^"]+)\.nse", categories = \{([^}]*)\}')


def _load_script_categories(path: str) -> dict[str, frozenset[str]] | None:
    """Script name → categories, from nmap's script.db; None if unreadable."""
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError:
        return None
    return {
        name: frozenset(re.findall(r'"([^"]+)"', cats))
        for name, cats in _SCRIPT_ENTRY_RE.findall(text)
    }


def _validate_script_value(value: str) -> None:
    """``--script`` takes a comma list of script NAMES, each one nmap
    classifies in no forbidden category.

    Categories, wildcards (``http-*``), boolean expressions (``not
    intrusive``) and paths are refused: each can expand to scripts this
    check never saw. Unknown names are refused too, since nmap would
    otherwise try the value as a file or directory.
    """
    names = value.split(",")
    for name in names:
        if not _SCRIPT_NAME_RE.match(name):
            raise NmapArgError(
                f"--script accepts a comma-separated list of script names only (got {value!r})"
            )
    catalogue = _load_script_categories(_NMAP_SCRIPT_DB)
    if catalogue is None:
        raise NmapArgError("--script is unavailable: nmap's script database could not be read")
    for name in names:
        bare = name.removesuffix(".nse")
        categories = catalogue.get(bare)
        if categories is None:
            raise NmapArgError(
                f"--script: unknown script {name!r} (script names only; "
                "category names such as default or safe are not accepted)"
            )
        forbidden = categories & _FORBIDDEN_SCRIPT_CATEGORIES
        if forbidden:
            raise NmapArgError(
                f"--script: {name!r} is in the {', '.join(sorted(forbidden))} "
                "category and is not allowed from extra_args"
            )


def _check_option_value(option: str, value: str) -> None:
    if option == "--script":
        _validate_script_value(value)
        return
    if not _EXTRA_VALUE_OPTIONS[option](value):
        raise NmapArgError(f"extra_args: invalid value for {option}: {value!r}")


def _validate_extra_args(extra: str | None) -> list[str]:
    """Validate operator-supplied nmap options against the allowlist.

    Returns the tokens unchanged; raises :class:`NmapArgError` naming the
    first one that is not allowed.
    """
    if extra is None:
        return []
    extra = extra.strip()
    if not extra:
        return []
    try:
        tokens = shlex.split(extra)
    except ValueError as exc:
        raise NmapArgError(f"extra_args could not be parsed: {exc}") from exc

    i = 0
    while i < len(tokens):
        tok = tokens[i]
        if tok in _EXTRA_FLAGS:
            i += 1
            continue
        if tok.startswith("--") and "=" in tok:
            option, value = tok.split("=", 1)
            if option in _EXTRA_VALUE_OPTIONS:
                _check_option_value(option, value)
                i += 1
                continue
        elif tok in _EXTRA_VALUE_OPTIONS:
            if i + 1 >= len(tokens):
                raise NmapArgError(f"extra_args: {tok} needs a value")
            _check_option_value(tok, tokens[i + 1])
            i += 2
            continue
        else:
            matched = False
            for pattern, check in _ATTACHED_SHORT:
                m = pattern.match(tok)
                if m:
                    if not check(m.group(1)):
                        raise NmapArgError(f"extra_args: invalid value in {tok!r}")
                    matched = True
                    break
            if matched:
                i += 1
                continue
        if tok in ("-sC", "-A") or tok.startswith("--script-args"):
            hint = (
                "use the default_scripts or aggressive preset"
                if tok in ("-sC", "-A")
                else "script arguments are not accepted"
            )
            raise NmapArgError(f"extra_args: {tok!r} is not allowed here; {hint}")
        raise NmapArgError(
            f"extra_args: {tok!r} is not an allowed nmap option. Allowed: scan type, "
            "host discovery, port selection, timing, service / OS detection, "
            "--reason / --open, and --script with named non-intrusive scripts. "
            "Options that read or write files, add targets, or spoof are refused."
        )
    return tokens


def build_argv(
    target_ip: str,
    preset: str,
    port_spec: str | None,
    extra_args: str | None,
    xml_output_path: str | None = None,
) -> list[str]:
    """Build the full nmap argv from validated inputs.

    Always prepends ``-oN -`` + ``--stats-every 2s``. When
    ``xml_output_path`` is given, ``-oX <path>`` is appended so a
    parseable XML artefact lands on disk in parallel to the streamed
    human output. Returns the list in the order: base args, ``-oX``
    pair (optional), preset args, ``-p <spec>`` (when given), extra
    args, ``-6`` for an IPv6 target that did not ask for it, then the
    target IP last. Without it nmap scans nothing of an IPv6 target, and
    exits 0.

    Raises :class:`NmapArgError` on any validation failure.
    """
    if preset not in PRESETS:
        raise NmapArgError(f"unknown preset: {preset!r}")
    target = _validate_target_ip(target_ip)
    pspec = _validate_port_spec(port_spec)
    extra = _validate_extra_args(extra_args)

    argv = list(_BASE_ARGS)
    if xml_output_path is not None:
        argv.extend(["-oX", xml_output_path])
    argv.extend(PRESETS[preset])
    if pspec is not None:
        argv.extend(["-p", pspec])
    argv.extend(extra)
    # Only an IPv6 address or CIDR has a colon.
    if ":" in target and "-6" not in extra:
        argv.append("-6")
    argv.append(target)
    return argv


# ── XML parsing ─────────────────────────────────────────────────────


def _safe_text(elem: ET.Element | None, attr: str) -> str | None:
    if elem is None:
        return None
    val = elem.get(attr)
    return val if val else None


def _parse_host(host: ET.Element) -> dict[str, Any]:
    """Extract a single ``<host>`` element into a summary dict.

    Returns the same ``{address, host_state, ports, os}`` shape used in
    the multi-host ``hosts`` list. The single-host fields on the
    top-level summary are populated from the first parsed host.
    """
    addr_elem = host.find("address")
    address = addr_elem.get("addr") if addr_elem is not None else None

    status = host.find("status")
    state = _safe_text(status, "state") or "unknown"

    ports: list[dict[str, Any]] = []
    ports_root = host.find("ports")
    if ports_root is not None:
        for p in ports_root.findall("port"):
            port_state_elem = p.find("state")
            service_elem = p.find("service")
            try:
                port_num = int(p.get("portid", "0"))
            except ValueError:
                continue
            ports.append(
                {
                    "port": port_num,
                    "proto": p.get("protocol") or "tcp",
                    "state": _safe_text(port_state_elem, "state") or "unknown",
                    "reason": _safe_text(port_state_elem, "reason"),
                    "service": _safe_text(service_elem, "name"),
                    "product": _safe_text(service_elem, "product"),
                    "version": _safe_text(service_elem, "version"),
                    "extrainfo": _safe_text(service_elem, "extrainfo"),
                }
            )

    os_data: dict[str, Any] | None = None
    os_elem = host.find("os")
    if os_elem is not None:
        match = os_elem.find("osmatch")
        if match is not None:
            try:
                accuracy = int(match.get("accuracy", "0"))
            except ValueError:
                accuracy = 0
            os_data = {"name": match.get("name") or None, "accuracy": accuracy}

    hostname_elem = host.find("hostnames/hostname")
    hostname = hostname_elem.get("name") if hostname_elem is not None else None

    return {
        "address": address,
        "hostname": hostname,
        "host_state": state,
        # False for an address that is "up" only because -Pn said so.
        "replied": pacing.replied(host),
        "ports": ports,
        "os": os_data,
    }


def is_sweep(target: str, preset: str) -> bool:
    """True when a scan covers a range rather than one address: a CIDR
    target or the ``subnet_sweep`` preset. Decides the summary's shape."""
    return "/" in str(target) or preset == "subnet_sweep"


def parse_nmap_xml(xml_str: str, *, sweep: bool = False) -> dict:
    """Parse the XML emitted by ``nmap -oX -`` into a compact summary.

    Single-host scans return ``{address, host_state, ports, os,
    hosts: None}``. CIDR / multi-target scans additionally populate
    ``hosts`` with one entry per ``<host>`` in the XML — the single-host
    fields then reflect the first parsed host so existing callers
    (auto-profile stamper, IP detail panel) keep working without a shape
    check. ``address`` says WHICH host the single-host fields describe:
    a CIDR sweep where only one host answered also yields ``hosts: None``,
    and the conformity ``no_open_ports`` check must not read that host's
    ports as another address's (#2257).

    ``sweep=True`` (a CIDR / ``subnet_sweep`` scan) always stores ``hosts``
    -- a one-element list when one host answered, ``[]`` when none did --
    so a sweep that found one host is still a sweep to the console and to
    ``stamp-discovered`` (#2581). Single-address scans keep ``hosts: None``.

    ``scanned_ports`` maps each probed protocol to nmap's ``<scaninfo
    services>`` range list (``{"tcp": "1,3-4,6-7,..."}``). nmap lists only
    ports in a non-default state, so a port absent from ``ports`` was
    either closed or never probed; this says which. A ping-only ``-sn``
    scan emits no ``<scaninfo>`` and so yields ``{}``.

    ``host_counts`` is nmap's own ``<runstats><hosts>`` -- ``up`` / ``down`` /
    ``total`` addresses, with those a list scan never probed not counted down. ``hosts`` cannot say this: nmap lists no element for
    an address that did not answer. None when nmap did not finish the document
    (a killed scan), in which case a sweep still has ``hosts: []``.
    """
    out: dict[str, Any] = {
        "address": None,
        "host_state": "unknown",
        "ports": [],
        "os": None,
        "hosts": [] if sweep else None,
        "scanned_ports": {},
        "host_counts": None,
    }
    if not xml_str:
        return out
    try:
        root = ET.fromstring(xml_str)
    except ET.ParseError as exc:
        logger.debug("nmap_xml_parse_failed", error=str(exc))
        return out

    for info in root.findall("scaninfo"):
        proto = info.get("protocol")
        services = info.get("services")
        if proto and services:
            prior = out["scanned_ports"].get(proto)
            out["scanned_ports"][proto] = f"{prior},{services}" if prior else services

    stats = root.find("runstats/hosts")
    if stats is not None:
        try:
            out["host_counts"] = {key: int(stats.get(key, "")) for key in ("up", "down", "total")}
        except ValueError:
            logger.debug("nmap_xml_host_counts_unreadable")

    host_elems = root.findall("host")
    if not host_elems:
        counts = out["host_counts"]
        if not sweep and counts and counts["total"] == 1:
            # nmap writes no element for a silent address, nor, with --open,
            # for one with no open port; its count still says which (#6371).
            # Not "up" under -Pn, which counts every address up unprobed.
            if not counts["up"]:
                out["host_state"] = "down"
            elif "-Pn" not in root.get("args", "").split():
                out["host_state"] = "up"
        return out

    parsed = [_parse_host(h) for h in host_elems]
    if out["host_counts"]:
        # nmap's "down" is every address that is not up, so also one that it
        # only listed (-sL, state "unknown") and never probed.
        out["host_counts"]["down"] -= sum(h["host_state"] == "unknown" for h in parsed)
    first = parsed[0]
    out["address"] = first["address"]
    out["host_state"] = first["host_state"]
    out["ports"] = first["ports"]
    out["os"] = first["os"]
    if sweep or len(parsed) > 1:
        out["hosts"] = parsed
    return out


# ── Runner ──────────────────────────────────────────────────────────


def _new_engine_factory() -> tuple[Any, async_sessionmaker[AsyncSession]]:
    engine = create_async_engine(
        settings.database_url, future=True, connect_args=task_connect_args()
    )
    factory = async_sessionmaker(engine, expire_on_commit=False)
    return engine, factory


async def _flush_stdout(
    db: AsyncSession,
    scan_id: uuid.UUID,
    buffer: list[str],
) -> None:
    """Persist accumulated stdout lines to the row.

    Appends to ``raw_stdout`` only; an operator's cancel is read by
    :func:`_scan_status`. The row may be gone: a second cancel deletes it.
    """
    if not buffer:
        return
    await db.execute(
        update(NmapScan)
        .where(NmapScan.id == scan_id)
        .values(raw_stdout=func.coalesce(NmapScan.raw_stdout, "") + "".join(buffer))
        .execution_options(synchronize_session=False)
    )
    await db.commit()
    buffer.clear()


async def _override_asked(db: AsyncSession, scan_id: uuid.UUID) -> bool:
    """Whether the scan was asked for over an existing do-not-probe mark.

    Read from the scan's ``create`` audit row, committed with it, and not from
    the task message: during a rolling upgrade a worker of the release before
    fails on an argument it does not know, and the scan stays queued (#6363).
    """
    asked = await db.scalar(
        select(AuditLog.new_value).where(
            AuditLog.resource_type == "nmap_scan",
            AuditLog.resource_id == str(scan_id),
            AuditLog.action == "create",
        )
    )
    return bool(asked and asked.get("override_do_not_probe"))


async def _scan_status(db: AsyncSession, scan_id: uuid.UUID) -> str | None:
    """The row's status as the database has it now, not the session's copy.
    None once the row has been deleted."""
    status = await db.scalar(select(NmapScan.status).where(NmapScan.id == scan_id))
    await db.commit()
    return status


async def _lock_scan(db: AsyncSession, scan_id: uuid.UUID) -> NmapScan | None:
    """The row as the database has it, locked until the next commit, so that a
    cancel cannot land between reading its status and writing over it."""
    return await db.get(NmapScan, scan_id, populate_existing=True, with_for_update=True)


async def _stop_process(proc: asyncio.subprocess.Process) -> None:
    """Kill ``proc`` and wait for it. It may have ended just before the kill."""
    with contextlib.suppress(ProcessLookupError):
        proc.kill()
    await proc.wait()


class _SpawnError(Exception):
    """nmap is there but could not be started."""


class _ScanRun:
    """The nmap runs of one scan: one, or one per part of a subnet."""

    def __init__(self, db: AsyncSession, scan_id: uuid.UUID, guard: str | None) -> None:
        self.db = db
        # The target a do-not-probe mark is looked up for; None for a scan that
        # was asked for over one.
        self.guard = guard
        self.scan_id = scan_id
        self.buffer: list[str] = []
        self.started = time.monotonic()
        self.nmap_seconds = 0.0
        self.returncode: int | None = None
        # Why the scan ended early: "cancelled", "timeout", "wall" or
        # "do_not_probe".
        self.stopped: str | None = None
        self.detail = ""
        self.coverage = ""  # which part of a subnet was scanned, when not all
        self._last_flush = time.monotonic()
        self._last_check = 0.0
        # The scan starts right after the check in run_scan.
        self._last_mark_check = time.monotonic()

    def failure(self) -> str:
        """The row's error message for a scan that did not complete."""
        if self.stopped == "timeout":
            text = f"scan exceeded {_SCAN_TIMEOUT_SECONDS}s timeout"
        elif self.stopped == "wall":
            text = f"scan did not finish within {_SCAN_WALL_SECONDS}s"
        elif self.stopped == "do_not_probe":
            text = self.detail
        else:
            text = f"nmap exited with code {self.returncode}"
        if not self.coverage:
            return text
        if self.stopped in ("timeout", "wall"):
            return f"{text}; {self.coverage}; scan it in smaller blocks"
        return f"{text}; {self.coverage}"

    async def _flush(self, *, now: bool = False) -> None:
        due = now or time.monotonic() - self._last_flush >= _STDOUT_FLUSH_INTERVAL_SECONDS
        if due and self.buffer:
            await _flush_stdout(self.db, self.scan_id, self.buffer)
            self._last_flush = time.monotonic()

    async def _marked(self, target: str) -> bool:
        """Stop the scan when ``target`` has been marked do-not-probe."""
        verdict = await check_probe_target(self.db, target)
        await self.db.commit()
        if verdict.blocked:
            self.stopped = "do_not_probe"
            self.detail = verdict.message(action="Port scanning")
        return verdict.blocked

    async def _interrupted(self) -> bool:
        """True once the scan is to end early: cancelled, marked do-not-probe,
        or stopped for a reason found earlier."""
        if self.stopped is None and time.monotonic() - self._last_check >= _CANCEL_CHECK_SECONDS:
            self._last_check = time.monotonic()
            # No row: a second cancel deletes a cancelled scan.
            if await _scan_status(self.db, self.scan_id) in ("cancelled", None):
                self.stopped = "cancelled"
            elif self.guard and self._last_check - self._last_mark_check >= _MARK_CHECK_SECONDS:
                self._last_mark_check = self._last_check
                await self._marked(self.guard)
        return self.stopped is not None

    async def nmap(
        self,
        argv: list[str],
        xml_path: str,
        on_tick: Callable[[], None] | None = None,
        deadline: float | None = None,
    ) -> None:
        """Run one nmap, streaming its output into the row."""
        limit = time.monotonic() + _SCAN_TIMEOUT_SECONDS - self.nmap_seconds
        began = time.monotonic()
        try:
            proc = await asyncio.create_subprocess_exec(
                *argv,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.STDOUT,
            )
        except FileNotFoundError:
            raise
        except Exception as exc:  # noqa: BLE001 — surface to operator
            raise _SpawnError(str(exc)) from exc

        assert proc.stdout is not None  # noqa: S101 — PIPE was set
        try:
            while True:
                if time.monotonic() > limit:
                    self.stopped = "timeout"
                elif deadline is not None and time.monotonic() > deadline:
                    self.stopped = "wall"
                if self.stopped or await self._interrupted():
                    if self.stopped in ("timeout", "wall"):
                        logger.warning("nmap_scan_timeout", scan_id=str(self.scan_id))
                    await _stop_process(proc)
                    break

                try:
                    line_bytes = await asyncio.wait_for(
                        proc.stdout.readline(),
                        timeout=_STDOUT_FLUSH_INTERVAL_SECONDS,
                    )
                except TimeoutError:
                    line_bytes = b""

                if line_bytes:
                    self.buffer.append(line_bytes.decode("utf-8", errors="replace"))

                await self._flush()
                if on_tick is not None:
                    on_tick()

                # Output closed: nmap has ended, or is about to.
                if not line_bytes and proc.stdout.at_eof():
                    with contextlib.suppress(TimeoutError):
                        await asyncio.wait_for(proc.wait(), timeout=_CANCEL_CHECK_SECONDS)
                if proc.returncode is not None and not line_bytes:
                    # Drain anything still buffered in the pipe.
                    remaining = await proc.stdout.read()
                    if remaining:
                        self.buffer.append(remaining.decode("utf-8", errors="replace"))
                    break
        finally:
            if proc.returncode is None:
                await _stop_process(proc)
            self.returncode = proc.returncode
            self.nmap_seconds += time.monotonic() - began

    async def in_parts(self, argv: list[str], net: pacing.Network, xml_path: str) -> str | None:
        """Scan ``net`` a part at a time within the neighbour budget (#6130).
        Returns the parts' XML as one document."""
        total = net.num_addresses
        offset = 0
        merged = pacing.MergedXml()
        budget = sweep_budget.get_budget()
        deadline = self.started + _SCAN_WALL_SECONDS
        in_one = False
        xml: str | None = None
        open_only = "--open" in argv
        if total > _LARGE_SUBNET_ADDRESSES:
            self.buffer.append(
                f"# {total} addresses may not be scanned within the time limit; "
                "if the scan fails, scan the subnet in smaller blocks\n"
            )
        try:
            while offset < total:
                booking = await self._book(
                    budget, min(pacing.part_size(), total - offset), deadline
                )
                if booking is None:
                    break
                # None until nmap has said who answered: then all of them may have.
                answered: int | None = None
                try:
                    targets = pacing.part_targets(net, offset, booking.count)
                    if self.guard:
                        # Each part, however recently the whole was looked at.
                        for target in targets:
                            if await self._marked(target):
                                answered = 0
                                break
                        if self.stopped:
                            break
                    in_one = booking.count == total
                    if not in_one:
                        span = pacing.describe(net, offset, booking.count)
                        self.buffer.append(
                            f"# Scanning {span} "
                            f"({offset + 1}-{offset + booking.count} of {total} addresses)\n"
                        )
                    with open(xml_path, "w", encoding="utf-8"):
                        pass  # not the part before's results, if nmap writes none
                    await self.nmap(
                        [*argv[:-1], *targets],
                        xml_path,
                        on_tick=_Renewal(budget, booking),
                        deadline=deadline,
                    )
                    xml = _read_xml_artefact(xml_path)
                    merged.add(xml)
                    # nmap closes the document only when it has finished, so a
                    # part killed just after that still counts as covered.
                    answered = pacing.answered_count(xml, open_only)
                    if answered is not None or (not self.stopped and self.returncode == 0):
                        offset += booking.count
                    if self.stopped or self.returncode != 0:
                        break
                finally:
                    budget.settle(
                        booking,
                        booking.count if answered is None else min(answered, booking.count),
                        silent_hold=sweep_budget.SILENT_HOLD_S,
                        answered_hold=pacing.answered_hold(),
                    )
        finally:
            budget.close()
        if in_one:
            return xml
        if offset < total:
            self.coverage = (
                f"covered {pacing.describe(net, 0, offset)} ({offset} of {total} addresses), "
                "the rest was not scanned"
                if offset
                else "no part of the subnet was scanned in full"
            )
        elif merged.hosts_total():
            self.buffer.append(f"# Scanned all {total} addresses; {merged.hosts_up()} hosts up\n")
        return merged.text(shlex.join(argv), self.coverage or None)

    async def _book(
        self,
        budget: sweep_budget.LocalBudget | sweep_budget.RedisBudget,
        want: int,
        deadline: float,
    ) -> sweep_budget.Booking | None:
        """Wait for room for ``want`` addresses. None when the scan was
        cancelled, marked do-not-probe or ran out of time first."""
        told = 0.0
        while not await self._interrupted():
            if time.monotonic() > deadline:
                self.stopped = "wall"
                return None
            # An operator asked for this scan, so it is booked before the
            # scheduled sweeps.
            booking, wait = budget.take(want, pacing.answered_hold(), True)
            if booking is not None:
                return booking
            if time.monotonic() - told >= _WAITING_NOTICE_SECONDS:
                told = time.monotonic()
                self.buffer.append("# Waiting for room in the neighbour table\n")
                await self._flush(now=True)
            await asyncio.sleep(min(max(wait, 0.05), _CANCEL_CHECK_SECONDS))
        return None


class _Renewal:
    """Keep a part's booking while its nmap runs; it lapses with the worker."""

    def __init__(
        self,
        budget: sweep_budget.LocalBudget | sweep_budget.RedisBudget,
        booking: sweep_budget.Booking,
    ) -> None:
        self._budget = budget
        self._booking = booking
        self._last = time.monotonic()

    def __call__(self) -> None:
        if time.monotonic() - self._last >= _RENEW_SECONDS:
            self._last = time.monotonic()
            self._budget.renew(self._booking, pacing.answered_hold())


async def run_scan(scan_id: uuid.UUID) -> str | None:
    """Drive one scan to completion.

    Loads the scan row, marks it ``running``, spawns nmap, line-buffers
    stdout into ``raw_stdout`` every ~2 s, and on EOF persists the
    full XML + parsed summary. A subnet target is given to nmap in parts
    (:mod:`app.services.nmap.pacing`). On any exception the row lands in
    ``failed`` with ``error_message`` populated.

    Returns ``"deferred"``, leaving the row queued, when a subnet scan has to
    wait for another one; the caller asks again later.

    A target marked do-not-probe by the time the scan starts, or while it runs,
    fails the scan (#6363). A scan asked for over an existing mark is not looked
    up at either time (:func:`_override_asked`).

    Safe to invoke from a Celery task body via ``asyncio.run``. Owns
    its own engine + session — does not share with the calling
    request handler's session.
    """
    engine, factory = _new_engine_factory()
    xml_path: str | None = None
    queue: sweep_queue.SweepQueue | None = None
    place: contextlib.AbstractContextManager[None] = contextlib.nullcontext()
    try:
        async with factory() as db:
            scan = await db.get(NmapScan, scan_id)
            if scan is None:
                # Not visible yet — signal the wrapper to retry (commit race)
                # rather than silently no-op'ing and leaving the row stuck in
                # "queued" forever, occupying a per-subnet profile slot (#510).
                logger.warning("nmap_run_scan_missing", scan_id=str(scan_id))
                raise NmapScanRowMissing(str(scan_id))

            # Cancelled, or ended for want of a job (#7253), before we picked
            # it up — bow out.
            if scan.status not in OPEN_STATUSES:
                return None

            # XML lands on disk in parallel to stdout so the operator
            # sees human-readable output streaming while we still get a
            # parseable artefact for ``summary_json``. Tmpfile is opened
            # with delete=False so nmap can write to it; we clean up in
            # ``finally``.
            xml_tmp = tempfile.NamedTemporaryFile(
                prefix=f"nmap-{scan_id}-",
                suffix=".xml",
                delete=False,
            )
            xml_tmp.close()
            xml_path = xml_tmp.name

            try:
                scan_target = await resolve_target(
                    str(scan.target_ip), ipv6="-6" in _validate_extra_args(scan.extra_args)
                )
                argv = build_argv(
                    scan_target,
                    scan.preset,
                    scan.port_spec,
                    scan.extra_args,
                    xml_output_path=xml_path,
                )
                if (net := pacing.paced_network(argv)) is not None:
                    argv[-1:-1] = pacing.rate_floor(argv, net)
            except NmapArgError as exc:
                scan.status = "failed"
                scan.error_message = str(exc)
                scan.finished_at = datetime.now(UTC)
                await db.commit()
                logger.warning("nmap_argv_invalid", scan_id=str(scan_id), error=str(exc))
                return None

            if net is not None and net.num_addresses > pacing.part_size():
                queue = sweep_queue.SweepQueue(sweep_queue.SCANS, places=1)
                if not queue.take(str(scan_id), sweep_queue.RUNNING_TTL_S):
                    if not scan.raw_stdout:
                        await _flush_stdout(db, scan_id, [_QUEUED_NOTICE])
                    queue.close()
                    queue = None
                    return "deferred"
                place = queue.renewing(str(scan_id))
                place.__enter__()

            # Resolving a name takes time: a cancel since the row was read wins.
            locked = await _lock_scan(db, scan_id)
            if locked is None or locked.status not in OPEN_STATUSES:
                await db.commit()
                return None
            scan = locked
            # The mark may have been set since the scan was asked for, which
            # for a subnet scan waiting its turn can be a long time ago (#6363).
            guard = None if await _override_asked(db, scan_id) else str(scan.target_ip)
            if guard is not None:
                verdict = await check_probe_target(db, guard)
                if verdict.blocked:
                    scan.status = "failed"
                    scan.error_message = (
                        f"Scan not started. {verdict.message(action='Port scanning')}"
                    )
                    scan.finished_at = datetime.now(UTC)
                    await db.commit()
                    logger.warning(
                        "nmap_scan_do_not_probe", scan_id=str(scan_id), source=verdict.source
                    )
                    return None
            scan.status = "running"
            scan.started_at = datetime.now(UTC)
            scan.command_line = " ".join(shlex.quote(a) for a in argv)
            await db.commit()

            logger.info(
                "nmap_scan_starting",
                scan_id=str(scan_id),
                target=str(scan.target_ip),
                preset=scan.preset,
                argv=argv,
            )

            run = _ScanRun(db, scan_id, guard)
            try:
                if net is None:
                    await run.nmap(argv, xml_path)
                    full_xml = _read_xml_artefact(xml_path)
                else:
                    full_xml = await run.in_parts(argv, net, xml_path)
            except FileNotFoundError as exc:
                scan.status = "failed"
                scan.error_message = (
                    "nmap binary not found in PATH. " "Install nmap inside the api container image."
                )
                scan.finished_at = datetime.now(UTC)
                await db.commit()
                logger.error("nmap_binary_missing", error=str(exc))
                return None
            except _SpawnError as exc:
                scan.status = "failed"
                scan.error_message = f"failed to spawn nmap: {exc}"
                scan.finished_at = datetime.now(UTC)
                await db.commit()
                logger.exception("nmap_spawn_failed", scan_id=str(scan_id))
                return None

            # Locked: the cancel is written by the API, and one that arrives
            # now waits and then finds a finished scan.
            scan_row = await _lock_scan(db, scan_id)
            if scan_row is None:
                await db.commit()
                return None
            scan_row.raw_stdout = (scan_row.raw_stdout or "") + "".join(run.buffer)
            scan_row.raw_xml = full_xml
            scan_row.exit_code = run.returncode
            scan_row.finished_at = datetime.now(UTC)
            scan_row.duration_seconds = time.monotonic() - run.started
            try:
                scan_row.summary_json = parse_nmap_xml(
                    full_xml or "",
                    sweep=is_sweep(str(scan_row.target_ip), scan_row.preset),
                )
            except Exception as exc:  # noqa: BLE001 — best-effort
                logger.warning("nmap_summary_parse_failed", error=str(exc))
                scan_row.summary_json = None

            if run.stopped == "cancelled" or scan_row.status == "cancelled":
                scan_row.status = "cancelled"
            elif run.stopped is None and run.returncode == 0:
                counts = (scan_row.summary_json or {}).get("host_counts")
                if counts and counts["total"] == 0:
                    # nmap exits 0 when it could use none of its targets.
                    scan_row.status = "failed"
                    scan_row.error_message = "nmap scanned no address; the scan output says why"
                else:
                    scan_row.status = "completed"
            else:
                scan_row.status = "failed"
                scan_row.error_message = scan_row.error_message or run.failure()

            # Stamp the IPAddress when a scan that targeted a known
            # IPAM row finishes successfully. Powers the device-profile
            # surface in the IP detail modal (last scan, last summary)
            # and the dedupe window in services.profiling.auto_profile.
            # We do this here — not in the auto_profile service —
            # because operator-driven "Scan with nmap" runs deserve
            # the same treatment, and the runner is the only place
            # that knows when a scan is actually done.
            if scan_row.status == "completed" and scan_row.ip_address_id is not None:
                from app.models.ipam import IPAddress as _IPAddress

                ip_row = await db.get(_IPAddress, scan_row.ip_address_id)
                if ip_row is not None:
                    ip_row.last_profiled_at = scan_row.finished_at
                    ip_row.last_profile_scan_id = scan_row.id
                    # Mirror nmap's OS guess onto the row's ``device_type``
                    # so the IP table + detail modal can render the OS
                    # without re-fetching the scan row. Defers to the
                    # passive (fingerbank) layer when that's already
                    # populated something — those values are usually
                    # more specific ("HP iLO" vs nmap's "Linux 3.X").
                    summary = scan_row.summary_json or {}
                    os_info = summary.get("os") if isinstance(summary, dict) else None
                    os_name = (os_info or {}).get("name") if isinstance(os_info, dict) else None
                    if os_name and not ip_row.device_type:
                        ip_row.device_type = str(os_name)[:100]

            await db.commit()
            logger.info(
                "nmap_scan_finished",
                scan_id=str(scan_id),
                status=scan_row.status,
                exit_code=run.returncode,
                duration_s=scan_row.duration_seconds,
            )
            return None
    finally:
        if queue is not None:
            place.__exit__(None, None, None)
            queue.release(str(scan_id))
            queue.close()
        if xml_path is not None:
            with contextlib.suppress(Exception):
                os.unlink(xml_path)
        await engine.dispose()


def _read_xml_artefact(path: str | None) -> str | None:
    """Read the per-scan ``-oX`` artefact off disk.

    Returns ``None`` on any IO failure (file missing, truncated, etc.) —
    nmap may exit before flushing if it crashes hard, and a missing
    artefact shouldn't propagate as a runner exception. The summary
    parser tolerates ``None`` / empty XML.
    """
    if path is None:
        return None
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            return fh.read()
    except OSError:
        return None


async def stream_scan_lines(
    scan_id: uuid.UUID,
    *,
    poll_interval: float = 0.5,
    cap_seconds: float = STREAM_CAP_SECONDS,
) -> AsyncIterator[str]:
    """Async generator yielding new ``raw_stdout`` lines as they appear.

    Polls the row at ``poll_interval`` seconds. Yields each newly
    appended line (already terminated with ``\\n``). Exits when the
    scan reaches a terminal state, with a final ``"__DONE__:<status>"``
    sentinel line so the SSE wrapper can emit a ``done`` event.

    The ``cap_seconds`` ceiling is a defensive bound — the SSE wrapper
    enforces it by closing the connection.
    """
    engine, factory = _new_engine_factory()
    try:
        offset = 0
        deadline = time.monotonic() + cap_seconds
        async with factory() as db:
            while time.monotonic() < deadline:
                row = await db.get(NmapScan, scan_id)
                if row is None:
                    yield "__DONE__:not_found\n"
                    return

                blob = row.raw_stdout or ""
                if len(blob) > offset:
                    new_chunk = blob[offset:]
                    offset = len(blob)
                    # Yield line-by-line so SSE events are properly
                    # framed even when nmap flushes mid-line.
                    pending = ""
                    for ch in new_chunk:
                        pending += ch
                        if ch == "\n":
                            yield pending
                            pending = ""
                    if pending:
                        # No trailing newline yet — emit as-is so the
                        # browser sees progress; nmap will terminate
                        # the line on the next stats tick.
                        yield pending

                if row.status in ("completed", "failed", "cancelled"):
                    yield f"__DONE__:{row.status}\n"
                    return

                # Force the session to drop its identity-map cache so the
                # next ``db.get`` re-reads from the DB.
                db.expire_all()
                await asyncio.sleep(poll_interval)

            yield "__DONE__:timeout\n"
    finally:
        await engine.dispose()


__all__ = [
    "PRESETS",
    "STREAM_CAP_SECONDS",
    "NmapArgError",
    "build_argv",
    "resolve_target",
    "parse_nmap_xml",
    "run_scan",
    "stream_scan_lines",
]
