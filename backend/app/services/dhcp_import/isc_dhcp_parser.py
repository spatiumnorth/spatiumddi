"""ISC dhcpd.conf importer (issue #129 Phase 3).

The hardest source — ISC's ``dhcpd.conf`` is a brace-delimited,
semicolon-terminated declaration language with no robust open-source
Python parser, so we own a small tokeniser + walker here. We parse the
subset that maps to SpatiumDDI's model — ``subnet`` / ``subnet6`` blocks,
``range`` / ``range6`` / ``prefix6`` / ``pool`` declarations, ``host``
reservations, options, lease times and the rules about who is served, with
dhcpd's inheritance through ``shared-network``, ``group`` and ``pool`` — and
name everything else on the preview: per scope, in the warnings, or in the
"didn't import" panel.

Pipeline:

1. Operator uploads ``dhcpd.conf`` (optionally with ``include`` files
   already inlined — we don't fetch ``include`` targets, we warn).
2. Tokenise (comment-aware, string-aware) → statement tree.
3. Walk the tree: ``subnet`` → :class:`ImportedScope`, ``range`` →
   :class:`ImportedPool`, ``host`` → :class:`ImportedReservation`,
   ``class`` → :class:`ImportedClientClass` (always flagged
   ``supported=False`` — ISC's runtime-expression DSL doesn't translate
   to our constrained class model, so classes are surfaced for manual
   review, never auto-created).
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass, field
from typing import Any

from app.services.dhcp.class_refs import reserved_name_reason
from app.services.dhcp.normalize import canonical_duid

from .canonical import (
    ImportedClientClass,
    ImportedMACBlock,
    ImportedPool,
    ImportedReservation,
    ImportedScope,
    ImportPreview,
    bounded_lines,
    capped,
    default_lease_warning,
    overlaps_a_pool,
    pool_problem,
)
from .options import coerce_option_value, isc_option_to_canonical, normalise_mac

MAX_CONFIG_BYTES = 25 * 1024 * 1024

# Top-level / block keywords we recognise as "present but not imported".
_UNSUPPORTED_KEYWORDS: dict[str, str] = {
    "failover": "ISC failover peer config is not imported — set HA up at the SpatiumDDI "
    "server-group level post-import.",
    "key": "ISC TSIG key declarations are not imported — re-add DDNS keys server-side.",
    "zone": "ISC DDNS zone declarations are not imported — DDNS is configured per-subnet in "
    "SpatiumDDI.",
    "include": "ISC 'include' files are not fetched — inline them before upload or import each "
    "file separately.",
    "omapi-port": "ISC OMAPI config is not imported.",
    "omapi-key": "ISC OMAPI config is not imported.",
}


class IscImportError(ValueError):
    """Raised when the upload can't be tokenised / parsed at all."""


# ── tokeniser ────────────────────────────────────────────────────────


@dataclass
class _Tok:
    kind: str  # word | str | lbrace | rbrace | semi | comma
    value: str = ""


def _tokenize(text: str, problems: list[str] | None = None) -> list[_Tok]:
    """``problems`` collects what the file leaves open: dhcpd refuses such a
    file, and what follows the opening is not read as it looks."""
    problems = [] if problems is None else problems
    toks: list[_Tok] = []
    i, n = 0, len(text)
    while i < n:
        c = text[i]
        if c in " \t\r\n":
            i += 1
            continue
        if c == "#":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "/":
            while i < n and text[i] != "\n":
                i += 1
            continue
        if c == "/" and i + 1 < n and text[i + 1] == "*":
            i += 2
            while i + 1 < n and not (text[i] == "*" and text[i + 1] == "/"):
                i += 1
            if i + 1 >= n:
                problems.append(
                    "The file ends inside a /* comment: everything after its start was not read."
                )
            i += 2
            continue
        if c == '"':
            i += 1
            buf: list[str] = []
            while i < n and text[i] != '"':
                if text[i] == "\\" and i + 1 < n:
                    buf.append(text[i + 1])
                    i += 2
                    continue
                buf.append(text[i])
                i += 1
            if i >= n:
                problems.append(
                    "The file ends inside a quoted string: everything after its opening quote "
                    "was not read. Check the file and import it again."
                )
            i += 1  # closing quote
            toks.append(_Tok("str", "".join(buf)))
            continue
        if c == "{":
            toks.append(_Tok("lbrace"))
            i += 1
            continue
        if c == "}":
            toks.append(_Tok("rbrace"))
            i += 1
            continue
        if c == ";":
            toks.append(_Tok("semi"))
            i += 1
            continue
        if c == ",":
            toks.append(_Tok("comma"))
            i += 1
            continue
        # bare word — run until whitespace or a structural char
        start = i
        while i < n and text[i] not in ' \t\r\n{};,"#':
            i += 1
        toks.append(_Tok("word", text[start:i]))
    return toks


# ── statement tree ───────────────────────────────────────────────────


@dataclass
class _Stmt:
    parts: list[_Tok]  # the head tokens (before { or ;)
    children: list[_Stmt] | None = field(default=None)

    @property
    def keyword(self) -> str:
        return self.parts[0].value.lower() if self.parts and self.parts[0].kind == "word" else ""


# Deeper than any hand-written or generated file nests; the walker recurses
# once per level, so a file of bare "{" must not reach Python's limit.
_MAX_DEPTH = 32


def _parse_block(toks: list[_Tok], problems: list[str] | None = None) -> list[_Stmt]:
    """The statement tree. Iterative, and bounded in depth."""
    problems = [] if problems is None else problems
    root: list[_Stmt] = []
    stack: list[list[_Stmt]] = [root]
    cur: list[_Tok] = []
    for t in toks:
        if t.kind == "semi":
            if cur:
                stack[-1].append(_Stmt(parts=cur))
                cur = []
        elif t.kind == "lbrace":
            if len(stack) > _MAX_DEPTH:
                raise IscImportError(
                    f"Declarations are nested more than {_MAX_DEPTH} deep; is this a dhcpd.conf?"
                )
            children: list[_Stmt] = []
            stack[-1].append(_Stmt(parts=cur, children=children))
            stack.append(children)
            cur = []
        elif t.kind == "rbrace":
            if cur:
                stack[-1].append(_Stmt(parts=cur))
                cur = []
            # A stray "}" at the top is skipped, so what follows is still read.
            if len(stack) > 1:
                stack.pop()
            else:
                problems.append(
                    "The file has a '}' that closes nothing: check what is declared around it."
                )
        else:
            cur.append(t)
    if cur:
        stack[-1].append(_Stmt(parts=cur))
    if len(stack) > 1:
        problems.append(
            f"The file ends with {len(stack) - 1} block(s) not closed: it may be cut off, and "
            "what stands after a missing '}' is read as part of the block before it."
        )
    return root


# ── value helpers ────────────────────────────────────────────────────


def _value_tokens(parts: list[_Tok], start: int) -> Any:
    """Collect the value of an ``option name <value>`` style statement
    from token index ``start`` to the end, splitting on commas into a
    list. Single value collapses to a scalar."""
    groups: list[str] = []
    cur: list[str] = []
    for t in parts[start:]:
        if t.kind == "comma":
            if cur:
                groups.append(" ".join(cur))
                cur = []
            continue
        cur.append(t.value)
    if cur:
        groups.append(" ".join(cur))
    if not groups:
        return ""
    return coerce_option_value(groups)


# ── the lexical scopes ───────────────────────────────────────────────
#
# dhcpd.conf(5): a statement applies to everything declared inside the block
# it stands in, and the most specific statement wins. Every block becomes a
# ``_Frame``; what a subnet, pool or host is given is the merge of its chain.


@dataclass(eq=False)
class _Frame:
    """One block: the file, a shared-network, group, subnet, pool or host."""

    label: str
    parent: _Frame | None = None
    options: dict[str, Any] = field(default_factory=dict)
    lease: int | None = None
    min_lease: int | None = None
    max_lease: int | None = None
    # ``next-server`` / ``server-name`` as written: nothing stores them.
    boot: dict[str, str] = field(default_factory=dict)
    # allow (True) / deny, when the block says either.
    unknown_clients: tuple[bool, str] | None = None
    booting: bool | None = None
    # A pool's permit list: (allow?, the words after it).
    permits: list[tuple[bool, list[str]]] = field(default_factory=list)
    # Statements no reader takes, as (what to say) strings.
    left: list[str] = field(default_factory=list)

    def chain(self) -> list[_Frame]:
        """This block and every one around it, outermost first."""
        frame: _Frame | None = self
        out: list[_Frame] = []
        while frame is not None:
            out.append(frame)
            frame = frame.parent
        return out[::-1]


# What the clients notice for a statement nothing can hold.
_CONSEQUENCES: dict[str, str] = {
    "authoritative": "SpatiumDDI does not have this switch, so a client asking for an address "
    "of another network is not told to give it up and can take longer to get one here",
    "not": "SpatiumDDI does not have this switch",
    "next-server": "clients are not told this boot server; set it with a PXE profile (issue #51)",
    "server-name": "clients are not told the boot server's name",
    "include": "the file it names is not read: any host, rule or option in it is missing",
    "failover": "set HA up on the SpatiumDDI server group",
    "if": "conditional settings are not applied: every client gets the same settings",
    "elsif": "conditional settings are not applied",
    "else": "conditional settings are not applied",
    "switch": "conditional settings are not applied: every client gets the same settings",
    "on": "event statements are not run",
    "set": "variables are not set",
    "host-identifier": "only a DUID given as 'option dhcp6.client-id' is read",
}


def _text(st: _Stmt, limit: int = 80) -> str:
    """A statement as written, for a preview line."""
    text = ""
    for t in st.parts:
        if t.kind == "comma":
            text += ","
            continue
        value = f'"{t.value}"' if t.kind == "str" else t.value
        text = f"{text} {value}" if text else value
        if len(text) > limit:
            return text[:limit] + "..."
    return text


def _left_line(st: _Stmt) -> str:
    keyword = st.keyword or "(unreadable)"
    shown = f"{keyword} block" if st.children is not None else _text(st)
    if keyword in ("if", "elsif", "else", "switch", "on"):
        # Say what the block held, so a rule inside it is not lost unnamed.
        inside = sorted({c.keyword for c in st.children or [] if c.keyword})
        shown = _text(st) + (f" {{ {capped(inside)} }}" if inside else "")
    why = _CONSEQUENCES.get(keyword)
    return f"'{shown}' is not imported" + (f": {why}" if why else "")


def _words(st: _Stmt) -> list[str]:
    return [t.value.lower() for t in st.parts if t.kind == "word"]


def _values(st: _Stmt, start: int) -> list[str]:
    """The comma-separated values from token ``start`` on."""
    value = _value_tokens(st.parts, start)
    return value if isinstance(value, list) else [str(value)] if value != "" else []


_OFF = frozenset({"off", "false"})


def _read_statement(frame: _Frame, st: _Stmt) -> None:
    """Take one statement of a block that declares nothing."""
    kw = st.keyword
    words = _words(st)
    value = st.parts[1].value if len(st.parts) >= 2 else ""
    if kw == "option" and len(st.parts) >= 2 and st.children is None:
        if "code" in words[2:] or (len(words) > 1 and words[1] == "space"):
            frame.left.append(
                f"'{_text(st)}' is not imported: options of your own are not defined here"
            )
        else:
            frame.options[value] = _value_tokens(st.parts, 2)
    elif kw == "default-lease-time" and value:
        frame.lease = _lease_seconds(value, frame.lease)
    elif kw == "max-lease-time" and value:
        frame.max_lease = _lease_seconds(value, frame.max_lease)
    elif kw == "min-lease-time" and value:
        frame.min_lease = _lease_seconds(value, frame.min_lease)
    elif kw == "filename" and value:
        # The option of the same name, so the innermost of the two wins.
        frame.options["bootfile-name"] = _value_tokens(st.parts, 1)
    elif kw in ("next-server", "server-name") and value:
        frame.boot[kw] = value
    elif kw in ("allow", "deny", "ignore") and words[1:] == ["unknown-clients"]:
        frame.unknown_clients = (kw == "allow", _text(st))
    elif kw == "boot-unknown-clients" and value:
        frame.unknown_clients = (value.lower() not in _OFF, _text(st))
    elif kw in ("allow", "deny", "ignore") and words[1:] == ["booting"]:
        frame.booting = kw == "allow"
    elif kw:
        frame.left.append(_left_line(st))


# ── scope / pool walkers ─────────────────────────────────────────────


def _lease_seconds(value: str, fallback: int | None) -> int | None:
    # ``infinite`` is a lease without end, not a statement to skip (#6674);
    # the commit's lease-time check says what it is stored as.
    if value.lower() == "infinite":
        return -1
    try:
        return int(value)
    except (TypeError, ValueError):
        return fallback


def _innermost(chain: list[_Frame], name: str) -> Any:
    for frame in reversed(chain):
        value = getattr(frame, name)
        if value is not None:
            return value
    return None


def _options_for(chain: list[_Frame], family: str) -> dict[str, Any]:
    """The options of ``chain`` (outermost first) as a scope of ``family``
    stores them. ``dhcp6.`` options are DHCPv6's own and win over the
    plain-named ones there; a DHCPv4 client is never sent them."""
    merged: dict[str, Any] = {}
    for frame in chain:
        merged.update(frame.options)
    out: dict[str, Any] = {}
    for name, value in merged.items():
        if not name.startswith("dhcp6."):
            out[isc_option_to_canonical(name)] = value
    if family == "ipv6":
        for name, value in merged.items():
            if name.startswith("dhcp6."):
                out[isc_option_to_canonical(name)] = value
    return out


def _range_addresses(st: _Stmt) -> list[str]:
    return [
        p.value
        for p in st.parts[1:]
        if p.kind == "word"
        and p.value.lower() not in ("dynamic-bootp", "dynamic", "static", "temporary")
    ]


def _no_address_warning(st: _Stmt) -> str:
    # A range with no address in it is dropped; say so rather than leave
    # the operator to find the missing pool after the commit (#3097).
    text = " ".join(t.value for t in st.parts)
    return f"Range {text!r} not imported: no address in it."


def _range_to_pool(st: _Stmt) -> ImportedPool | None:
    # range [dynamic-bootp|dynamic|static] <start> [<end>];
    # range6 <start> <end>; | range6 <prefix/len> [temporary];
    ips = _range_addresses(st)
    if not ips:
        return None
    start_ip = ips[0]
    end_ip = ips[1] if len(ips) > 1 else ips[0]
    if len(ips) == 1 and "/" in start_ip:
        try:
            net = ipaddress.ip_network(start_ip, strict=False)
        except ValueError:
            pass  # left as is; the subnet check names it in a warning
        else:
            start_ip, end_ip = str(net[0]), str(net[-1])
    # dhcpd takes a range written high-to-low as the same range (#3037).
    try:
        if ipaddress.ip_address(start_ip) > ipaddress.ip_address(end_ip):
            start_ip, end_ip = end_ip, start_ip
    except (ValueError, TypeError):
        pass  # not addresses, or mixed families; the subnet check names it
    return ImportedPool(start_ip=start_ip, end_ip=end_ip, pool_type="dynamic")


# A prefix6 range that needs more blocks than this is named instead.
_MAX_PD_BLOCKS = 16


def _prefix6_pools(st: _Stmt) -> list[ImportedPool] | None:
    """``prefix6 <low> <high> /<bits>;`` as delegated-prefix pools: the
    aligned prefixes that cover exactly the delegable range. None when it
    cannot be said that way."""
    words = [p.value for p in st.parts[1:] if p.kind == "word"]
    if len(words) == 3:
        low_text, high_text, bits_text = words
    elif len(words) == 2 and "/" in words[1]:
        low_text = words[0]
        high_text, _, bits_text = words[1].partition("/")
    else:
        return None
    try:
        bits = int(bits_text.lstrip("/"))
        if not 0 < bits <= 128:
            return None
        low = ipaddress.IPv6Network(f"{low_text}/{bits}").network_address
        high = ipaddress.IPv6Network(f"{high_text}/{bits}").broadcast_address
        blocks: list[ipaddress.IPv6Network] = []
        for block in ipaddress.summarize_address_range(low, high):
            blocks.append(block)
            if len(blocks) > _MAX_PD_BLOCKS:
                return None
    except (ValueError, TypeError):
        return None
    return [
        ImportedPool(
            start_ip=str(b.network_address),
            end_ip=str(b.network_address),
            pool_type="pd",
            pd_prefix=str(b),
            delegated_length=bits,
        )
        for b in blocks
    ]


@dataclass
class _Access:
    """Who a pool serves, as far as a pool can say it."""

    class_restriction: str | None = None
    # Why the pool is left out (nobody may have it, or it cannot be said).
    refused: str | None = None
    notes: list[str] = field(default_factory=list)


def _permit_text(allow: bool, words: list[str], name: str | None) -> str:
    verb = "allow" if allow else "deny"
    if name is not None:
        return f'{verb} members of "{name}"'
    return f"{verb} {' '.join(words)}"


def _access(pool: _Frame | None, unknown_denied: str | None) -> _Access:
    """The pool's permit list and the subnet's ``deny unknown-clients`` as one
    class restriction. Never serves a client dhcpd would have refused: what
    cannot be said leaves the pool out."""
    out = _Access()
    allow: list[str] = []  # "known" | "unknown" | "all"
    classes: list[str] = []
    need: set[str] = set()  # KNOWN / UNKNOWN
    listed = False
    for allowed, words in pool.permits if pool else []:
        text = " ".join(words)
        name = None
        if words[:2] == ["members", "of"] and len(words) > 2:
            name = words[2]
        shown = _permit_text(allowed, words, name)
        if allowed:
            listed = True
            if text in ("known-clients", "known clients"):
                allow.append("known")
            elif text in ("unknown-clients", "unknown clients"):
                allow.append("unknown")
            elif text == "all clients":
                allow.append("all")
            elif name is not None:
                classes.append(name)
            else:
                # bootp / authenticated clients, a date: Kea has none of them.
                out.notes.append(f"'{shown}' cannot be stored")
        elif text in ("unknown-clients", "unknown clients"):
            need.add("KNOWN")
        elif text in ("known-clients", "known clients"):
            need.add("UNKNOWN")
        elif text == "dynamic bootp clients":
            out.notes.append(f"'{shown}' needs nothing here: SpatiumDDI's Kea answers no BOOTP")
        elif text == "authenticated clients":
            out.notes.append(f"'{shown}' is not imported: dhcpd authenticates no client")
        else:
            out.refused = f"'{shown}' cannot be stored, and without it they would be served"
    if unknown_denied:
        need.add("KNOWN")
    if out.refused:
        return out
    if listed and not ("all" in allow or {"known", "unknown"} <= set(allow)):
        choices = (["KNOWN"] if "known" in allow else []) + classes
        if "unknown" in allow:
            choices.append("UNKNOWN")
        if not choices:
            out.refused = f"{capped(out.notes, 3)}, and it allows no other client"
            return out
        out.class_restriction = choices[0]
        if len(choices) > 1:
            out.notes.append(
                f"a pool holds one class: it is limited to {choices[0]!r}, and "
                f"{capped([repr(c) for c in choices[1:]])} get no address from it"
            )
    if need:
        required = "KNOWN" if "KNOWN" in need else "UNKNOWN"
        held = out.class_restriction
        if len(need) > 1 or (held == "UNKNOWN" and required == "KNOWN"):
            out.refused = "its rules together allow no client"
        elif held is not None and held != required:
            # A pool holds one class. Either half alone would serve clients
            # the file refuses.
            who = "known" if required == "KNOWN" else "unknown"
            out.refused = f"it cannot be limited to {held!r} and to {who} clients both"
        else:
            out.class_restriction = required
    name = out.class_restriction
    if name is not None and name not in ("KNOWN", "UNKNOWN"):
        if len(name) > 255 or reserved_name_reason(name):
            out.refused = f"the name of its class {name[:80]!r} means something else to Kea"
    return out


@dataclass
class _Range:
    """One ``range`` / ``prefix6`` and where it is written."""

    stmt: _Stmt
    frame: _Frame
    # The ``pool`` block around it, if any.
    pool: _Frame | None
    subnet: _Subnet | None
    shared: _Shared | None


@dataclass(eq=False)
class _Shared:
    name: str
    subnets: list[_Subnet] = field(default_factory=list)
    members: set[_Subnet] = field(default_factory=set)


@dataclass(eq=False)
class _Subnet:
    stmt: _Stmt
    frame: _Frame
    cidr: str
    scope: ImportedScope | None = None
    # Lines for the scope's notes, in order, each once.
    notes: dict[str, None] = field(default_factory=dict)
    # Pools limited to KNOWN / UNKNOWN, named once the hosts are placed.
    known_pools: list[str] = field(default_factory=list)
    unknown_pools: list[str] = field(default_factory=list)


@dataclass
class _Host:
    stmt: _Stmt
    frame: _Frame
    name: str
    subnet: _Subnet | None


@dataclass
class _File:
    """Everything the file declares, with where it stands."""

    top: _Frame = field(default_factory=lambda: _Frame("at the top of the file"))
    frames: list[_Frame] = field(default_factory=list)
    subnets: list[_Subnet] = field(default_factory=list)
    ranges: list[_Range] = field(default_factory=list)
    hosts: list[_Host] = field(default_factory=list)
    shared: list[_Shared] = field(default_factory=list)
    classes: list[tuple[ImportedClientClass, list[str]]] = field(default_factory=list)
    unsupported: set[str] = field(default_factory=set)
    warnings: list[str] = field(default_factory=list)


def _subnet_cidr(st: _Stmt) -> str | None:
    """Resolve the CIDR for a ``subnet <ip> netmask <mask>`` or
    ``subnet6 <cidr>`` declaration."""
    kw = st.keyword
    words = [p.value for p in st.parts if p.kind == "word"]
    try:
        if kw == "subnet6" and len(words) >= 2:
            return str(ipaddress.ip_network(words[1], strict=False))
        if kw == "subnet" and len(words) >= 4 and words[2].lower() == "netmask":
            return str(ipaddress.ip_network(f"{words[1]}/{words[3]}", strict=False))
    except ValueError:
        return None
    return None


def _block_name(st: _Stmt) -> str:
    return st.parts[1].value[:80] if len(st.parts) >= 2 else ""


def _walk(
    found: _File,
    body: list[_Stmt],
    frame: _Frame,
    *,
    subnet: _Subnet | None,
    shared: _Shared | None,
    pool: _Frame | None,
) -> None:
    """Sort one block's statements: declarations are collected with where
    they stand, the rest is read into the block's frame."""

    def child(label: str) -> _Frame:
        new = _Frame(label, parent=frame)
        found.frames.append(new)
        return new

    for st in body:
        kw = st.keyword
        nested = st.children
        if kw in ("subnet", "subnet6") and nested is not None:
            cidr = _subnet_cidr(st)
            if cidr is None:
                found.warnings.append("Skipped a subnet declaration with an unparseable CIDR.")
                continue
            new = _Subnet(stmt=st, frame=child(f"subnet {cidr}"), cidr=cidr)
            found.subnets.append(new)
            if shared is not None:
                shared.subnets.append(new)
                shared.members.add(new)
            _walk(found, nested, new.frame, subnet=new, shared=shared, pool=None)
        elif kw == "shared-network" and nested is not None:
            net = _Shared(_block_name(st))
            found.shared.append(net)
            _walk(
                found,
                nested,
                child(f"shared-network {net.name}".rstrip()),
                subnet=subnet,
                shared=net,
                pool=pool,
            )
        elif kw == "group" and nested is not None:
            _walk(found, nested, child("in a group"), subnet=subnet, shared=shared, pool=pool)
        elif kw in ("pool", "pool6") and nested is not None:
            new_pool = child("in a pool")
            _walk(found, nested, new_pool, subnet=subnet, shared=shared, pool=new_pool)
        elif kw in ("range", "range6", "prefix6") and nested is None:
            found.ranges.append(_Range(st, frame, pool, subnet, shared))
        elif kw == "host" and nested is not None:
            name = _block_name(st)
            new_host = child(f"host {name}")
            for sub in nested:
                _read_host_statement(new_host, sub)
            found.hosts.append(_Host(st, new_host, name, subnet))
        elif kw == "class" and nested is not None:
            found.classes.append(_build_class(st))
        elif kw == "subclass":
            found.unsupported.add(
                "ISC 'subclass' membership rules are not imported (manual review)."
            )
        elif pool is not None and kw in ("allow", "deny", "ignore") and _is_permit(st):
            frame.permits.append((kw == "allow", _permit_words(st)))
        else:
            if kw in _UNSUPPORTED_KEYWORDS:
                found.unsupported.add(_UNSUPPORTED_KEYWORDS[kw])
                if frame.parent is None:
                    continue
            _read_statement(frame, st)


# The words after allow / deny in a pool that name clients (dhcpd.conf(5),
# "ALLOW AND DENY WITHIN POOL DECLARATIONS"). Anything else there is a
# server setting.
_PERMIT_HEADS = frozenset(
    {
        "known-clients",
        "unknown-clients",
        "known",
        "unknown",
        "members",
        "all",
        "dynamic",
        "authenticated",
        "unauthenticated",
        "after",
    }
)


def _is_permit(st: _Stmt) -> bool:
    return len(st.parts) >= 2 and st.parts[1].value.lower() in _PERMIT_HEADS


def _permit_words(st: _Stmt) -> list[str]:
    words = [t.value.lower() for t in st.parts[1:]]
    if words[:2] == ["members", "of"] and len(st.parts) > 3:
        words[2] = st.parts[3].value  # a class name keeps its case
    return words


# ── reservations ─────────────────────────────────────────────────────


def _read_host_statement(frame: _Frame, st: _Stmt) -> None:
    """A host's own statements; its identifiers are read by ``_parse_host``."""
    if st.keyword in ("hardware", "fixed-address", "fixed-address6", "host-identifier"):
        return
    if st.keyword in _UNSUPPORTED_KEYWORDS or st.children is not None:
        frame.left.append(_left_line(st))
        return
    _read_statement(frame, st)


def _octets(value: str) -> str:
    """Colon-hex with every octet two digits wide (``0:1:a`` is ``00:01:0a``)."""
    if ":" not in value:
        return value
    return ":".join(p.zfill(2) for p in value.split(":"))


@dataclass
class _Identity:
    mac: str | None = None
    duid: str | None = None
    client_id: str | None = None
    # What the file identifies the client by, when nothing here can.
    unusable: str | None = None
    addresses: list[str] = field(default_factory=list)


def _parse_host(st: _Stmt) -> _Identity:
    """Who a ``host`` block is about and the addresses it fixes."""
    out = _Identity()
    for sub in st.children or []:
        kw = sub.keyword
        words = _words(sub)
        if kw == "hardware" and len(sub.parts) >= 3:
            out.mac = normalise_mac(sub.parts[2].value)
            if out.mac is None:
                out.unusable = f"'{_text(sub)}' is not a MAC address"
        elif kw in ("fixed-address", "fixed-address6"):
            out.addresses.extend(_values(sub, 1))
        elif kw == "option" and len(sub.parts) >= 3 and words[1:2] == ["dhcp-client-identifier"]:
            out.client_id = str(_value_tokens(sub.parts, 2))[:255]
        elif kw == "host-identifier" and words[1:3] == ["option", "dhcp6.client-id"]:
            try:
                out.duid = canonical_duid(_octets(str(_value_tokens(sub.parts, 3))))
            except ValueError:
                out.unusable = f"'{_text(sub)}' is not a DUID"
        elif kw == "host-identifier":
            out.unusable = f"'{_text(sub)}' is not imported"
    if out.mac is None and out.client_id:
        # ``1:<mac>`` is the identifier an Ethernet client makes of its MAC.
        parts = out.client_id.split(":")
        if len(parts) == 7 and parts[0] in ("1", "01"):
            out.mac = normalise_mac(out.client_id)
    return out


class _Networks:
    """The imported subnets, found by address in one step per prefix length."""

    def __init__(self, subnets: list[_Subnet]) -> None:
        self._by_length: dict[tuple[int, int], dict[int, _Subnet]] = {}
        for subnet in subnets:
            net = ipaddress.ip_network(subnet.cidr)
            key = (net.version, net.prefixlen)
            self._by_length.setdefault(key, {}).setdefault(int(net.network_address), subnet)
        self._keys = sorted(self._by_length, key=lambda k: -k[1])

    def find(self, address: str) -> _Subnet | None:
        try:
            addr = ipaddress.ip_address(address)
        except ValueError:
            return None
        for version, length in self._keys:
            if version != addr.version:
                continue
            host_bits = addr.max_prefixlen - length
            found = self._by_length[(version, length)].get(int(addr) >> host_bits << host_bits)
            if found is not None:
                return found
        return None


class _Lines:
    """Preview lines said for many subjects: one line per reason, the subjects
    named up to a limit."""

    def __init__(self) -> None:
        self._lines: dict[str, dict[str, None]] = {}

    def add(self, reason: str, subject: str) -> None:
        self._lines.setdefault(reason, {})[subject] = None

    def render(self) -> list[str]:
        return [
            f"{reason} ({capped(list(subjects), _MAX_SUBJECTS)})."
            for reason, subjects in self._lines.items()
        ]


_MAX_SUBJECTS = 50


@dataclass
class _HostResults:
    top: _Lines = field(default_factory=_Lines)
    by_subnet: dict[_Subnet, _Lines] = field(default_factory=dict)
    mac_blocks: dict[str, ImportedMACBlock] = field(default_factory=dict)
    # Hosts dhcpd counts as known that get no reservation.
    unreserved: list[str] = field(default_factory=list)
    unattached: list[str] = field(default_factory=list)

    def lines(self, subnet: _Subnet | None) -> _Lines:
        if subnet is None:
            return self.top
        return self.by_subnet.setdefault(subnet, _Lines())


def _place_host(host: _Host, nets: _Networks, out: _HostResults) -> None:
    identity = _parse_host(host.stmt)
    chain = host.frame.chain()
    said = out.lines(host.subnet)
    label = host.name or "(unnamed)"

    # Where its addresses are: one reservation, in the subnet it is declared
    # in if one of them is there.
    placed = [(net, a) for a in identity.addresses if (net := nets.find(a)) is not None]
    placed.sort(key=lambda item: item[0] is not host.subnet)
    target, address = placed[0] if placed else (None, "")
    if target is None and host.subnet is not None and identity.addresses:
        # Kept with the subnet it is written in, whose check names it (#3335).
        target, address = host.subnet, identity.addresses[0]

    # Settings only this host has: its block and the groups around it that
    # are not around the subnet as well (those are already on the scope).
    around = target.frame.chain() if target else host.subnet.frame.chain() if host.subnet else []
    own = [f for f in chain if f not in around and f.parent is not None]

    if _innermost(chain, "booting") is False:
        if identity.mac:
            out.mac_blocks.setdefault(
                identity.mac,
                ImportedMACBlock(
                    mac_address=identity.mac,
                    description=f"Imported from dhcpd.conf: deny booting (host {label})",
                ),
            )
            said.add(
                "'deny booting': the MAC address is added to the server group's MAC blocklist, "
                "so no scope of the group answers it",
                f"{label} {identity.mac}",
            )
        else:
            said.add(
                "'deny booting' cannot be imported for a host without a MAC address: the new "
                "server answers it",
                label,
            )

    for frame in own:
        for line in frame.left:
            said.add(f"Host setting: {line}", label)
        for name, value in frame.boot.items():
            said.add(
                f"Host setting: '{name} {value}' is not imported: {_CONSEQUENCES[name]}", label
            )
    if any(_innermost(own, n) is not None for n in ("lease", "min_lease", "max_lease")):
        said.add(
            "A host's lease times are not imported: a reservation has none, the client gets "
            "the scope's",
            label,
        )

    family = "ipv6" if target is not None and ":" in target.cidr else "ipv4"
    options = _options_for(own, family)
    hostname = str(options.pop("host-name", "") or host.name)
    if not identity.addresses:
        if identity.mac in out.mac_blocks:
            return
        out.unreserved.append(label)
        own_settings = f" (not sent to it: {capped(sorted(options))})" if options else ""
        said.add(
            "Host not imported, it has no fixed address and a reservation needs one: it gets "
            "an address of a pool, if a pool serves it",
            f"{label}{own_settings}",
        )
        return
    if target is None:
        out.unattached.append(f"{label} {capped(identity.addresses, 3)}")
        out.unreserved.append(label)
        return

    is_v6 = family == "ipv6"
    duid = identity.duid if is_v6 else None
    if duid is None and identity.mac is None:
        out.unreserved.append(label)
        if identity.unusable:
            why = identity.unusable
        elif identity.client_id:
            why = f"it is known by its client identifier {identity.client_id!r} only"
        else:
            why = "it has no hardware address"
        need = "a DUID or a MAC address" if is_v6 else "a MAC address"
        out.lines(target).add(
            f"Host not imported, a reservation needs {need}: {why}. The new server gives the "
            "client another address and keeps this one for nobody",
            f"{label} {address}",
        )
        return

    for other in identity.addresses:
        if other != address:
            out.lines(target).add(
                "Further address(es) of a host not imported: the client gets an address of a "
                "pool on those networks. A MAC address has one reservation in a server group",
                f"{label} {other}",
            )
    target.scope.reservations.append(  # type: ignore[union-attr]
        ImportedReservation(
            ip_address=address,
            mac_address=identity.mac,
            hostname=hostname,
            client_id=identity.client_id,
            options=options,
            duid=duid,
        )
    )


# ── classes ──────────────────────────────────────────────────────────


def _build_class(st: _Stmt) -> tuple[ImportedClientClass, list[str]]:
    """The class for manual review, and what of its body decides what its
    members get."""
    name = ""
    str_toks = [p.value for p in st.parts if p.kind == "str"]
    if str_toks:
        name = str_toks[0]
    elif len(st.parts) >= 2:
        name = st.parts[1].value
    match_expr = ""
    body: list[str] = []
    for sub in st.children or []:
        if sub.keyword in ("match", "spawn"):
            match_expr = match_expr or " ".join(p.value for p in sub.parts)
        elif sub.keyword:
            body.append(_text(sub) if sub.children is None else f"{sub.keyword} block")
    name = name or "unnamed-class"
    reserved = reserved_name_reason(name)
    return (
        ImportedClientClass(
            name=name,
            match_expression=match_expr,
            description="Imported from ISC dhcpd.conf — review the match expression before "
            "enabling.",
            supported=False,
            warning=(
                f"Not imported: {reserved}."
                if reserved
                else "ISC classifier DSL doesn't map to SpatiumDDI's client-class model; "
                "left for manual review."
            ),
        ),
        body,
    )


# ── putting it together ──────────────────────────────────────────────

# dhcpd.conf(5): the lease time of a file that sets no default-lease-time.
_DHCPD_DEFAULT_LEASE = 43200


def _build_scope(subnet: _Subnet, unstated: list[str]) -> ImportedScope:
    chain = subnet.frame.chain()
    family = "ipv6" if subnet.stmt.keyword == "subnet6" else "ipv4"
    lease = _innermost(chain, "lease")
    if not lease:
        lease = _DHCPD_DEFAULT_LEASE
        unstated.append(subnet.cidr)
    booting = _innermost(chain, "booting")
    if booting is False:
        subnet.notes[
            "'deny booting' refuses every client here: a new scope is imported disabled "
            "(an overwritten one keeps its state). Enable it only if these clients should "
            "be answered."
        ] = None
    return ImportedScope(
        subnet_cidr=subnet.cidr,
        address_family=family,
        lease_time=lease,
        min_lease_time=_innermost(chain, "min_lease"),
        max_lease_time=_innermost(chain, "max_lease"),
        is_active=booting is not False,
        options=_options_for(chain, family),
    )


def _add_range(found: _File, item: _Range, nets: _Networks) -> list[ImportedPool]:
    """Put one ``range`` / ``prefix6`` on the scope that holds it; what was put."""
    subnet = item.subnet
    addresses = _range_addresses(item.stmt)
    if subnet is None:
        # A shared network keeps pools beside its subnets; each range belongs
        # to the member that holds it.
        first = addresses[0].split("/")[0] if addresses else ""
        if item.stmt.keyword != "prefix6" and item.shared is not None:
            holder = nets.find(first)
            subnet = holder if holder in item.shared.members else None
        if subnet is None:
            where = (
                f"no subnet of shared-network {item.shared.name} contains it"
                if item.shared is not None
                else "it stands outside every subnet and shared network"
            )
            found.warnings.append(f"'{_text(item.stmt)}' not imported: {where}.")
            return []
    scope = subnet.scope
    assert scope is not None
    chain = subnet.frame.chain()

    if item.stmt.keyword == "prefix6":
        pools = _prefix6_pools(item.stmt)
        if pools is None:
            subnet.notes[
                f"'{_text(item.stmt)}' not imported: add the prefix delegation pool by hand."
            ] = None
            return []
    else:
        pool = _range_to_pool(item.stmt)
        if pool is None:
            subnet.notes[_no_address_warning(item.stmt)] = None
            return []
        problem = pool_problem(pool.start_ip, pool.end_ip, subnet.cidr)
        if problem is not None:
            subnet.notes[f"Range {pool.start_ip} {pool.end_ip} not imported: {problem}."] = None
            return []
        pools = [pool]
    name = pools[0].pd_prefix or f"{pools[0].start_ip} - {pools[0].end_ip}"

    # Settings of the pool: its block and what stands between it and the
    # subnet's own chain.
    own = [f for f in item.frame.chain() if f not in chain and f.parent is not None]
    if _innermost(own, "booting") is False:
        subnet.notes[f"Pool {name} not imported: 'deny booting' refuses its clients."] = None
        return []
    # A pool's own word (``boot-unknown-clients``), or that of a group around
    # it, is more specific than the subnet's.
    denied = _innermost(chain + own, "unknown_clients")
    unknown_denied = denied[1] if denied is not None and not denied[0] else None
    access = _access(item.pool, unknown_denied)
    if access.refused:
        subnet.notes[
            f"Pool {name} not imported: {access.refused}. No client gets an address from it."
        ] = None
        return []
    for note in access.notes:
        subnet.notes[f"Pool {name}: {note}."] = None
    if item.stmt.keyword != "prefix6" and "temporary" in _words(item.stmt):
        # A single address names the prefix that temporary addresses come from
        # (dhcpd.conf(5)), and Kea refuses its whole configuration for two
        # address pools that overlap.
        why = None
        if len(_range_addresses(item.stmt)) == 1 and "/" not in _range_addresses(item.stmt)[0]:
            why = "it names no range of addresses"
        elif any(overlaps_a_pool(p.start_ip, p.end_ip, scope.pools) for p in pools):
            why = "it overlaps another pool of the subnet"
        if why:
            subnet.notes[f"Temporary pool {name} not imported: {why}."] = None
            return []
    restriction = access.class_restriction
    if restriction == "KNOWN":
        subnet.known_pools.append(name)
    elif restriction == "UNKNOWN":
        subnet.unknown_pools.append(name)
    elif restriction is not None:
        subnet.notes[
            f"Pool {name} is limited to the class {restriction!r}, whose rule is not imported: "
            "no client gets an address from it unless the server group has a class of that "
            "name. Create it, or take the restriction off the pool, before you retire dhcpd."
        ] = None
    if unknown_denied:
        where = (
            f"pool {name} is"
            if _innermost(own, "unknown_clients") is not None
            else "the pools of this subnet are"
        )
        subnet.notes[
            f"'{unknown_denied}' has no setting of its own: {where} limited to Kea's class "
            "KNOWN. Limit any pool you add the same way."
        ] = None

    if item.stmt.keyword != "prefix6":
        words = _words(item.stmt)
        if "temporary" in words:
            subnet.notes[
                f"Pool {name}: 'temporary' cannot be stored, so ordinary clients are given "
                "addresses from it. Delete the pool if they should not be."
            ] = None
        if "dynamic-bootp" in words:
            subnet.notes[f"Pool {name}: SpatiumDDI's Kea answers no BOOTP client."] = None

    options = _options_for(own, scope.address_family)
    for frame in own:
        for line in frame.left:
            subnet.notes[f"Pool {name}: {line}."] = None
        for key, value in frame.boot.items():
            subnet.notes[f"Pool {name}: '{key} {value}' is not imported: {_CONSEQUENCES[key]}."] = (
                None
            )
    if any(_innermost(own, n) is not None for n in ("lease", "min_lease", "max_lease")):
        subnet.notes[
            f"Pool {name}: its lease times are not imported (a pool has none); its clients get "
            "the scope's."
        ] = None
    for imported in pools:
        imported.class_restriction = restriction
        imported.options = dict(options)
        scope.pools.append(imported)
    return pools


def _known_notes(subnet: _Subnet, unreserved: list[str], elsewhere: bool) -> None:
    """What KNOWN / UNKNOWN mean once the file's hosts are reservations."""
    if subnet.known_pools:
        text = (
            f"Pool(s) {capped(subnet.known_pools)} serve known clients only. Here a client is "
            "known when this scope has a reservation for it, and it then gets the reserved "
            "address, so no other client is given an address from them."
        )
        if unreserved:
            text += (
                f" {len(unreserved)} host(s) of the file get no reservation "
                f"({capped(unreserved)}): dhcpd counted them as known, the new server does not."
            )
        subnet.notes[text] = None
    if subnet.unknown_pools and (unreserved or elsewhere):
        who = []
        if unreserved:
            who.append(
                f"the {len(unreserved)} host(s) without a reservation ({capped(unreserved)})"
            )
        if elsewhere:
            who.append("a host reserved in another scope")
        subnet.notes[
            f"Pool(s) {capped(subnet.unknown_pools)} serve unknown clients only. Here only a "
            "reservation in this scope makes a client known, so these can now use them: "
            f"{'; '.join(who)}."
        ] = None


def _frame_notes(found: _File) -> None:
    """Name what the blocks say that nothing reads, once per statement: on the
    scope when it stands in a subnet, else on the whole preview."""
    by_frame = {s.frame: s for s in found.subnets}
    top: dict[str, dict[str, None]] = {}
    # Pools and hosts name their own, with the pool or host.
    for frame in [found.top, *found.frames]:
        if frame.label == "in a pool" or frame.label.startswith("host "):
            continue
        lines = list(frame.left)
        lines.extend(
            f"'{name} {value}' is not imported: {_CONSEQUENCES[name]}"
            for name, value in frame.boot.items()
        )
        if not lines:
            continue
        subnet = next((by_frame[f] for f in reversed(frame.chain()) if f in by_frame), None)
        for line in lines:
            if subnet is not None:
                subnet.notes[f"{line}."] = None
            else:
                top.setdefault(line, {})[frame.label] = None
    found.warnings.extend(f"{line} ({capped(list(places))})." for line, places in top.items())


# ── top-level walk ───────────────────────────────────────────────────


def parse_isc_config(data: bytes) -> ImportPreview:
    if len(data) > MAX_CONFIG_BYTES:
        raise IscImportError(f"Upload exceeds {MAX_CONFIG_BYTES // (1024 * 1024)} MB limit")
    if not data:
        raise IscImportError("Empty upload")
    # No column or JSON value takes a NUL.
    text = data.replace(b"\x00", b"").decode("utf-8", errors="replace")

    found = _File()
    _walk(
        found,
        _parse_block(_tokenize(text, found.warnings), found.warnings),
        found.top,
        subnet=None,
        shared=None,
        pool=None,
    )

    # Subnets the file gives no lease time, named in one warning.
    unstated: list[str] = []
    for subnet in found.subnets:
        subnet.scope = _build_scope(subnet, unstated)
    scopes = [s.scope for s in found.subnets if s.scope is not None]
    nets = _Networks(found.subnets)
    # Temporary ranges are placed last, so one that overlaps an ordinary range
    # gives way; the pools then stand in the order of the file.
    position: dict[int, int] = {}
    ranges = sorted(enumerate(found.ranges), key=lambda r: "temporary" in _words(r[1].stmt))
    for index, item in ranges:
        for added in _add_range(found, item, nets):
            position[id(added)] = index
    for scope in scopes:
        scope.pools.sort(key=lambda p: position[id(p)])

    hosts = _HostResults()
    for host in found.hosts:
        _place_host(host, nets, hosts)
    reserved_scopes = sum(1 for s in scopes if s.reservations)
    for subnet in found.subnets:
        assert subnet.scope is not None
        elsewhere = reserved_scopes - bool(subnet.scope.reservations) > 0
        _known_notes(subnet, hosts.unreserved, elsewhere)

    _frame_notes(found)
    for subnet, lines in hosts.by_subnet.items():
        subnet.notes.update(dict.fromkeys(lines.render()))
    for subnet in found.subnets:
        assert subnet.scope is not None
        subnet.scope.parse_warnings = bounded_lines(list(subnet.notes))

    warnings = found.warnings + hosts.top.render()
    if hosts.unattached:
        warnings.append(
            f"{len(hosts.unattached)} global host reservation(s) couldn't be matched to an "
            "imported subnet (no containing subnet, or a non-IP fixed-address) — skipped: "
            f"{capped(hosts.unattached, _MAX_SUBJECTS)}."
        )
    for net in found.shared:
        warnings.append(
            "'shared-network' grouping flattened — member subnets imported individually."
        )
        if len(net.subnets) > 1:
            warnings.append(
                f"shared-network {net.name}: dhcpd gave the addresses of "
                f"{capped([s.cidr for s in net.subnets])} to any client on that wire. Each "
                "scope now serves only the clients its relay or server interface puts in its "
                "subnet."
            )
    if unstated:
        warnings.append(
            default_lease_warning("default-lease-time", unstated, _DHCPD_DEFAULT_LEASE, "dhcpd's")
        )

    client_classes: dict[str, ImportedClientClass] = {}
    for cc, body in found.classes:
        client_classes.setdefault(cc.name, cc)
        if body:
            warnings.append(
                f"class {cc.name!r}: {capped(body)} not imported. Its members are treated as "
                "every other client."
            )

    if not scopes and not client_classes:
        raise IscImportError("No subnet declarations found — is this an ISC dhcpd.conf?")

    af_hist: dict[str, int] = {}
    for s in scopes:
        af_hist[s.address_family] = af_hist.get(s.address_family, 0) + 1

    return ImportPreview(
        source="isc_dhcp",
        scopes=scopes,
        client_classes=list(client_classes.values()),
        conflicts=[],
        warnings=bounded_lines(sorted(set(warnings))),
        unsupported=sorted(found.unsupported),
        total_pools=sum(len(s.pools) for s in scopes),
        total_reservations=sum(len(s.reservations) for s in scopes),
        address_family_histogram=af_hist,
        mac_blocks=list(hosts.mac_blocks.values()),
    )
