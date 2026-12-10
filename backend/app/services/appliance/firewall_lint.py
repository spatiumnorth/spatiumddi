"""``firewall_extra`` allowlist-grammar lint (#285 Phase 3d, #5478).

``firewall_extra`` is the operator's free-text nft escape hatch — appended
VERBATIM into the rendered drop-in (``compile_firewall_from_policies`` tail).
The merge sanitises *derived* CIDRs (``_validated_cidrs``), but this block is
unparsed today. This linter is a thin pre-flight that classifies findings two
ways:

* ``error`` — a hard 422 in the write path, for two families of line:
  genuinely dangerous ones (nft-injection / shell metacharacters
  ``; ` $ \\ | &`` outside a quoted comment, and any rule that DROPs or
  REJECTs a port set that includes 22, the mgmt floor, which a rule may never
  remove — #1009's ``ssh_lockdown`` scopes it as a SETTING, which is a
  different surface with its own guards), and ones ``nft`` itself refuses at
  load time (``LintFinding.nft_refuses``): a port outside 1-65535, an address
  or CIDR that does not parse (nft resolves hostnames at load time, so a name
  is refused too), a v4/v6 family mismatch, unbalanced braces or quotes. One
  such line makes the whole drop-in fail ``nft -c``, so none is saved.
* ``warning`` — grammar the linter doesn't love but ``nft -c -f`` (the
  ultimate authority on the host) may still accept: an unscoped rule (no
  ``ip/ip6 saddr``), a missing action, ``dport`` on icmp, an unquoted
  one-word comment, a service name it cannot verify. These are ADVISORY —
  surfaced in the preview UI, never write-blocking.

The line is tokenised with double-quoted strings kept whole, so a
``comment "..."`` value is exactly one string; anything after it is NOT part
of the comment and is refused (``comment "x" ; tcp dport 23 accept`` is two
statements, and the second must not slip past the lint).

§6.3 grammar (informal):
    rule_line    := saddr_clause? proto_clause+ action comment?
    saddr_clause := ("ip" | "ip6") "saddr" "{" cidr ("," cidr)* "}"
    proto_clause := ("tcp"|"udp") "dport" port_spec | ("icmp"|"icmpv6") ...
    action       := "accept" | "drop" | "reject"
    comment      := "comment" QUOTED_STRING

The write path lints ONLY the delta (when ``firewall_extra`` is in the PATCH
body), so a pre-3d value that predates the grammar is never retro-rejected.
``sanitize_firewall_extra`` is the READ-side counterpart: a stored line nft
refuses is left out of the rendered body (see its docstring).
"""

from __future__ import annotations

import ipaddress
from dataclasses import dataclass

# nft-injection / shell metacharacters that have no place in a single
# accept/drop rule line (scanned OUTSIDE the quoted comment value). ';'
# separates nft statements; backtick / '$' are shell; '\' line-continues;
# '|' / '&' are shell. Unbalanced braces/quotes are checked separately.
_FORBIDDEN_CHARS = ";`$\\|&"
_ACTIONS = ("accept", "drop", "reject")
_BLOCKING_ACTIONS = ("drop", "reject")
_MGMT_PORT = 22
# Match operators nft accepts between ``dport`` / ``saddr`` and the value.
_OPERATORS = ("==", "!=", "<", ">", "<=", ">=", "eq", "neq", "lt", "gt", "le", "ge")
_PUNCT = "{},"


@dataclass(frozen=True)
class LintFinding:
    line: int
    severity: str  # "error" | "warning"
    message: str
    # True when ``nft -c`` refuses the line (so a stored copy would fail the
    # whole drop-in). Dangerous-but-loadable lines (metachars, drop-22) are
    # errors without this flag: the read side keeps rendering those.
    nft_refuses: bool = False


def lint_firewall_extra(text: str | None) -> list[LintFinding]:
    """Lint a ``firewall_extra`` block line-by-line. Blank + ``#`` comment
    lines are skipped. Returns all findings (both severities)."""
    findings: list[LintFinding] = []
    for i, raw in enumerate((text or "").splitlines(), start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        _lint_line(i, line, findings)
    return findings


def errors(findings: list[LintFinding]) -> list[LintFinding]:
    return [f for f in findings if f.severity == "error"]


def warnings(findings: list[LintFinding]) -> list[LintFinding]:
    return [f for f in findings if f.severity == "warning"]


def sanitize_firewall_extra(text: str | None) -> tuple[str | None, list[LintFinding]]:
    """Return ``text`` without the lines nft refuses, plus what was dropped.

    A stored line that predates the stricter lint would fail ``nft -c`` on the
    host, and because the drop-in is not applied until it validates, the
    supervisor re-sends it on every heartbeat. Only lines carrying an
    ``nft_refuses`` finding are removed; everything else is returned
    byte-for-byte, so no rule nft would load changes behaviour. The returned
    findings are the ones that caused a drop (empty: ``text`` is unchanged).
    """
    if not text:
        return text, []
    dropped: list[LintFinding] = []
    kept: list[str] = []
    for i, raw in enumerate(text.splitlines(), start=1):
        line = raw.strip()
        if line and not line.startswith("#"):
            found: list[LintFinding] = []
            _lint_line(i, line, found)
            refused = [f for f in found if f.nft_refuses]
            if refused:
                dropped.extend(refused)
                continue
        kept.append(raw)
    if not dropped:
        return text, []
    return "\n".join(kept) + ("\n" if text.endswith("\n") else ""), dropped


# ── line parsing (regex-free) ─────────────────────────────────────────


def _tokenize(line: str) -> tuple[list[tuple[str, bool]], bool]:
    """Split ``line`` into ``(text, quoted)`` tokens.

    A double-quoted string is ONE token (``quoted=True``, quotes kept);
    ``{ } ,`` are their own tokens. Returns ``(tokens, ok)``; ``ok`` is False
    when a quote is left open.
    """
    toks: list[tuple[str, bool]] = []
    cur: list[str] = []

    def flush() -> None:
        if cur:
            toks.append(("".join(cur), False))
            cur.clear()

    i, n = 0, len(line)
    while i < n:
        ch = line[i]
        if ch == '"':
            flush()
            j = line.find('"', i + 1)
            if j < 0:
                return toks, False
            toks.append((line[i : j + 1], True))
            i = j + 1
            continue
        if ch.isspace():
            flush()
        elif ch in _PUNCT:
            flush()
            toks.append((ch, False))
        else:
            cur.append(ch)
        i += 1
    flush()
    return toks, True


def _values_after(toks: list[str], idx: int) -> list[str]:
    """Values of the match keyword at ``toks[idx]``: the comma-separated items
    of a ``{ … }`` group, or the single value (``!=`` etc. skipped). A spaced
    range ``20 - 25`` is re-joined into ``20-25``. Stops at ``}`` / the end
    (an unbalanced group is reported separately)."""
    j = idx + 1
    while j < len(toks) and toks[j] in _OPERATORS:
        j += 1
    if j >= len(toks):
        return []
    if toks[j] != "{":
        single = toks[j]
        if j + 2 < len(toks) and toks[j + 1] == "-":
            single += "-" + toks[j + 2]
        return [single]
    items: list[str] = []
    cur: list[str] = []
    for t in toks[j + 1 :]:
        if t == "}":
            break
        if t == ",":
            if cur:
                items.append("".join(cur))
                cur = []
        elif t != "{":
            cur.append(t)
    if cur:
        items.append("".join(cur))
    return items


def _port_value(text: str) -> int | None:
    if text.isascii() and text.isdigit():
        return int(text)
    # nft also takes hex integers (``0x1f90``).
    if text.isascii() and text[:2].lower() == "0x" and len(text) > 2:
        try:
            return int(text, 16)
        except ValueError:
            return None
    return None


def _check_ports(i: int, toks: list[str], findings: list[LintFinding]) -> list[tuple[int, int]]:
    """Validate every ``dport`` / ``sport`` value; return the ``(lo, hi)``
    ranges of the ``dport`` ones that parsed (``ssh`` counts as 22)."""
    dports: list[tuple[int, int]] = []
    for idx, t in enumerate(toks):
        if t not in ("dport", "sport"):
            continue
        for el in _values_after(toks, idx):
            if el.isascii() and el.isalpha():
                # Service name: nft resolves it via /etc/services at load time.
                if el == "ssh":
                    if t == "dport":
                        dports.append((_MGMT_PORT, _MGMT_PORT))
                else:
                    findings.append(
                        LintFinding(
                            i,
                            "warning",
                            f"service name {el!r} is resolved by nft at load time; "
                            "use a port number",
                        )
                    )
                continue
            lo_s, sep, hi_s = el.partition("-")
            lo = _port_value(lo_s)
            hi = _port_value(hi_s) if sep else lo
            if lo is None or hi is None or not (1 <= lo <= 65535 and 1 <= hi <= 65535):
                why = f"invalid port {el!r} — ports are 1-65535"
            elif lo > hi:
                why = f"invalid port range {el!r} — start is above end"
            else:
                if t == "dport":
                    dports.append((lo, hi))
                continue
            # Port 0 is outside the 1-65535 range we accept but loads in nft,
            # so a stored one is not dropped on the read side.
            findings.append(LintFinding(i, "error", why, lo != 0 or hi is None))
    return dports


def _address_problem(text: str, version: int) -> str | None:
    """None when ``text`` is an address / CIDR / ``a-b`` range of IP
    ``version`` (4 or 6); otherwise why nft refuses it."""
    parts = text.split("-")
    if len(parts) > 2:
        return "not an address"
    for part in parts:
        try:
            net = ipaddress.ip_network(part, strict=False)
        except ValueError:
            return (
                "not a valid address or CIDR (nft resolves hostnames at load time; use an address)"
            )
        if net.version != version:
            return f"a v{net.version} address in an {'ip' if version == 4 else 'ip6'} match"
    return None


def _check_addresses(i: int, toks: list[str], findings: list[LintFinding]) -> None:
    for idx, t in enumerate(toks):
        if t not in ("saddr", "daddr") or idx == 0 or toks[idx - 1] not in ("ip", "ip6"):
            continue
        version = 4 if toks[idx - 1] == "ip" else 6
        for el in _values_after(toks, idx):
            why = _address_problem(el, version)
            if why:
                # A word with a letter in it may be a host name, which nft
                # resolves at load time and loads when the lookup gives one
                # address: refuse it on save, but don't drop a stored one on
                # the read side (``nft_refuses`` stays False). Digits-and-dots
                # (``10.0.0.300``) and anything with a colon are never names.
                literal = ":" in el or all(ch.isdigit() or ch in "./-" for ch in el) and "." in el
                findings.append(
                    LintFinding(i, "error", f"invalid {t} value {el!r} — {why}", literal)
                )


def _lint_line(i: int, line: str, findings: list[LintFinding]) -> None:
    tokens, quotes_ok = _tokenize(line)
    if not quotes_ok:
        findings.append(LintFinding(i, "error", 'unbalanced double quote "', True))
        return

    # Split at the first unquoted ``comment`` keyword; what follows must be
    # exactly one value token, anything more is a further statement.
    ci = next((k for k, (t, q) in enumerate(tokens) if not q and t == "comment"), None)
    body = tokens if ci is None else tokens[:ci]
    after = [] if ci is None else tokens[ci + 1 :]

    # Forbidden chars: every UNQUOTED token (the quoted comment value is free
    # text, so ``comment "web (prod)"`` keeps its parentheses).
    bad = sorted({c for t, q in tokens if not q for c in t if c in _FORBIDDEN_CHARS})
    if bad:
        findings.append(
            LintFinding(
                i,
                "error",
                f"forbidden character(s) {bad} — firewall_extra is appended verbatim "
                "into nft; injection / shell metacharacters are rejected",
            )
        )
        return
    # Brace-balance over unquoted tokens: nft allows literal ``{``/``}``
    # inside a quoted ``comment "…"`` string, which is one quoted token here.
    depth = 0
    for t, q in tokens:
        if not q and t in ("{", "}"):
            depth += 1 if t == "{" else -1
            if depth < 0:
                break
    if depth != 0:
        findings.append(LintFinding(i, "error", "unbalanced braces { }", True))
        return

    if ci is not None:
        if len(after) != 1:
            findings.append(
                LintFinding(
                    i,
                    "error",
                    (
                        "comment needs exactly one value"
                        if not after
                        else "unexpected text after the comment value — a comment is one "
                        'double-quoted string, e.g. comment "web"; put other statements '
                        "on their own line"
                    ),
                    True,
                )
            )
            return
        if not after[0][1]:
            findings.append(
                LintFinding(i, "warning", 'comment value must be double-quoted, e.g. comment "web"')
            )

    toks = [t for t, _ in body]
    # A named set (``@webports``) can never resolve here: every drop-in is
    # included inside ``chain input`` of ``table inet filter``, nft cannot
    # declare a set inside a chain, and nothing renders one. nft then refuses
    # the whole drop-in, so refuse it on save and drop a stored one (#5488).
    named = next((t for t, q in body if not q and t.startswith("@")), None)
    if named is not None:
        findings.append(
            LintFinding(
                i,
                "error",
                f"named set {named!r} cannot be used — these lines go inside the input "
                "chain, where no set can be declared; list the values inline, "
                "e.g. { 80, 443 }",
                True,
            )
        )
        return
    # A concatenation (``ip saddr . tcp dport { 10.0.0.1 . 80 }``) or a map
    # (``tcp dport vmap { 22 : accept }``) puts more than one value in an
    # element; this lint models only plain values, so it leaves those lines to
    # ``nft -c`` rather than refuse something nft loads.
    if ("." in toks) or any(t in ("vmap", "map") for t in toks) or ":" in toks:
        dports: list[tuple[int, int]] = []
    else:
        dports = _check_ports(i, toks, findings)
        _check_addresses(i, toks, findings)

    if any(a in toks for a in _BLOCKING_ACTIONS) and any(
        lo <= _MGMT_PORT <= hi for lo, hi in dports
    ):
        findings.append(
            LintFinding(
                i,
                "error",
                "must not drop or reject port 22 (ssh), alone or inside a range or "
                "set — the management floor is not removable by a rule",
            )
        )

    if not any(a in toks for a in _ACTIONS):
        findings.append(
            LintFinding(
                i,
                "warning",
                "no accept/drop/reject action — the rule only logs or counts, and the "
                "packet goes on to the next rule",
            )
        )

    if not (len(toks) >= 2 and toks[0] in ("ip", "ip6") and "saddr" in toks):
        findings.append(
            LintFinding(
                i,
                "warning",
                "operator rules should scope a source (ip/ip6 saddr { … }); an "
                "unscoped rule belongs in a builtin role policy",
            )
        )

    if "dport" in toks and ("icmp" in toks or "icmpv6" in toks):
        findings.append(LintFinding(i, "warning", "dport has no meaning on icmp/icmpv6"))


__all__ = ["LintFinding", "errors", "lint_firewall_extra", "sanitize_firewall_extra", "warnings"]
