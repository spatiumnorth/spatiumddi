"""Record values the ``DnsServer`` cmdlets cannot carry as one typed parameter.

The Windows driver's WinRM path writes A / AAAA / CNAME / PTR / MX / SRV / NS
through their own cmdlet switches. The types here need their value encoded on
this side, and their current value read back before anything is removed:

* **TXT** — ``-DescriptiveText`` is ONE string of at most 254 bytes, and it
  treats a backslash as an escape. A longer or explicitly split value needs
  ``dnscmd /RecordAdd``, which takes one argument per string. The cmdlets also
  *read* only the first string, and piping such a record to
  ``Remove-DnsServerResourceRecord`` does nothing, so TXT is removed by name
  and type (#6166).
* **NAPTR** — no cmdlet switch; written with ``dnscmd``, read back as
  Windows' own data blob. Piping it to ``Remove-…`` also does nothing.
* **CAA / SSHFP / TLSA** — written as raw rdata with ``-Type N -RecordData``
  (#6167).

All of this was checked against Windows Server 2025.
"""

from __future__ import annotations

from typing import Any

import dns.name
import dns.rdata
import dns.rdataclass
import dns.rdatatype
from app.drivers._winrm import ps_single_quote
from app.drivers.dns._txt import txt_strings, txt_value
from app.drivers.dns.base import RecordData
from dns.rdtypes.IN.NAPTR import NAPTR

#: Types written by literal statements built here.
ENCODED_TYPES = frozenset({"TXT", "NAPTR", "CAA", "SSHFP", "TLSA"})

# Added as raw rdata, and found again by their numeric type.
_RAW_CODES = {"CAA": 257, "SSHFP": 44, "TLSA": 52}

#: The longest TXT string Windows accepts (RFC 1035 allows 255).
MAX_TXT_STRING = 254

#: PowerShell function ``D``: run ``dnscmd.exe`` with exactly this command
#: line. PowerShell 5.1 does not quote arguments to a native program
#: faithfully, so the line is composed here and handed to the process whole.
PS_DNSCMD = (
    "function D($a){$s=New-Object Diagnostics.ProcessStartInfo 'dnscmd.exe',$a;"
    "$s.UseShellExecute=$false;$s.RedirectStandardOutput=$true;"
    "$p=[Diagnostics.Process]::Start($s);$o=$p.StandardOutput.ReadToEnd();$p.WaitForExit();"
    'if($p.ExitCode){throw "dnscmd failed: $($o.Trim())"}}'
)


def _chunks(data: bytes, limit: int) -> list[bytes]:
    """``data`` cut into pieces of at most ``limit`` bytes, between characters."""
    out: list[bytes] = []
    pos = 0
    while pos < len(data):
        end = min(pos + limit, len(data))
        while end < len(data) and end > pos + 1 and (data[end] & 0xC0) == 0x80:
            end -= 1
        out.append(data[pos:end])
        pos = end
    return out or [b""]


def windows_txt_strings(value: str) -> list[str]:
    """The character-strings to publish for a stored TXT ``value``.

    A value that is plain text (or split every 255 bytes, which says nothing
    more) is split every 254. Any other explicit split is kept as written, and
    refused if one of its strings is longer than Windows holds.
    """
    strings = txt_strings(value)
    joined = b"".join(strings)
    if _chunks(joined, 255) == strings:
        strings = _chunks(joined, MAX_TXT_STRING)
    elif any(len(s) > MAX_TXT_STRING for s in strings):
        raise ValueError(
            f"Windows DNS holds at most {MAX_TXT_STRING} bytes in one TXT string; "
            "split this value into shorter strings."
        )
    try:
        return [s.decode("utf-8") for s in strings]
    except UnicodeDecodeError as exc:
        raise ValueError("Windows DNS TXT values must be UTF-8 text.") from exc


def txt_from_windows(strings: list[str]) -> str:
    """The stored value for the strings Windows answers with: the inverse of
    :func:`windows_txt_strings`, so a long plain value reads back as itself."""
    raw = [s.encode("utf-8") for s in strings]
    joined = b"".join(raw)
    if len(raw) > 1 and _chunks(joined, MAX_TXT_STRING) == raw:
        raw = _chunks(joined, 255)
    return txt_value(raw)


def naptr_from_windows(data: bytes) -> str:
    """Presentation form of a NAPTR ``RecordData.Data`` blob.

    Not wire format: order and preference are little-endian, and the
    replacement is its dotted text behind a length byte.
    """
    order = int.from_bytes(data[0:2], "little")
    preference = int.from_bytes(data[2:4], "little")
    fields: list[bytes] = []
    pos = 4
    for _ in range(4):
        length = data[pos] if pos < len(data) else 0
        fields.append(data[pos + 1 : pos + 1 + length])
        pos += 1 + length
    flags, service, regexp, replacement = fields
    rdata = NAPTR(
        dns.rdataclass.IN,
        dns.rdatatype.NAPTR,
        order,
        preference,
        flags,
        service,
        regexp,
        dns.name.from_text(replacement.decode("utf-8", "replace") or "."),
    )
    return rdata.to_text()


def _wire(rtype: str, value: str) -> bytes:
    rdata = dns.rdata.from_text(dns.rdataclass.IN, dns.rdatatype.from_text(rtype), value)
    return rdata.to_wire() or b""


def _cmdline_arg(text: str) -> str:
    """One argument of a Windows command line (the C runtime's quoting)."""
    out = ['"']
    backslashes = 0
    for ch in text:
        if ch == "\\":
            backslashes += 1
            continue
        if ch == '"':
            out.append("\\" * (backslashes * 2 + 1) + '"')
        else:
            out.append("\\" * backslashes + ch)
        backslashes = 0
    out.append("\\" * (backslashes * 2) + '"')
    return "".join(out)


def _naptr_args(value: str, zone: str) -> list[str]:
    parsed: Any = dns.rdata.from_text(
        dns.rdataclass.IN,
        dns.rdatatype.NAPTR,
        value,
        origin=dns.name.from_text(zone),
        relativize=False,
    )
    # A dot-less replacement holding a dot is read as absolute, like every
    # other target on Windows over WinRM (``targets_are_relative``).
    target = value.split()[-1]
    replacement = (
        target + "." if "." in target and not target.endswith(".") else parsed.replacement.to_text()
    )
    return [
        str(parsed.order),
        str(parsed.preference),
        _cmdline_arg(parsed.flags.decode("utf-8")),
        _cmdline_arg(parsed.service.decode("utf-8")),
        _cmdline_arg(parsed.regexp.decode("utf-8")),
        _cmdline_arg(replacement),
    ]


def add_statement(zone: str, name: str, record: RecordData, ttl: int) -> str:
    """The PowerShell statement that adds ONE value. Raises ``ValueError``
    for a value Windows cannot hold, before anything has been removed."""
    rtype = record.record_type.upper()
    z, n = ps_single_quote(zone), ps_single_quote(name)
    span = f"-TimeToLive ([TimeSpan]::FromSeconds({ttl})) -ErrorAction Stop"
    if rtype in _RAW_CODES:
        return (
            f"Add-DnsServerResourceRecord -ZoneName {z} -Name {n} -Type {_RAW_CODES[rtype]} "
            f"-RecordData '{_wire(rtype, record.value).hex().upper()}' {span}"
        )
    if rtype == "TXT":
        strings = windows_txt_strings(record.value)
        if len(strings) == 1:
            text = ps_single_quote(strings[0].replace("\\", "\\\\"))
            return (
                f"Add-DnsServerResourceRecord -ZoneName {z} -Name {n} -Txt "
                f"-DescriptiveText {text} {span}"
            )
        args = [_cmdline_arg(s.replace("\\", "\\\\")) for s in strings]
    elif rtype == "NAPTR":
        args = _naptr_args(record.value, zone)
    else:
        raise ValueError(f"windows_dns: no encoded form for {rtype!r}")
    line = " ".join(
        [".", "/RecordAdd", _cmdline_arg(zone), _cmdline_arg(name), str(ttl), rtype, *args]
    )
    return f"D {ps_single_quote(line)}"


def remove_statement(zone: str, name: str, rtype: str) -> str:
    """Remove every value at ``(name, type)``; nothing to remove is fine."""
    z, n = ps_single_quote(zone), ps_single_quote(name)
    # -Node: without it the names below come back too, and would be removed (#6211).
    get = f"Get-DnsServerResourceRecord -ZoneName {z} -Name {n} -Node"
    remove = f"Remove-DnsServerResourceRecord -ZoneName {z} -Force -ErrorAction Stop"
    if rtype in _RAW_CODES:
        # ``-RRType`` has no name for CAA or SSHFP; match the number.
        return (
            f"{get} -ErrorAction SilentlyContinue|Where-Object {{$_.Type -eq "
            f"{_RAW_CODES[rtype]}}}|{remove}"
        )
    return (
        f"if(@({get} -RRType {rtype.title()} -ErrorAction SilentlyContinue))"
        f"{{{remove} -Name {n} -RRType {rtype.title()}}}"
    )


def rrset_block(
    index: int,
    zone: str,
    name: str,
    rtype: str,
    old: list[RecordData],
    new: list[RecordData],
    ttl: int,
) -> str:
    """Replace ``old`` with ``new`` at one ``(name, type)``; if an add is
    refused, put ``old`` back (#6163). Appends its outcome to ``$r``."""
    z = ps_single_quote(zone)
    adds = "\n".join(add_statement(zone, name, r, ttl) for r in new)
    restore = "\n".join(
        add_statement(zone, name, r, r.ttl if r.ttl is not None else ttl) for r in old
    )
    remove = remove_statement(zone, name, rtype)
    if new:
        body = f"""{remove}
try{{
{adds}
}}catch{{$f=$_
try{{
{remove}
{restore}
}}catch{{throw "$($f.Exception.Message) (restoring the previous records also failed: $($_.Exception.Message))"}}
throw $f}}"""
        missing = f"{{throw ('Zone '+{z}+' not found on Windows server.')}}"
    else:
        body = remove
        missing = "{}"
    return f"""$e=[ordered]@{{change_index={index};ok=$false;error=$null}}
try{{
if(Get-DnsServerZone -Name {z} -ErrorAction SilentlyContinue){{
{body}
}}else{missing}
$e.ok=$true
}}catch{{$e.error="$($_.Exception.Message)"}}
$r+=New-Object PSObject -Property $e"""


def apex_ns_block(
    index: int, zone: str, keep: list[str], add: list[str], drop: str | None, ttl: int
) -> str:
    """Apex NS: add what is missing and remove only the named value (#6156).

    Windows' own apex NS records are never read by SpatiumDDI, so the set is
    never replaced, and the last name server is never removed. ``keep`` is
    every value that must survive, ``add`` the ones to add if absent.
    """
    z = ps_single_quote(zone)
    get = (
        f"@(Get-DnsServerResourceRecord -ZoneName {z} -Name '@' -RRType Ns -Node -ErrorAction Stop)"
    )
    lines = [f"$h={get}|ForEach-Object{{\"$($_.RecordData.NameServer)\".TrimEnd('.')}}"]
    for value in add:
        bare = ps_single_quote(value.rstrip("."))
        full = ps_single_quote(value.rstrip(".") + ".")
        lines.append(
            f"if($h -notcontains {bare}){{Add-DnsServerResourceRecord -ZoneName {z} -Name '@' "
            f"-NS -NameServer {full} -TimeToLive ([TimeSpan]::FromSeconds({ttl})) "
            "-ErrorAction Stop}"
        )
    if drop is not None and drop.rstrip(".").lower() not in {v.rstrip(".").lower() for v in keep}:
        bare = ps_single_quote(drop.rstrip("."))
        lines.append(
            f"$a={get}\n$x=@($a|Where-Object{{\"$($_.RecordData.NameServer)\".TrimEnd('.') "
            f"-eq {bare}}})\n"
            f"if($x -and $a.Count -gt $x.Count){{$x|Remove-DnsServerResourceRecord "
            f"-ZoneName {z} -Force -ErrorAction Stop}}"
        )
    body = "\n".join(lines)
    return f"""$e=[ordered]@{{change_index={index};ok=$false;error=$null}}
try{{
{body}
$e.ok=$true
}}catch{{$e.error="$($_.Exception.Message)"}}
$r+=New-Object PSObject -Property $e"""


def blocks_script(blocks: list[str]) -> str:
    """One script running ``blocks`` and printing their outcomes as JSON."""
    body = "\n".join(blocks)
    helper = f"{PS_DNSCMD}\n" if "\nD '" in f"\n{body}" else ""
    return f"$r=@()\n{helper}{body}\n$r|ConvertTo-Json -Compress -Depth 3"
