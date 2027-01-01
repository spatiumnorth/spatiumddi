"""Windows DHCP driver (agentless, WinRM + PowerShell).

Covers reads (lease monitoring, scope import) and write-through
(per-object CRUD on scopes, pools, reservations, and scope options).
Drives a Windows DHCP server over
WinRM by invoking the ``DhcpServer`` PowerShell module.

**What's implemented:**

  * Reads — ``get_leases`` (``Get-DhcpServerv4Lease``) and
    ``get_scopes`` (``Get-DhcpServerv4Scope`` + option values +
    exclusions + reservations rolled into one PowerShell call).
  * Server options (#6987) — ``get_server_options``, the options set for the
    whole server, which every scope hands out unless it sets its own. Read by
    the import and by the cutover's parity check only: they are not options of
    a scope, so the sync never stores them and no write sends them back.
  * Failover reads (#1110) — ``get_failover_relationships``
    (``Get-DhcpServerv4Failover``, for the topology poll) and
    ``probe_scopes`` (live presence + relationships, for the
    write-through to plan from).
  * Failover management (#1110 Phase 2) — ``create_`` / ``update_`` /
    ``delete_failover_relationship``, ``add_`` / ``remove_failover_scopes``
    and ``replicate_failover``. Every one of these cmdlets acts on BOTH
    partners from the server it runs on, so the WinRM logon has to be able
    to authenticate onward to the partner — the "second hop". Only the
    ``credssp`` transport can (see ``failover_management_blocker``); the
    others are refused before anything is sent.
  * Writes (per-object, idempotent) — ``apply_scope`` /
    ``remove_scope`` / ``apply_reservation`` /
    ``remove_reservation`` / ``apply_exclusion`` /
    ``remove_exclusion``. Called from the SpatiumDDI scope / pool /
    static API endpoints via ``services.dhcp.windows_writethrough``.
    The scope-dependent ones check that this server holds the scope, in
    the same script as the write, and report ``False`` rather than act
    when it does not: a group's Windows members need not all hold the
    same scopes, and a write that creates one where it was not is how
    two servers come to hand out the same addresses (#1110).

**What's NOT implemented** — the whole-bundle push contract
(``render_config`` / ``apply_config`` / ``reload`` / ``restart``) is
not applicable to Windows DHCP and raises ``NotImplementedError``.
Windows reconfigures cmdlet-by-cmdlet, not by re-reading a config
file. The ``/sync`` endpoint rejects this driver (see
``READ_ONLY_DRIVERS`` in the registry); the ``/sync-leases`` and per-
object CRUD endpoints drive all writes.

Credentials live on ``DHCPServer.credentials_encrypted`` as a
Fernet-encrypted JSON dict:

    {
      "username": "SPATIUM\\dhcpreader",
      "password": "…",
      "winrm_port": 5985,
      "transport": "ntlm",    # ntlm | credssp | basic
      "use_tls": false,
      "verify_tls": false
    }

A service account in the Windows ``DHCP Users`` (read) or ``DHCP
Administrators`` (read+write) group is sufficient for the PowerShell
calls we invoke. Whether ``DHCP Users`` may read failover relationships
is not established; a denied read is reported (``ok`` false) rather than
taken to mean "no relationships".
"""

from __future__ import annotations

import asyncio
import base64
import ipaddress
import json
import re
from collections.abc import Collection, Sequence
from datetime import UTC, datetime
from typing import Any

import structlog

from app.core.crypto import decrypt_dict
from app.core.dns_names import host_of_fqdn
from app.drivers._winrm import (
    MAX_ENCODED_COMMAND,
    PROBE_CONNECT_TIMEOUT_SEC,
    encoded_command_len,
    ps_single_quote,
)
from app.drivers._winrm import (
    run_ps as _winrm_run_ps,
)
from app.drivers.dhcp.base import (
    ConfigBundle,
    DHCPDriver,
    ExclusionItem,
    ExclusionResult,
    MACBlockDef,
    MACSyncError,
    MACSyncResult,
    RemoveReservationItem,
    ReservationItem,
    ReservationResult,
)

logger = structlog.get_logger(__name__)


# PowerShell snippet: enumerate all IPv4 scopes, pull every lease, emit
# one JSON array where each element has the fields we care about.
# ``ConvertTo-Json -Compress -Depth 3`` keeps the payload small and the
# single-object edge case is handled client-side.
_PS_LIST_LEASES = r"""
$ErrorActionPreference = 'Stop'
# #426: enumerate ALL scopes, not just State -eq 'Active'. A
# deactivated-but-existing scope still holds valid leases on the server;
# pre-filtering them out made them disappear from the wire and the
# absence-delete reconcile then purged the DHCPLease rows + their IPAM
# mirrors. get_scopes() also enumerates unfiltered, so the two reads now
# agree. Per-lease liveness is decided by _ACTIVE_STATES below.
$scopes = Get-DhcpServerv4Scope
$all = @()
foreach ($s in $scopes) {
    $leases = Get-DhcpServerv4Lease -ScopeId $s.ScopeId -AllLeases
    foreach ($l in $leases) {
        $all += [PSCustomObject]@{
            ScopeId       = $s.ScopeId.ToString()
            IPAddress     = $l.IPAddress.ToString()
            ClientId      = $l.ClientId
            HostName      = $l.HostName
            AddressState  = $l.AddressState
            LeaseExpiryTime = if ($l.LeaseExpiryTime) { $l.LeaseExpiryTime.ToString('o') } else { $null }
        }
    }
}
$all | ConvertTo-Json -Compress -Depth 3
"""


def _ps_list_scope_leases(scope_id: str) -> str:
    """``_PS_LIST_LEASES`` for one scope (#6193). A scope the server does not
    hold fails the script; it does not read as "no leases"."""
    return f"""$ErrorActionPreference = 'Stop'
$sid = {_ps_literal(scope_id)}
$all = @()
foreach ($l in Get-DhcpServerv4Lease -ScopeId $sid -AllLeases) {{
    $all += [PSCustomObject]@{{
        ScopeId       = $sid
        IPAddress     = $l.IPAddress.ToString()
        ClientId      = $l.ClientId
        HostName      = $l.HostName
        AddressState  = $l.AddressState
        LeaseExpiryTime = if ($l.LeaseExpiryTime) {{ $l.LeaseExpiryTime.ToString('o') }} else {{ $null }}
    }}
}}
$all | ConvertTo-Json -Compress -Depth 3
"""


def _ps_list_scope_holders(scope_id: str) -> str:
    """Who has which address in one scope: its leases and its reservations."""
    return f"""$ErrorActionPreference = 'Stop'
$sid = {_ps_literal(scope_id)}
$all = @()
foreach ($l in @(Get-DhcpServerv4Lease -ScopeId $sid -AllLeases)) {{
    $all += [PSCustomObject]@{{ IPAddress = $l.IPAddress.ToString(); ClientId = $l.ClientId; AddressState = [string]$l.AddressState }}
}}
foreach ($r in @(Get-DhcpServerv4Reservation -ScopeId $sid)) {{
    $all += [PSCustomObject]@{{ IPAddress = $r.IPAddress.ToString(); ClientId = $r.ClientId; AddressState = 'ActiveReservation' }}
}}
$all | ConvertTo-Json -Compress -Depth 3
"""


# Windows AddressState values we treat as "live" leases worth mirroring.
# ``InactiveReservation`` and ``Declined`` intentionally omitted.
_ACTIVE_STATES: frozenset[str] = frozenset(
    {
        "Active",
        "ActiveReservation",
    }
)


# Emits one JSON array, one element per v4 scope, with pools (start/end),
# exclusions, reservations, and option values nested inline. Errors inside
# the loop are swallowed per-scope so one broken scope doesn't poison the
# whole run. Subnet mask is emitted as dotted-quad; the service layer
# converts to CIDR prefix-length via Python's ipaddress module (cleaner
# than doing the bitcount in PowerShell).
# The lease seconds are [long]: an unlimited lease reads as TimeSpan.MaxValue,
# and a failed [int] cast aborts the read of every scope on the server. Kept out
# of the script, which is close to the command-line budget.
_PS_LIST_TOPOLOGY = r"""
$ErrorActionPreference = 'Stop'
$scopes = Get-DhcpServerv4Scope
$result = @()
foreach ($s in $scopes) {
    $options = @{}
    try {
        foreach ($o in (Get-DhcpServerv4OptionValue -ScopeId $s.ScopeId -ErrorAction SilentlyContinue)) {
            $options["" + $o.OptionId] = [PSCustomObject]@{
                name  = $o.Name
                value = @($o.Value)
            }
        }
    } catch { }

    # #620: the *_ok flags tell the reconciler whether an empty list means
    # "this scope genuinely has none" or "the enumeration blew up". Without
    # them an empty array is ambiguous, and the scope reconciler — which
    # absence-deletes what the wire no longer reports — would tear down every
    # exclusion / reservation (and their IPAM mirrors) on a transient failure.
    # ``-ErrorAction Stop`` (NOT SilentlyContinue) on these two: the *_ok flags
    # are only meaningful if every error category reaches the catch, and
    # SilentlyContinue suppresses non-terminating errors before it can. Verified
    # against Windows Server that this does not over-trip — a scope with zero
    # reservations / exclusions returns an empty set WITHOUT throwing, so "empty"
    # stays authoritative and only a genuine enumeration failure clears the flag.
    $exclusions = @()
    $exclusionsOk = $true
    try {
        foreach ($e in (Get-DhcpServerv4ExclusionRange -ScopeId $s.ScopeId -ErrorAction Stop)) {
            $exclusions += [PSCustomObject]@{
                start_ip = $e.StartRange.ToString()
                end_ip   = $e.EndRange.ToString()
            }
        }
    } catch { $exclusionsOk = $false }

    $reservations = @()
    $reservationsOk = $true
    try {
        foreach ($r in (Get-DhcpServerv4Reservation -ScopeId $s.ScopeId -ErrorAction Stop)) {
            $reservations += [PSCustomObject]@{
                ip_address = $r.IPAddress.ToString()
                client_id  = $r.ClientId
                name       = $r.Name
                description= $r.Description
            }
        }
    } catch { $reservationsOk = $false }

    $result += [PSCustomObject]@{
        scope_id               = $s.ScopeId.ToString()
        name                   = $s.Name
        description            = $s.Description
        subnet_mask            = $s.SubnetMask.ToString()
        start_range            = $s.StartRange.ToString()
        end_range              = $s.EndRange.ToString()
        lease_duration_seconds = [long]$s.LeaseDuration.TotalSeconds
        state                  = $s.State.ToString()
        options                = $options
        exclusions             = $exclusions
        exclusions_ok          = $exclusionsOk
        reservations           = $reservations
        reservations_ok        = $reservationsOk
    }
}
$result | ConvertTo-Json -Compress -Depth 5
"""


# The options set for the whole server (#6987): no ``-ScopeId`` reads that
# level. A call of its own, since ``_PS_LIST_TOPOLOGY`` has no room left. ``ok``
# keeps a failed read apart from a server with no options of its own.
_PS_LIST_SERVER_OPTIONS = r"""
$ErrorActionPreference = 'Stop'
$ok = $true; $err = $null; $options = @{}
try {
    foreach ($o in @(Get-DhcpServerv4OptionValue -ErrorAction Stop)) {
        if ($null -eq $o) { continue }
        $options["" + $o.OptionId] = [PSCustomObject]@{ name = $o.Name; value = @($o.Value) }
    }
} catch { $ok = $false; $err = "$($_.Exception.Message)" }
[PSCustomObject]@{ ok = $ok; error = $err; options = $options } | ConvertTo-Json -Compress -Depth 5
"""


# ── Windows failover relationships (#1110) ──────────────────────────────
#
# Enumerates every failover relationship on the server into ``$rels``, with
# its own ``$foOk`` / ``$foErr`` / ``$foCode`` so a failed failover read is
# distinguishable from "this server has no relationships" (the #620 lesson:
# an empty list must not be ambiguous). Shared by ``_PS_LIST_FAILOVER`` (the
# topology poll) and ``_ps_probe_scopes`` (the write-through's live check).
#
# ``SharedSecret`` is deliberately not selected — the secret never crosses
# the wire. ``EnableAuth`` says whether message authentication is on.
#
# ``FullyQualifiedErrorId`` carries the Win32 code as ``WIN32 <n>`` (seen in
# the wild as ``WIN32 5,Get-DhcpServerv4Failover`` for access denied), which is
# how the parser tells "no relationships" apart from a real failure without
# matching a locale-dependent message.
_PS_FAILOVER_SNIPPET = r"""
$foOk = $true; $foErr = $null; $foCode = $null; $rels = @()
try {
    foreach ($f in @(Get-DhcpServerv4Failover -ErrorAction Stop)) {
        if ($null -eq $f) { continue }
        $ids = @()
        foreach ($sid in @($f.ScopeId)) { if ($sid) { $ids += $sid.ToString() } }
        $rels += [PSCustomObject]@{
            name = [string]$f.Name
            partner_server = [string]$f.PartnerServer
            mode = [string]$f.Mode
            server_role = [string]$f.ServerRole
            state = [string]$f.State
            load_balance_percent = $f.LoadBalancePercent
            reserve_percent = $f.ReservePercent
            max_client_lead_time_seconds = if ($null -ne $f.MaxClientLeadTime) { [int]$f.MaxClientLeadTime.TotalSeconds } else { $null }
            state_switch_interval_seconds = if ($null -ne $f.StateSwitchInterval) { [int]$f.StateSwitchInterval.TotalSeconds } else { $null }
            auto_state_transition = $f.AutoStateTransition
            enable_auth = $f.EnableAuth
            scope_ids = $ids
        }
    }
} catch {
    $foOk = $false
    $foErr = "$($_.Exception.Message)"
    if ("$($_.FullyQualifiedErrorId)" -match 'WIN32 (\d+)') { $foCode = [int]$Matches[1] }
}
$fo = [PSCustomObject]@{ ok = $foOk; error = $foErr; error_code = $foCode; relationships = $rels }
"""

_PS_LIST_FAILOVER = (
    "$ErrorActionPreference = 'Stop'\n"
    + _PS_FAILOVER_SNIPPET
    + "\n$fo | ConvertTo-Json -Compress -Depth 6\n"
)

# Win32 codes a failover enumeration can come back with when the server
# simply HAS no relationships: ERROR_NO_MORE_ITEMS (259) and
# ERROR_DHCP_FO_RELATIONSHIP_DOES_NOT_EXIST (20115). Anything else is a real
# failure and leaves ``ok`` false. Misreading a failure as "none" is the safe
# direction anyway — the write-through then refuses to activate a shared scope
# rather than trusting a relationship it could not see — but a wrong "unknown"
# on every install with no relationships would refuse far too much.
_FAILOVER_EMPTY_CODES: frozenset[int] = frozenset({259, 20115})


def _ps_probe_scopes(scope_ids: Sequence[str]) -> str:
    """The write-through's live check: does this server hold these scopes, in
    what state, over which range — plus every failover relationship it has.

    ``Get-DhcpServerv4Scope`` is enumerated under ``-ErrorAction Stop``, never
    queried per id with ``SilentlyContinue``: a failed lookup must fail the
    probe, not read as "this server does not have the scope" — the planner
    would then activate the scope on another member while this one is
    already serving it.
    """
    want = ",".join(_ps_literal(sid) for sid in scope_ids)
    return f"""$ErrorActionPreference = 'Stop'
$want = @({want})
$found = @{{}}
foreach ($s in @(Get-DhcpServerv4Scope)) {{
    if ($null -eq $s) {{ continue }}
    $sid = $s.ScopeId.ToString()
    if ($want -contains $sid) {{ $found[$sid] = $s }}
}}
$scopes = @()
foreach ($sid in $want) {{
    $s = $found[$sid]
    if ($s) {{
        $ex = @()
        foreach ($e in @(Get-DhcpServerv4ExclusionRange -ScopeId $sid)) {{
            if ($e) {{ $ex += [PSCustomObject]@{{ start_ip = $e.StartRange.ToString(); end_ip = $e.EndRange.ToString() }} }}
        }}
        $scopes += [PSCustomObject]@{{ scope_id = $sid; present = $true; state = $s.State.ToString(); start_range = $s.StartRange.ToString(); end_range = $s.EndRange.ToString(); exclusions = $ex }}
    }} else {{
        $scopes += [PSCustomObject]@{{ scope_id = $sid; present = $false; state = $null; start_range = $null; end_range = $null; exclusions = @() }}
    }}
}}
{_PS_FAILOVER_SNIPPET}
[PSCustomObject]@{{ scopes = $scopes; failover = $fo }} | ConvertTo-Json -Compress -Depth 6
"""


# PowerShell line every scope-guarded write prints instead of acting when the
# scope does not exist on the server it was sent to (#1110). A token on stdout,
# not a thrown error: "not here" is a normal answer on a group whose members
# hold different scopes, and ``run_ps`` turns every non-zero exit into the
# same RuntimeError as a genuine failure.
_ABSENT_TOKEN = "SPDDI-SCOPE-ABSENT"

# The two halves of ``apply_scope``'s exclusion change, around the scope write.
# ``$first`` is the state the scope is written with: off while ranges change.
_PS_EXCLUSIONS_CHANGE = r"""$first = $state
$ex = $data.ex
$have = @()
if ($present) { $have = @(Get-DhcpServerv4ExclusionRange -ScopeId $scopeId | ForEach-Object { "$($_.StartRange) $($_.EndRange)" }) }
$want = @($ex.want | Where-Object { $_ })
$drop = @($ex.drop)
if ($ex.exact -or $have -contains $ex.block) { $drop = $have } else { $want = @() }
$del = @($have | Where-Object { $drop -contains $_ -and $want -notcontains $_ })
$add = @($want | Where-Object { $have -notcontains $_ })
if ($del.Count + $add.Count) {
    $first = 'InActive'
    if ($present) { Set-DhcpServerv4Scope -ScopeId $scopeId -State InActive }
}
foreach ($r in $del) {
    $a, $b = $r.Split(' ')
    Remove-DhcpServerv4ExclusionRange -ScopeId $scopeId -StartRange $a -EndRange $b
}"""
_PS_EXCLUSIONS_FINISH = r"""foreach ($r in $add) {
    $a, $b = $r.Split(' ')
    Add-DhcpServerv4ExclusionRange -ScopeId $scopeId -StartRange $a -EndRange $b
}
if ($first -ne $state) { Set-DhcpServerv4Scope -ScopeId $scopeId -State $state }"""

# The existence check those writes share. Enumerated, never
# ``Get-DhcpServerv4Scope -ScopeId`` under ``SilentlyContinue`` — that returns
# $null for a lookup that FAILED as well as for one that found nothing, and
# "failed" would then read as "not here, skip it": a reservation silently
# missing from a failover partner, which is the drift this module exists to
# prevent. Inherits ``$ErrorActionPreference = 'Stop'`` from the script.
_PS_SCOPE_PRESENT = (
    "$present = @(Get-DhcpServerv4Scope | Where-Object "
    "{ $_.ScopeId.ToString() -eq $scopeId }).Count -gt 0"
)


# ── failover management (#1110 Phase 2) ────────────────────────────────
#
# Every ``*-DhcpServerv4Failover*`` write acts on both partners from the one
# server it runs on: ``Add-DhcpServerv4Failover`` creates the relationship on
# the partner and copies the scopes there, ``Remove-DhcpServerv4FailoverScope``
# deletes the partner's copy, ``Invoke-DhcpServerv4FailoverReplication``
# pushes configuration to it. So the WinRM logon on the server we dial has to
# be able to authenticate to the partner. An NTLM (or Basic) logon over WinRM
# is a network logon with no credential to pass on — the classic PowerShell
# "second hop" — and the partner answers access denied. CredSSP delegates the
# credential itself, which is exactly what this needs and why it is the one
# transport allowed. (Kerberos with constrained delegation would also work,
# but this build cannot speak Kerberos at all — see
# ``_winrm.SUPPORTED_TRANSPORTS`` and #1128.)
SECOND_HOP_TRANSPORTS: frozenset[str] = frozenset({"credssp"})


class FailoverManagementUnavailable(ValueError):
    """The server's WinRM transport cannot reach the failover partner."""


def failover_management_blocker(server: Any) -> str | None:
    """Why this server cannot drive a failover change, or None if it can.

    Decided from the stored credentials alone, before anything is sent: a
    transport that cannot make the second hop fails on the partner half of
    the cmdlet, and a half-applied relationship change is worse than a
    refusal.
    """
    blob = getattr(server, "credentials_encrypted", None)
    if not blob:
        return f"{server.name} has no Windows credentials set."
    creds = decrypt_dict(blob)
    transport = str(creds.get("transport") or "ntlm").lower()
    if transport in SECOND_HOP_TRANSPORTS:
        return None
    return (
        f"{server.name} connects over WinRM with the '{transport}' transport. A failover "
        f"change runs on {server.name} and has to authenticate from there to the partner "
        f"server, which a '{transport}' logon cannot do (the PowerShell remoting "
        f"'second hop'). Switch the server's WinRM transport to CredSSP — enable it on "
        f"Windows with Enable-WSManCredSSP -Role Server — or make the change on Windows "
        f"and run Sync."
    )


# One script per management op. Operator values travel as a base64 JSON
# payload bound through ConvertFrom-Json — never interpolated — and the shared
# secret with them. Errors are re-thrown as their MESSAGE only, so the script
# text (which carries the payload) cannot come back in an error record. Kept
# to one cmdlet each: WinRM ships a script as ONE ``powershell
# -EncodedCommand`` line under CMD.EXE's length cap, and a single script
# holding every op plus the relationship read came to over half again that
# cap. The server's relationships are read back in a second, separate call.
_PS_FAILOVER_PRELUDE = (
    "$ErrorActionPreference='Stop'\n"
    "$d=[Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('__PAYLOAD__'))"
    "|ConvertFrom-Json\n"
    "function S($v){if($null -eq $v){$null}else{New-TimeSpan -Seconds ([int]$v)}}\n"
)
_PS_FAILOVER_TUNING = (
    "if($null -ne $d.max_client_lead_time_seconds){$p.MaxClientLeadTime=S $d.max_client_lead_time_seconds}\n"
    "if($null -ne $d.auto_state_transition){$p.AutoStateTransition=[bool]$d.auto_state_transition}\n"
    "if($null -ne $d.state_switch_interval_seconds){$p.StateSwitchInterval=S $d.state_switch_interval_seconds}\n"
    "if($d.shared_secret){$p.SharedSecret=[string]$d.shared_secret}\n"
)
_PS_FAILOVER_OPS: dict[str, str] = {
    "create": (
        "$p=@{Name=$d.name;PartnerServer=$d.partner_server;ScopeId=@($d.scope_ids)}\n"
        "if($d.mode -eq 'HotStandby'){$p.ServerRole=$d.server_role\n"
        "if($null -ne $d.reserve_percent){$p.ReservePercent=[uint32]$d.reserve_percent}}\n"
        "elseif($null -ne $d.load_balance_percent){$p.LoadBalancePercent=[uint32]$d.load_balance_percent}\n"
        + _PS_FAILOVER_TUNING
        # -Force: -Confirm:$false leaves a second prompt, which waits on the
        # WinRM session's stdin until the command is killed (#6175).
        + "Add-DhcpServerv4Failover @p -Force -Confirm:$false|Out-Null"
    ),
    "update": (
        "$p=@{Name=$d.name}\n"
        "if($null -ne $d.mode){$p.Mode=$d.mode}\n"
        "if($null -ne $d.load_balance_percent){$p.LoadBalancePercent=[uint32]$d.load_balance_percent}\n"
        "if($null -ne $d.reserve_percent){$p.ReservePercent=[uint32]$d.reserve_percent}\n"
        + _PS_FAILOVER_TUNING
        + "Set-DhcpServerv4Failover @p -Force -Confirm:$false|Out-Null"
    ),
    "delete": "Remove-DhcpServerv4Failover -Name $d.name -Confirm:$false|Out-Null",
    "add_scopes": (
        "Add-DhcpServerv4FailoverScope -Name $d.name -ScopeId @($d.scope_ids) "
        "-Confirm:$false|Out-Null"
    ),
    "remove_scopes": (
        "Remove-DhcpServerv4FailoverScope -Name $d.name -ScopeId @($d.scope_ids) "
        "-Confirm:$false|Out-Null"
    ),
    "replicate": (
        "if(@($d.scope_ids).Count -gt 0){Invoke-DhcpServerv4FailoverReplication "
        "-ScopeId @($d.scope_ids) -Force -Confirm:$false|Out-Null}\n"
        "else{Invoke-DhcpServerv4FailoverReplication -Name @($d.name) -Force "
        "-Confirm:$false|Out-Null}"
    ),
}

# Scope ids per management call. ``Add-``/``Remove-DhcpServerv4FailoverScope``
# and the replication cmdlet take any subset, so a long list is simply sent in
# several calls; ~45 encoded characters per id keeps a full chunk well under
# the command-line cap alongside the largest op body.
_FAILOVER_SCOPE_CHUNK = 30


def _ps_failover_op(data: dict[str, Any]) -> str:
    payload = base64.b64encode(json.dumps(data).encode("utf-8")).decode("ascii")
    return (
        _PS_FAILOVER_PRELUDE.replace("__PAYLOAD__", payload)
        + "try{\n"
        + _PS_FAILOVER_OPS[data["op"]]
        + '\n}catch{throw "$($_.Exception.Message)"}\n"OK"\n'
    )


# The deny filter list and whether Windows applies it (#6180).
# Starts the description of every Deny entry SpatiumDDI adds. Only an entry
# that still starts with it is ever removed; anything else, including what
# releases before 1.1.2 wrote, is somebody else's and stays (#6180). The one
# exception is ``DHCPServer.deny_legacy_blocks``: see ``sync_mac_blocks``.
MAC_BLOCK_MARKER = "[SpatiumDDI] "
# Windows keeps this many UTF-16 units of a filter's description and silently
# drops the rest.
_FILTER_DESCRIPTION_MAX = 127


def _readable(text: str) -> str:
    """``text`` without U+FFFD, which an earlier version stored for non-ASCII
    characters it could not read (#6168) and which is never written to Windows."""
    return (text or "").replace("\ufffd", "")


def _damaged_fields(name: str, description: str) -> list[str]:
    """The cmdlet parameters whose stored text cannot be written (#6168)."""
    fields = [("Name", name), ("Description", description)]
    return [field for field, text in fields if "\ufffd" in (text or "")]


def lost_letters(stored: str, held: str) -> bool:
    """Whether ``stored`` is ``held`` as 1.1.1 read it on a server whose console
    code page lacks the letters (#7413): the same text, but for a "?" where
    Windows holds a character that is not ASCII."""
    # One "?" for each UTF-16 unit.
    units = "".join(c * (len(c.encode("utf-16-le", "replace")) // 2) for c in held)
    return (
        stored != units
        and len(stored) == len(units)
        and all(s == w or (s == "?" and not w.isascii()) for s, w in zip(stored, units))
    )


def _warn_unreadable(what: str, ref: str, fields: list[str]) -> None:
    logger.warning("windows_dhcp_unreadable_text_not_written", what=what, ref=ref, fields=fields)


def _deny_description(block: MACBlockDef) -> str:
    text = " ".join(_readable(block.description or block.reason or "").split())
    return _as_windows_keeps(MAC_BLOCK_MARKER + text)


def _as_windows_keeps(description: str) -> str:
    units = description.encode("utf-16-le", "replace")[: _FILTER_DESCRIPTION_MAX * 2]
    # A cut through a surrogate pair reads back as U+FFFD.
    return units.decode("utf-16-le", "replace")


# Base64 of UTF-8, so a description outside the console code page reads back as
# written and can be compared.
_PS_READ_DENY_FILTER = """
$ErrorActionPreference = 'Stop'
$entries = @(Get-DhcpServerv4Filter -List Deny |
    ForEach-Object { [PSCustomObject]@{ mac = [string]$_.MacAddress; description = [string]$_.Description } })
$json = [PSCustomObject]@{ enabled = [bool](Get-DhcpServerv4FilterList).Deny; entries = $entries } |
    ConvertTo-Json -Compress -Depth 3
[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($json))
"""


def _decode_filter_read(output: str) -> str:
    try:
        return base64.b64decode((output or "").strip(), validate=True).decode("utf-8")
    except ValueError as exc:
        raise RuntimeError("deny filter read returned no usable output") from exc


def _ps_apply_deny_filter(ops: Sequence[dict[str, str]], enable: bool) -> str:
    """One script applying ``ops`` to the deny filter, then enabling the list.

    ``Remove-DhcpServerv4Filter`` has no ``-List`` parameter. ``adopt``
    rewrites an entry's description with ``Add ... -Force``, which replaces it
    in place, so the address is never unblocked in between. Each op is tried
    on its own and counted only if Windows accepted it. A refused op is not an
    error when the list already holds what it asked for (no entry after a
    remove, the same description after an add): the list is read back rather
    than matching the error text, which Windows localises (#6281). Values
    travel as a base64 JSON payload, never as script text.
    """
    payload = base64.b64encode(json.dumps(list(ops)).encode("utf-8")).decode("ascii")
    turn_on = "Set-DhcpServerv4FilterList -Deny $true" if enable else ""
    return f"""$ErrorActionPreference = 'Stop'
$ops = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String('{payload}')) | ConvertFrom-Json
$added = 0; $removed = 0; $errors = @()
foreach ($o in $ops) {{
    try {{
        if ($o.op -eq 'remove') {{ Remove-DhcpServerv4Filter -MacAddress $o.mac; $removed++ }}
        elseif ($o.op -eq 'adopt') {{ Add-DhcpServerv4Filter -List Deny -MacAddress $o.mac -Description $o.desc -Force }}
        else {{ Add-DhcpServerv4Filter -List Deny -MacAddress $o.mac -Description $o.desc; $added++ }}
    }} catch {{
        $why = "$($_.Exception.Message)"
        $done = $false
        try {{
            $now = @(Get-DhcpServerv4Filter -List Deny | Where-Object {{ $_.MacAddress -eq $o.mac }})
            if ($o.op -eq 'remove') {{ $done = $now.Count -eq 0 }}
            else {{ $done = $now.Count -eq 1 -and [string]$now[0].Description -ceq $o.desc }}
        }} catch {{ }}  # the list cannot be read: report the refusal itself
        if (-not $done) {{ $errors += "$($o.op) $($o.mac): $why" }}
    }}
}}
{turn_on}
[PSCustomObject]@{{ added = $added; removed = $removed; errors = $errors }} | ConvertTo-Json -Compress
"""


def _pack_filter_chunks(ops: list[dict[str, str]], enable: bool) -> list[list[dict[str, str]]]:
    """Split ``ops`` so each script fits the encoded-command budget (#426).

    Always at least one chunk, so enabling the list runs with nothing to add.
    """
    chunks: list[list[dict[str, str]]] = [[]]
    for op in ops:
        trial = chunks[-1] + [op]
        if chunks[-1] and (
            len(trial) > _WINRM_MAX_BATCH_OPS
            or encoded_command_len(_ps_apply_deny_filter(trial, enable)) > MAX_ENCODED_COMMAND
        ):
            chunks.append([op])
        else:
            chunks[-1] = trial
    return chunks


# The last line of a state read: ``$o`` as base64 UTF-8 JSON, so no console
# code page can alter a name that may be written back.
_PS_EMIT = (
    "[Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("
    "(ConvertTo-Json -InputObject $o -Compress -Depth 5)))"
)

# Reservations per restore script; each row carries a name and a description.
_RESTORE_CHUNK = 10


def _ps_data(data: dict[str, Any]) -> str:
    """A line binding ``$d`` to ``data``, so no value is ever script text."""
    payload = base64.b64encode(json.dumps(data).encode("utf-8")).decode("ascii")
    return (
        "$d = [Text.Encoding]::UTF8.GetString([Convert]::FromBase64String("
        f"'{payload}')) | ConvertFrom-Json"
    )


# Hard upper bound on ops per WinRM round-trip in the batch dispatchers.
# This is a sanity cap only — the REAL gate is the encoded-command-line
# budget (CMD.EXE ~8191 chars; see app/drivers/_winrm.py). #426 reworked
# the dispatcher to ship DATA-ONLY payloads (a few short fields per op)
# with ONE shared cmdlet body, then pack each chunk under
# ``MAX_ENCODED_COMMAND`` via ``encoded_command_len``. The previous design
# embedded a full ~600-char PowerShell snippet per op and Invoke-Expression'd
# each, so a fixed count of 30 blew the cmdline cap at 3-4 reservations.
_WINRM_MAX_BATCH_OPS = 100


# Windows option IDs → canonical SpatiumDDI option names (matches
# STANDARD_OPTION_NAMES in drivers/dhcp/base.py and the Kea rendering).
# Unmapped option IDs are kept as ``opt-<id>`` so they survive a round-
# trip without being lost; the UI can still show them as "unknown
# option".
_OPTION_ID_TO_NAME: dict[int, str] = {
    2: "time-offset",
    3: "routers",
    6: "dns-servers",
    15: "domain-name",
    26: "mtu",
    28: "broadcast-address",
    42: "ntp-servers",
    66: "tftp-server-name",
    67: "bootfile-name",
    119: "domain-search",
    150: "tftp-server-address",
}


# Option 51 (lease time) is how Windows STORES a scope's ``-LeaseDuration``
# (#6178): removing it leaves the scope with a lease time of 0, and writing a
# value to it overrides the one just set. The scope's lease time field owns it,
# so it is never imported, written or removed as an option.
_LEASE_TIME_OPTION_ID = 51
# Option 81 holds the scope's DNS dynamic-update settings
# (``Set-DhcpServerv4DnsSetting``). SpatiumDDI has no field for them, so a
# scope save must not remove the option and reset them to the server's default.
_DNS_SETTINGS_OPTION_ID = 81
# Longest lease a scope row can hold. Windows' "Unlimited" reads far above it.
_MAX_LEASE_SECONDS = 2**31 - 1
# Option 51's value for "Unlimited".
_UNLIMITED_LEASE_OPTION_VALUE = 2**32 - 1


class WindowsDHCPReadOnlyDriver(DHCPDriver):
    """WinRM-driven Windows DHCP driver.

    The name is from the first, read-only version: the driver writes scopes,
    reservations, exclusions and MAC deny filters to the server. See the
    module docstring.
    """

    name = "windows_dhcp"
    # #1347 — Windows reads ``opt-NN`` and drops ``code:NN`` (``_options_by_id``).
    raw_option_spelling = "opt"

    # ── reads ──────────────────────────────────────────────────────────

    async def get_leases(self, server: Any) -> list[dict[str, Any]]:
        """Return active leases as neutral dicts.

        Each dict: ``{"ip_address", "mac_address", "hostname", "client_id",
        "state", "expires_at"}`` — same shape the Kea driver produces so
        the upsert service doesn't branch.
        """
        creds = _load_credentials(server)
        raw = await asyncio.to_thread(
            _run_ps, server, creds, _PS_LIST_LEASES, connect_timeout_sec=PROBE_CONNECT_TIMEOUT_SEC
        )
        return _parse_leases(raw)

    async def get_scope_leases(self, server: Any, scope_id: str) -> list[dict[str, Any]]:
        """Active leases of one scope, in the ``get_leases`` shape (#6193)."""
        creds = _load_credentials(server)
        raw = await asyncio.to_thread(
            _run_ps,
            server,
            creds,
            _ps_list_scope_leases(scope_id),
            connect_timeout_sec=PROBE_CONNECT_TIMEOUT_SEC,
        )
        return _parse_leases(raw)

    async def get_scope_holders(self, server: Any, scope_id: str) -> list[dict[str, Any]]:
        """Active leases and all reservations of one scope, in the
        ``get_leases`` shape but without names. One call, whatever else the
        server holds (#7394)."""
        creds = _load_credentials(server)
        raw = await asyncio.to_thread(
            _run_ps,
            server,
            creds,
            _ps_list_scope_holders(scope_id),
            connect_timeout_sec=PROBE_CONNECT_TIMEOUT_SEC,
        )
        return _parse_leases(raw)

    async def get_scopes(self, server: Any) -> list[dict[str, Any]]:
        """Return a read-only snapshot of every IPv4 scope on the server.

        Each scope dict:

            {
              "scope_id":            "192.168.30.0",
              "subnet_cidr":         "192.168.30.0/24",
              "name":                "...",
              "description":         "...",
              "lease_time":          86400,
              "is_active":           True,
              "options":             {"routers": [...], "dns-servers": [...], ...},
              "pools":               [
                  {"start_ip", "end_ip", "pool_type": "dynamic"},
                  {"start_ip", "end_ip", "pool_type": "excluded"},  # from exclusions
              ],
              "statics":             [
                  {"ip_address", "mac_address", "hostname", "client_id", "description"},
              ],
              "pools_ok":            True,   # exclusion enumeration succeeded
              "statics_ok":          True,   # reservation enumeration succeeded
            }

        All writes are external — the service layer upserts these into
        ``DHCPScope`` / ``DHCPPool`` / ``DHCPStaticAssignment`` only for
        scopes whose CIDR matches an existing IPAM ``Subnet``. No auto-
        subnet creation.

        ``pools_ok`` / ``statics_ok`` exist because the reconciler treats the
        wire as ground truth and deletes what it stops reporting: an empty
        ``statics`` list has to be readable as "this scope has no reservations"
        and NOT as "``Get-DhcpServerv4Reservation`` threw" (#620).
        """
        creds = _load_credentials(server)
        raw = await asyncio.to_thread(
            _run_ps, server, creds, _PS_LIST_TOPOLOGY, connect_timeout_sec=PROBE_CONNECT_TIMEOUT_SEC
        )
        return _parse_scopes(raw)

    async def get_server_options(self, server: Any) -> dict[str, Any]:
        """The options set for the whole server, not for one scope (#6987).

        Returns ``{"ok", "error", "options"}``, ``options`` keyed like a
        scope's. A scope's clients get these too, and the scope's own value of
        an option wins. ``ok`` false means the read failed and ``options`` is
        empty because unknown, not because the server has none. Never raises.

        Policies, reservations and vendor or user classes hold options of their
        own, which are not read.
        """
        try:
            creds = _load_credentials(server)
            raw = await asyncio.to_thread(
                _run_ps,
                server,
                creds,
                _PS_LIST_SERVER_OPTIONS,
                connect_timeout_sec=PROBE_CONNECT_TIMEOUT_SEC,
            )
            return _parse_server_options(raw)
        except Exception as exc:  # noqa: BLE001 — reported, never fatal to the caller
            logger.warning(
                "windows_dhcp_server_options_failed",
                server=str(getattr(server, "id", "")),
                error=str(exc),
            )
            return {"ok": False, "error": str(exc), "options": {}}

    async def get_failover_relationships(self, server: Any) -> dict[str, Any]:
        """Every failover relationship on the server (#1110).

        Returns ``{"ok", "error", "relationships"}``. ``ok`` false means the
        enumeration itself failed (typically access denied) and
        ``relationships`` is then empty-because-unknown, NOT empty-because-
        none — the caller must keep what it knew rather than conclude the
        server has no relationships. Each relationship::

            {"name", "partner_server", "mode", "server_role", "state",
             "load_balance_percent", "reserve_percent",
             "max_client_lead_time_seconds", "state_switch_interval_seconds",
             "auto_state_transition", "enable_auth", "scope_ids": [...]}

        A transport failure or an unparseable response raises, like
        ``get_leases``.
        """
        creds = _load_credentials(server)
        raw = await asyncio.to_thread(
            _run_ps, server, creds, _PS_LIST_FAILOVER, connect_timeout_sec=PROBE_CONNECT_TIMEOUT_SEC
        )
        return _parse_failover(raw)

    async def probe_scopes(self, server: Any, scope_ids: Sequence[str]) -> dict[str, Any]:
        """Live presence of ``scope_ids`` on the server, plus its failover
        relationships (#1110) — what the write-through plans from.

        Returns ``{"scopes": {scope_id: {"present", "is_active", "start_ip",
        "end_ip", "exclusions"}}, "failover": <get_failover_relationships
        shape>}``. Every requested id has an entry. Raises on a transport
        failure, a failed scope enumeration, or an unparseable response —
        a probe that cannot say whether a server holds a scope must not be
        read as "it does not".
        """
        if not scope_ids:
            return {"scopes": {}, "failover": {"ok": True, "error": None, "relationships": []}}
        creds = _load_credentials(server)
        raw = await asyncio.to_thread(_run_ps, server, creds, _ps_probe_scopes(scope_ids))
        return _parse_probe(raw, scope_ids)

    # ── failover management (#1110 Phase 2) ────────────────────────────
    #
    # Each runs ON ``server`` and acts on both partners from there (see
    # ``failover_management_blocker``). Each returns this server's failover
    # relationships as they stand afterwards, in the
    # ``get_failover_relationships`` shape, and raises on any failure —
    # including ``FailoverManagementUnavailable`` before anything is sent
    # when the transport cannot make the second hop.

    async def _failover_op(self, server: Any, data: dict[str, Any]) -> dict[str, Any]:
        """Run one management op — in scope chunks where the op allows — then
        read the server's relationships back."""
        blocker = failover_management_blocker(server)
        if blocker is not None:
            raise FailoverManagementUnavailable(blocker)
        creds = _load_credentials(server)
        sids = list(data.get("scope_ids") or [])
        chunks = [
            sids[i : i + _FAILOVER_SCOPE_CHUNK] for i in range(0, len(sids), _FAILOVER_SCOPE_CHUNK)
        ]
        if data["op"] == "create" and len(chunks) > 1:
            # A relationship is created with its first chunk of scopes; the
            # rest join it the same way a later add would.
            await asyncio.to_thread(
                _run_ps, server, creds, _ps_failover_op({**data, "scope_ids": chunks[0]})
            )
            for chunk in chunks[1:]:
                await asyncio.to_thread(
                    _run_ps,
                    server,
                    creds,
                    _ps_failover_op({"op": "add_scopes", "name": data["name"], "scope_ids": chunk}),
                )
        elif data["op"] in ("add_scopes", "remove_scopes", "replicate") and len(chunks) > 1:
            for chunk in chunks:
                await asyncio.to_thread(
                    _run_ps, server, creds, _ps_failover_op({**data, "scope_ids": chunk})
                )
        else:
            await asyncio.to_thread(_run_ps, server, creds, _ps_failover_op(data))
        raw = await asyncio.to_thread(_run_ps, server, creds, _PS_LIST_FAILOVER)
        return _parse_failover(raw)

    async def create_failover_relationship(
        self,
        server: Any,
        *,
        name: str,
        partner_server: str,
        scope_ids: Sequence[str],
        mode: str,
        load_balance_percent: int | None = None,
        server_role: str | None = None,
        reserve_percent: int | None = None,
        max_client_lead_time_seconds: int | None = None,
        auto_state_transition: bool | None = None,
        state_switch_interval_seconds: int | None = None,
        shared_secret: str | None = None,
    ) -> dict[str, Any]:
        """``Add-DhcpServerv4Failover`` on ``server`` with ``partner_server``.

        Windows requires at least one scope, which must exist on ``server``
        and NOT on the partner: the cmdlet creates the relationship on both
        sides and copies each scope to the partner. ``mode`` is
        ``LoadBalance`` or ``HotStandby``; ``server_role`` is THIS server's
        role in hot-standby mode.
        """
        return await self._failover_op(
            server,
            {
                "op": "create",
                "name": name,
                "partner_server": partner_server,
                "scope_ids": list(scope_ids),
                "mode": mode,
                "load_balance_percent": load_balance_percent,
                "server_role": server_role,
                "reserve_percent": reserve_percent,
                "max_client_lead_time_seconds": max_client_lead_time_seconds,
                "auto_state_transition": auto_state_transition,
                "state_switch_interval_seconds": state_switch_interval_seconds,
                "shared_secret": shared_secret or None,
            },
        )

    async def update_failover_relationship(
        self, server: Any, *, name: str, **changes: Any
    ) -> dict[str, Any]:
        """``Set-DhcpServerv4Failover`` — only the keys in ``changes`` are sent.

        Accepts ``mode``, ``load_balance_percent``,
        ``reserve_percent``, ``max_client_lead_time_seconds``,
        ``auto_state_transition``, ``state_switch_interval_seconds`` and
        ``shared_secret``. None means "leave as it is". There is no
        ``server_role``: the cmdlet has no such parameter (#6175).
        """
        allowed = {
            "mode",
            "load_balance_percent",
            "reserve_percent",
            "max_client_lead_time_seconds",
            "auto_state_transition",
            "state_switch_interval_seconds",
            "shared_secret",
        }
        unknown = set(changes) - allowed
        if unknown:
            raise ValueError(f"unsupported failover field(s): {sorted(unknown)}")
        data: dict[str, Any] = {"op": "update", "name": name}
        data.update({k: changes.get(k) for k in allowed})
        return await self._failover_op(server, data)

    async def delete_failover_relationship(self, server: Any, *, name: str) -> dict[str, Any]:
        """``Remove-DhcpServerv4Failover``. Windows deletes the scopes the
        relationship covered from the PARTNER; ``server`` keeps its copies."""
        return await self._failover_op(server, {"op": "delete", "name": name})

    async def add_failover_scopes(
        self, server: Any, *, name: str, scope_ids: Sequence[str]
    ) -> dict[str, Any]:
        """``Add-DhcpServerv4FailoverScope`` — each scope must exist on
        ``server`` and not on the partner; Windows copies it there."""
        return await self._failover_op(
            server, {"op": "add_scopes", "name": name, "scope_ids": list(scope_ids)}
        )

    async def remove_failover_scopes(
        self, server: Any, *, name: str, scope_ids: Sequence[str]
    ) -> dict[str, Any]:
        """``Remove-DhcpServerv4FailoverScope`` — takes the scopes out of the
        relationship and deletes them from the PARTNER; ``server`` keeps them."""
        return await self._failover_op(
            server, {"op": "remove_scopes", "name": name, "scope_ids": list(scope_ids)}
        )

    async def replicate_failover(
        self, server: Any, *, name: str, scope_ids: Sequence[str] = ()
    ) -> dict[str, Any]:
        """``Invoke-DhcpServerv4FailoverReplication`` — copy ``server``'s
        configuration of the scopes (every scope of relationship ``name``
        when ``scope_ids`` is empty) over the partner's."""
        return await self._failover_op(
            server, {"op": "replicate", "name": name, "scope_ids": list(scope_ids)}
        )

    # ── writes (per-object, surgical) ──────────────────────────────────
    #
    # Path B, trimmed. Instead of the full "apply config bundle" contract
    # that Kea satisfies (render_config + apply_config + reload), we
    # implement per-object cmdlets called directly from the SpatiumDDI
    # scope / pool / static API endpoints. Each method is idempotent:
    # upserts where Windows already has the object, creates otherwise.
    #
    # All inputs are escaped via the ``_ps_literal`` / base64 pattern —
    # opaque user values (option values, hostnames, descriptions) are
    # shipped as a base64-encoded JSON blob, never interpolated raw.

    async def apply_scope(
        self,
        server: Any,
        *,
        scope_id: str,
        subnet_mask: str,
        start_range: str,
        end_range: str,
        name: str,
        description: str,
        lease_seconds: int,
        is_active: bool,
        options: dict[str, Any],
        create_if_missing: bool = True,
        typed: Collection[str] = (),
        exclusions: dict[str, Any] | None = None,
    ) -> bool:
        """Create or update a scope on Windows DHCP. Returns whether it applied.

        ``options`` is keyed by our canonical names (``routers``,
        ``dns-servers``, …). We translate back to option IDs here and
        ship the whole desired-option-set; existing options not in the
        desired set are removed so Windows matches our DB exactly.

        ``create_if_missing=False`` (#1110) makes this update-only: a scope
        this server does not have is left absent and the call returns False.
        The write-through passes it for every member of a group with more
        than one Windows server, because on such a group creating the scope
        here is how two servers end up handing out the same addresses — the
        scope already lives on another member, uncoordinated with this one.
        The check sits in the same script as the write, so a plan made from a
        probe a few seconds old still cannot create what it did not intend to.

        ``typed`` names the text fields (``name``, ``description``) the request
        has just set; they are written as they are.

        ``exclusions`` changes the scope's exclusion ranges with the same
        write (#7385, #7386), each range a ``"<start> <end>"`` string. With
        ``exact`` they end up being ``want``. Without it, ``drop`` is removed,
        unless the scope has ``block`` (the whole-range exclusion of a scope
        with no dynamic pool): then all of them are replaced by ``want``.
        While they change the scope is switched off, so that it never hands
        out an address between the two cmdlets.
        """
        id_options = _options_by_id(options)
        payload: dict[str, Any] = {"options": id_options}
        if exclusions is not None:
            payload["ex"] = exclusions
        payload_b64 = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
        change, finish, first = "", "", "$state"
        if exclusions is not None:
            change, finish, first = _PS_EXCLUSIONS_CHANGE, _PS_EXCLUSIONS_FINISH, "$first"
        state = "Active" if is_active else "InActive"
        create = "$true" if create_if_missing else "$false"
        # #6168 — an update leaves Windows' own text alone; a create writes
        # what can be read.
        skip = _damaged_fields(name, description)
        # #7413 — a "?" may be meant, so only what Windows holds can tell. A
        # scope that is not there has nothing to lose.
        unsure = [
            (field, key, text)
            for field, key, text in (
                ("Name", "name", name),
                ("Description", "description", description),
            )
            if "?" in text and field not in skip and key not in typed
        ]
        if unsure:
            held = await self.read_scope_state(server, scope_id)
            skip += [f for f, k, text in unsure if lost_letters(text, str(held.get(k) or ""))]
        if skip:
            _warn_unreadable("scope", scope_id, skip)
        set_name = "" if "Name" in skip else " -Name $name"
        set_desc = "" if "Description" in skip else " -Description $desc"
        # Comments for the script stay out here: it is one command line with a
        # fixed budget, and each character in it is room the options lose.
        # ``-Force`` on the option values: without it Windows queries every DNS
        # server address and refuses one that does not answer (#6173). The prune
        # skips option 51 (the lease time set above) and 81 (the DNS settings).
        script = f"""
$ErrorActionPreference = 'Stop'
$scopeId    = {_ps_literal(scope_id)}
$mask       = {_ps_literal(subnet_mask)}
$startRange = {_ps_literal(start_range)}
$endRange   = {_ps_literal(end_range)}
$name       = {_ps_literal(_readable(name) or scope_id)}
$desc       = {_ps_literal(_readable(description))}
$lease      = New-TimeSpan -Seconds {int(lease_seconds)}
$state      = {_ps_literal(state)}
$payload    = [System.Text.Encoding]::UTF8.GetString([System.Convert]::FromBase64String('{payload_b64}'))
$data       = $payload | ConvertFrom-Json

{_PS_SCOPE_PRESENT}
if (-not $present -and -not {create}) {{
    '{_ABSENT_TOKEN}'
}} else {{
{change}
if ($present) {{
    Set-DhcpServerv4Scope -ScopeId $scopeId{set_name}{set_desc} `
        -LeaseDuration $lease -State {first} `
        -StartRange $startRange -EndRange $endRange
}} else {{
    Add-DhcpServerv4Scope -Name $name -Description $desc `
        -StartRange $startRange -EndRange $endRange `
        -SubnetMask $mask -LeaseDuration $lease -State {first}
}}
{finish}

# Reconcile option values — #426: set-then-prune (NOT wipe-then-set), so a
# failure mid-reconcile under $ErrorActionPreference='Stop' can never leave
# the scope with its options wiped and not re-applied. Apply every desired
# option first (upsert), then remove only the options Windows still has that
# we no longer want.
$desiredIds = @()
if ($data.options) {{
    $data.options.PSObject.Properties | ForEach-Object {{
        $optId = [int]$_.Name
        $desiredIds += $optId
        $value = $_.Value
        if ($value -isnot [array]) {{ $value = @($value) }}
        # Set-DhcpServerv4OptionValue is upsert semantics.
        Set-DhcpServerv4OptionValue -ScopeId $scopeId -OptionId $optId -Value $value -Force
    }}
}}
Get-DhcpServerv4OptionValue -ScopeId $scopeId -ErrorAction SilentlyContinue | ForEach-Object {{
    if (@($desiredIds + {_LEASE_TIME_OPTION_ID}, {_DNS_SETTINGS_OPTION_ID}) -notcontains [int]$_.OptionId) {{
        Remove-DhcpServerv4OptionValue -ScopeId $scopeId -OptionId $_.OptionId -ErrorAction SilentlyContinue
    }}
}}
"OK"
}}
"""
        creds = _load_credentials(server)
        out = await asyncio.to_thread(_run_ps, server, creds, script)
        return _ABSENT_TOKEN not in (out or "")

    async def remove_scope(self, server: Any, scope_id: str) -> bool:
        """Delete a scope on Windows DHCP. ``Remove-DhcpServerv4Scope -Force``.

        Returns False, and does nothing, when the server does not have the
        scope (#1110). Deleting something already gone is the delete having
        happened — it used to throw, so a scope removed on the Windows side
        first could never be deleted in SpatiumDDI afterwards, and on a group
        whose members hold different scopes every delete failed on the
        members that never had it.
        """
        script = f"""
$ErrorActionPreference = 'Stop'
$scopeId = {_ps_literal(scope_id)}
{_PS_SCOPE_PRESENT}
if ($present) {{
    Remove-DhcpServerv4Scope -ScopeId $scopeId -Force
    "OK"
}} else {{
    '{_ABSENT_TOKEN}'
}}
"""
        creds = _load_credentials(server)
        out = await asyncio.to_thread(_run_ps, server, creds, script)
        return _ABSENT_TOKEN not in (out or "")

    async def set_scope_state(self, server: Any, scope_id: str, *, active: bool) -> None:
        """Activate or deactivate an existing scope, changing nothing else.

        ``Set-DhcpServerv4Scope -ScopeId <id> -State Active|InActive``.

        Deliberately narrow rather than routed through ``apply_scope``: that
        method would need the full mask / range / option set re-supplied just to
        flip this one flag, and re-applying a scope we have only ever *read* is
        how an operator's hand-tuned Windows config gets overwritten. The #756
        cutover uses this to take the Windows scope out of service immediately
        before the managed scope starts answering, so the two never serve the
        same subnet at once — and to put it back on a rollback.
        """
        state = "Active" if active else "InActive"
        script = f"""
$ErrorActionPreference = 'Stop'
Set-DhcpServerv4Scope -ScopeId {_ps_literal(scope_id)} -State {_ps_literal(state)}
"OK"
"""
        creds = _load_credentials(server)
        await asyncio.to_thread(_run_ps, server, creds, script)

    async def apply_reservation(
        self,
        server: Any,
        *,
        scope_id: str,
        ip_address: str,
        mac_address: str,
        hostname: str = "",
        description: str = "",
        keep_name: bool = False,
        typed: Collection[str] = (),
    ) -> bool:
        """Upsert a DHCP reservation. Windows keys reservations by ClientId
        (MAC with dashes); if one exists for that MAC we Set-, else Add-.

        Returns False without writing when the server does not hold the
        scope (#1110) — on a group whose Windows members hold different
        scopes, a reservation belongs on the members that serve its scope and
        nowhere else. It used to throw there instead, so every reservation
        edit on such a group failed.
        """
        client_id = mac_address.lower().replace(":", "-")
        skip = _damaged_fields(hostname, description)
        # #7413 — as for a scope. A host name cannot hold a "?".
        if "?" in description and "Description" not in skip and "description" not in typed:
            held = await self.read_reservations(
                server, scope_id=scope_id, mac_addresses=[mac_address]
            )
            if any(
                lost_letters(description, str(row.get("description") or ""))
                for row in held.get("rows", [])
            ):
                skip.append("Description")
        if skip:
            _warn_unreadable("reservation", ip_address, skip)
        if keep_name and "Name" not in skip:
            skip.insert(0, "Name")
        set_name = "" if "Name" in skip else " -Name $name"
        set_desc = "" if "Description" in skip else " -Description $desc"
        # With neither, Set- fails: it asks for at least one of them.
        update = (
            f"Set-DhcpServerv4Reservation -IPAddress $ip{set_name}{set_desc}"
            if set_name or set_desc
            else "# nothing to change"
        )
        # A reservation moved by remove-then-add keeps the text it had.
        keep = "".join(
            f"\n    if ($existing) {{ {var} = [string]$existing.{field} }}"
            for field, var in (("Name", "$name"), ("Description", "$desc"))
            if field in skip
        )
        script = f"""
$ErrorActionPreference = 'Stop'
$scopeId  = {_ps_literal(scope_id)}
$ip       = {_ps_literal(ip_address)}
$clientId = {_ps_literal(client_id)}
$name     = {_ps_literal(_readable(hostname))}
$desc     = {_ps_literal(_readable(description))}

{_PS_SCOPE_PRESENT}
if (-not $present) {{
    '{_ABSENT_TOKEN}'
}} else {{
$existing = Get-DhcpServerv4Reservation -ScopeId $scopeId -ErrorAction SilentlyContinue |
    Where-Object {{ $_.ClientId -eq $clientId }}
# Set- finds the reservation by -IPAddress and takes no -ScopeId (#6183). One
# held at another address is moved, which Set- cannot do.
if ($existing -and [string]$existing.IPAddress -eq $ip) {{
    {update}
}} else {{{keep}
    if ($existing) {{ Remove-DhcpServerv4Reservation -IPAddress $existing.IPAddress }}
    Add-DhcpServerv4Reservation -ScopeId $scopeId -IPAddress $ip `
        -ClientId $clientId -Name $name -Description $desc
}}
"OK"
}}
"""
        creds = _load_credentials(server)
        out = await asyncio.to_thread(_run_ps, server, creds, script)
        return _ABSENT_TOKEN not in (out or "")

    async def remove_reservation(self, server: Any, *, scope_id: str, mac_address: str) -> None:
        """Delete a reservation by MAC (ClientId)."""
        client_id = mac_address.lower().replace(":", "-")
        # Absent is checked for, not swallowed: under SilentlyContinue a
        # stopped service or a refused account read as a removal that happened.
        script = f"""
$ErrorActionPreference = 'Stop'
$scopeId = {_ps_literal(scope_id)}
$clientId = {_ps_literal(client_id)}
{_PS_SCOPE_PRESENT}
if ($present -and @(Get-DhcpServerv4Reservation -ScopeId $scopeId |
        Where-Object {{ $_.ClientId -eq $clientId }}).Count) {{
    Remove-DhcpServerv4Reservation -ScopeId $scopeId -ClientId $clientId
}}
"OK"
"""
        creds = _load_credentials(server)
        await asyncio.to_thread(_run_ps, server, creds, script)

    async def apply_exclusion(
        self, server: Any, *, scope_id: str, start_ip: str, end_ip: str
    ) -> bool:
        """Add an exclusion range, idempotently. Returns whether it applied.

        #426: check-then-act on the (start, end) pair instead of matching
        the English substring 'already' in the error — the real Windows
        overlap message is locale-dependent ("…overlaps with an existing
        exclusion range") and has no 'already', so the old guard re-threw
        on every re-apply on a non-English host.

        Returns False without writing when the server does not hold the
        scope (#1110) — same reasoning as ``apply_reservation``.
        """
        script = f"""
$ErrorActionPreference = 'Stop'
$scopeId = {_ps_literal(scope_id)}
$start   = {_ps_literal(start_ip)}
$end     = {_ps_literal(end_ip)}
{_PS_SCOPE_PRESENT}
if (-not $present) {{
    '{_ABSENT_TOKEN}'
}} else {{
$exists = Get-DhcpServerv4ExclusionRange -ScopeId $scopeId -ErrorAction SilentlyContinue |
    Where-Object {{ [string]$_.StartRange -eq $start -and [string]$_.EndRange -eq $end }}
if (-not $exists) {{
    Add-DhcpServerv4ExclusionRange -ScopeId $scopeId -StartRange $start -EndRange $end
}}
"OK"
}}
"""
        creds = _load_credentials(server)
        out = await asyncio.to_thread(_run_ps, server, creds, script)
        return _ABSENT_TOKEN not in (out or "")

    async def remove_exclusion(
        self, server: Any, *, scope_id: str, start_ip: str, end_ip: str
    ) -> None:
        """Remove an exclusion range by its (start, end) pair."""
        script = f"""
$ErrorActionPreference = 'Stop'
$scopeId = {_ps_literal(scope_id)}
$start = {_ps_literal(start_ip)}
$end = {_ps_literal(end_ip)}
{_PS_SCOPE_PRESENT}
if ($present -and @(Get-DhcpServerv4ExclusionRange -ScopeId $scopeId |
        Where-Object {{ [string]$_.StartRange -eq $start -and [string]$_.EndRange -eq $end }}).Count) {{
    Remove-DhcpServerv4ExclusionRange -ScopeId $scopeId -StartRange $start -EndRange $end
}}
"OK"
"""
        creds = _load_credentials(server)
        await asyncio.to_thread(_run_ps, server, creds, script)

    # ── state read / restore (#6182) ───────────────────────────────────
    #
    # What the write-through reads before a write that can stop partway, or
    # that goes to several servers, so that a failure can be undone. A read
    # raises when the server cannot answer. Every value crosses the wire as
    # base64 UTF-8, so what is restored is what was read.

    async def _read_json(self, server: Any, script: str) -> dict[str, Any]:
        creds = _load_credentials(server)
        out = await asyncio.to_thread(_run_ps, server, creds, script)
        try:
            text = base64.b64decode((out or "").strip(), validate=True).decode("utf-8")
        except ValueError as exc:
            raise RuntimeError("Windows DHCP state read returned no usable output") from exc
        return _load_json_object(text, "state read")

    async def read_scope_state(self, server: Any, scope_id: str) -> dict[str, Any]:
        """The scope's settings and option values as they are now."""
        script = f"""$ErrorActionPreference = 'Stop'
$scopeId = {_ps_literal(scope_id)}
$s = @(Get-DhcpServerv4Scope | Where-Object {{ $_.ScopeId.ToString() -eq $scopeId }})
$o = @{{ present = $s.Count -gt 0 }}
if ($o.present) {{
    $s = $s[0]
    $opts = @{{}}
    foreach ($v in @(Get-DhcpServerv4OptionValue -ScopeId $scopeId)) {{
        if (@({_LEASE_TIME_OPTION_ID}, {_DNS_SETTINGS_OPTION_ID}) -notcontains [int]$v.OptionId) {{
            $opts["$($v.OptionId)"] = @($v.Value | ForEach-Object {{ [string]$_ }})
        }}
    }}
    $o.mask = [string]$s.SubnetMask; $o.start = [string]$s.StartRange; $o.end = [string]$s.EndRange
    $o.name = [string]$s.Name; $o.description = [string]$s.Description
    $o.lease = [long]$s.LeaseDuration.TotalSeconds; $o.state = [string]$s.State
    $o.options = $opts
    $o.exclusions = @(Get-DhcpServerv4ExclusionRange -ScopeId $scopeId | ForEach-Object {{ "$($_.StartRange) $($_.EndRange)" }})
}}
{_PS_EMIT}"""
        state = await self._read_json(server, script)
        if "exclusions" in state:
            state["exclusions"] = sorted(_as_list(state["exclusions"]))
        return state

    async def restore_scope_state(
        self, server: Any, *, scope_id: str, state: dict[str, Any]
    ) -> None:
        """Put the scope back as :meth:`read_scope_state` reported it; a scope
        that did not exist then is removed."""
        if not state.get("present"):
            await self.remove_scope(server, scope_id)
            return
        lease = int(state["lease"])
        # "Unlimited" is past what ``New-TimeSpan -Seconds`` takes: write the
        # scope, then set the lease option to the value Windows stores for it.
        unlimited = lease > _MAX_LEASE_SECONDS
        await self.apply_scope(
            server,
            scope_id=scope_id,
            subnet_mask=state["mask"],
            start_range=state["start"],
            end_range=state["end"],
            name=state["name"],
            description=state["description"],
            lease_seconds=86400 if unlimited else lease,
            is_active=str(state["state"]).lower() == "active",
            options={f"opt-{k}": v for k, v in (state.get("options") or {}).items()},
            create_if_missing=False,
            exclusions=(
                {"exact": True, "want": state["exclusions"]} if "exclusions" in state else None
            ),
        )
        if unlimited:
            creds = _load_credentials(server)
            await asyncio.to_thread(
                _run_ps,
                server,
                creds,
                f"$ErrorActionPreference = 'Stop'\nSet-DhcpServerv4OptionValue "
                f"-ScopeId {_ps_literal(scope_id)} -OptionId {_LEASE_TIME_OPTION_ID} "
                f"-Value {_UNLIMITED_LEASE_OPTION_VALUE} -Force",
            )

    async def read_reservations(
        self, server: Any, *, scope_id: str, mac_addresses: Sequence[str]
    ) -> dict[str, Any]:
        """The reservations these MACs hold in the scope now."""
        ids = sorted({m.lower().replace(":", "-") for m in mac_addresses})
        rows: list[Any] = []
        for i in range(0, len(ids), _WINRM_MAX_BATCH_OPS):
            data = _ps_data({"scope": scope_id, "ids": ids[i : i + _WINRM_MAX_BATCH_OPS]})
            script = f"""$ErrorActionPreference = 'Stop'
{data}
$scopeId = $d.scope
{_PS_SCOPE_PRESENT}
$rows = @()
if ($present) {{
    foreach ($r in @(Get-DhcpServerv4Reservation -ScopeId $scopeId)) {{
        if (@($d.ids) -contains $r.ClientId) {{
            $rows += @{{ ip = [string]$r.IPAddress; client_id = [string]$r.ClientId; name = [string]$r.Name
                description = [string]$r.Description; type = [string]$r.Type }}
        }}
    }}
}}
$o = @{{ rows = @($rows) }}
{_PS_EMIT}"""
            rows += _as_list((await self._read_json(server, script)).get("rows"))
        return {"ids": ids, "rows": sorted(rows, key=lambda r: str(r.get("client_id")))}

    async def restore_reservations(
        self, server: Any, *, scope_id: str, state: dict[str, Any]
    ) -> None:
        """Make those MACs' reservations what :meth:`read_reservations` saw."""
        ids, rows = state["ids"], state["rows"]
        for i in range(0, len(ids), _RESTORE_CHUNK):
            chunk = ids[i : i + _RESTORE_CHUNK]
            wanted = [r for r in rows if str(r.get("client_id")).lower() in chunk]
            data = _ps_data({"scope": scope_id, "ids": chunk, "rows": wanted})
            script = f"""$ErrorActionPreference = 'Stop'
{data}
foreach ($r in @(Get-DhcpServerv4Reservation -ScopeId $d.scope)) {{
    if (@($d.ids) -contains $r.ClientId) {{ Remove-DhcpServerv4Reservation -IPAddress $r.IPAddress }}
}}
foreach ($w in @($d.rows)) {{
    if ($w) {{
        Add-DhcpServerv4Reservation -ScopeId $d.scope -IPAddress $w.ip -ClientId $w.client_id `
            -Name $w.name -Description $w.description -Type $w.type
    }}
}}
"""
            creds = _load_credentials(server)
            await asyncio.to_thread(_run_ps, server, creds, script)

    async def read_exclusions(
        self, server: Any, *, scope_id: str, ranges: Sequence[tuple[str, str]]
    ) -> dict[str, Any]:
        """Which of these exclusion ranges the scope has now."""
        data = _ps_data({"scope": scope_id})
        script = f"""$ErrorActionPreference = 'Stop'
{data}
$scopeId = $d.scope
{_PS_SCOPE_PRESENT}
$have = @()
if ($present) {{
    foreach ($e in @(Get-DhcpServerv4ExclusionRange -ScopeId $scopeId)) {{
        $have += "$($e.StartRange) $($e.EndRange)"
    }}
}}
$o = @{{ have = @($have) }}
{_PS_EMIT}"""
        have = set(_as_list((await self._read_json(server, script)).get("have")))
        involved = [[a, b] for a, b in ranges]
        return {"involved": involved, "have": [r for r in involved if " ".join(r) in have]}

    async def restore_exclusions(
        self, server: Any, *, scope_id: str, state: dict[str, Any]
    ) -> None:
        """Make those exclusion ranges what :meth:`read_exclusions` saw."""
        for start, end in [r for r in state["involved"] if r not in state["have"]]:
            await self.remove_exclusion(server, scope_id=scope_id, start_ip=start, end_ip=end)
        for start, end in state["have"]:
            await self.apply_exclusion(server, scope_id=scope_id, start_ip=start, end_ip=end)

    # ── batch writes ───────────────────────────────────────────────────
    #
    # The singular ``apply_reservation`` / ``remove_reservation`` /
    # ``apply_exclusion`` methods open a fresh WinRM session and ship
    # one cmdlet per call — perfect for one-off UI edits but punishing
    # for many-at-once paths (initial scope import, bulk static
    # conversion, pool rewrites). These batch methods pack ops into one
    # data-only PowerShell script per WinRM round trip — sized under the
    # encoded-command budget (#426) — and parse per-op ``{ok, error}`` back.
    #
    # Per-op failures surface as ``ReservationResult(ok=False)`` — the
    # caller decides whether to 500 or partial-success. Whole-batch
    # errors (auth, connection refused, PS parse error) raise.
    #
    # Not offering ``apply_scopes`` (plural): scope edits arrive from
    # the UI one at a time and the singular ``apply_scope`` already
    # resets all options for that scope in one round-trip. The payoff
    # for a plural would be marginal and the single-scope-per-UI-edit
    # pattern makes per-scope error attribution cleaner.

    async def apply_reservations(
        self, server: Any, *, items: Sequence[ReservationItem]
    ) -> list[ReservationResult]:
        if not items:
            return []
        creds = _load_credentials(server)
        return await _dispatch_dhcp_batch(
            server=server,
            creds=creds,
            items=items,
            op_name="apply_reservations",
            data_fn=_data_apply_reservation,
            op_body=_PS_BODY_APPLY_RESERVATION,
            result_ctor=lambda ok, item, error: ReservationResult(ok=ok, item=item, error=error),
            chunk_log="dhcp_apply_reservations_batch",
        )

    async def remove_reservations(
        self, server: Any, *, items: Sequence[RemoveReservationItem]
    ) -> list[ReservationResult]:
        if not items:
            return []
        creds = _load_credentials(server)
        return await _dispatch_dhcp_batch(
            server=server,
            creds=creds,
            items=items,
            op_name="remove_reservations",
            data_fn=_data_remove_reservation,
            op_body=_PS_BODY_REMOVE_RESERVATION,
            result_ctor=lambda ok, item, error: ReservationResult(ok=ok, item=item, error=error),
            chunk_log="dhcp_remove_reservations_batch",
        )

    async def apply_exclusions(
        self, server: Any, *, items: Sequence[ExclusionItem]
    ) -> list[ExclusionResult]:
        if not items:
            return []
        creds = _load_credentials(server)
        return await _dispatch_dhcp_batch(
            server=server,
            creds=creds,
            items=items,
            op_name="apply_exclusions",
            data_fn=_data_apply_exclusion,
            op_body=_PS_BODY_APPLY_EXCLUSION,
            result_ctor=lambda ok, item, error: ExclusionResult(ok=ok, item=item, error=error),
            chunk_log="dhcp_apply_exclusions_batch",
        )

    # ── MAC blocklist (deny filter) ───────────────────────────────────

    async def sync_mac_blocks(
        self, server: Any, *, desired: Sequence[MACBlockDef]
    ) -> MACSyncResult:
        """Reconcile SpatiumDDI's entries on this server's Deny filter list.

        Reads the deny list and whether it is enabled, removes the entries
        SpatiumDDI added (``MAC_BLOCK_MARKER``) that are no longer in
        ``desired``, adds the missing ones and, when there is anything to
        block, turns the Deny list on — Windows ignores the entries of a
        disabled list (#6180). That also enforces entries somebody else
        added; those are never changed or removed, a desired MAC that has one
        is not added again, and they come back in ``others``.

        One kind of unmarked entry is ours: what a release before 1.1.2 wrote
        for a block that existed at the upgrade (``server.deny_legacy_blocks``,
        each ``{mac, text}``, disabled and expired blocks included). Its
        description must be exactly that block's text, as Windows cut it. Such
        an entry gets the marker if the address is blocked now, and is removed
        if it is not. Once the list has been read, only the rows whose change
        was refused stay (``legacy_pending``): the others are settled.

        Callers hold the server's deny-sync lock
        (``services.dhcp.deny_filter``) from before they read ``desired``, so
        two syncs never work from the same list (#6281).

        SpatiumDDI never turns the list off. Filters are server-global on Windows, so this
        covers every scope.

        Counts only what Windows accepted. Raises :class:`MACSyncError` when
        any change was refused (after trying all of them) so the caller
        surfaces it instead of drifting silently.
        """
        creds = _load_credentials(server)

        # Windows wants dash-separated MACs (``AA-BB-CC-DD-EE-FF``) on
        # both write and read.
        desc_by_dash: dict[str, str] = {}
        for mb in desired:
            dash = mb.mac_address.lower().replace(":", "-").upper()
            desc_by_dash[dash] = _deny_description(mb)

        state_raw = await asyncio.to_thread(
            _run_ps,
            server,
            creds,
            _PS_READ_DENY_FILTER,
            connect_timeout_sec=PROBE_CONNECT_TIMEOUT_SEC,
        )
        state = _load_json_object(_decode_filter_read(state_raw), "deny filter read")
        existing: dict[str, str] = {}
        for row in _as_list(state.get("entries")):
            mac = str(row.get("mac") or "").upper()
            if mac:
                existing[mac] = str(row.get("description") or "")

        to_add = sorted(set(desc_by_dash) - set(existing))
        ours = {m for m, d in existing.items() if d.startswith(MAC_BLOCK_MARKER)}
        to_adopt: list[str] = []
        stale: list[str] = []
        matched: dict[str, dict[str, str]] = {}
        for row in getattr(server, "deny_legacy_blocks", None) or []:
            mac = str(row.get("mac") or "").replace(":", "-").upper()
            text = str(row.get("text") or "")
            if mac in ours or not text or existing.get(mac) != _as_windows_keeps(text):
                continue
            matched[mac] = row
            (to_adopt if mac in desc_by_dash else stale).append(mac)
        to_remove = sorted((ours - set(desc_by_dash)) | set(stale))
        others = tuple(
            {"mac": m, "description": d}
            for m, d in sorted(existing.items())
            if m not in ours and m not in to_adopt and m not in stale
        )
        enabled = state.get("enabled") is True
        enable = bool(desc_by_dash) and not enabled
        if not to_add and not to_remove and not to_adopt and not enable:
            return MACSyncResult(deny_enabled=enabled, others=others)

        ops: list[dict[str, str]] = [{"op": "remove", "mac": mac} for mac in to_remove]
        ops += [{"op": "add", "mac": mac, "desc": desc_by_dash[mac]} for mac in to_add]
        ops += [
            {
                "op": "adopt",
                "mac": mac,
                "desc": _as_windows_keeps(MAC_BLOCK_MARKER + existing[mac]),
            }
            for mac in sorted(to_adopt)
        ]
        added = removed = 0
        errors: list[str] = []
        chunks = _pack_filter_chunks(ops, enable)
        for index, chunk in enumerate(chunks):
            # The list is enabled by the last chunk, after every removal.
            script = _ps_apply_deny_filter(chunk, enable and index == len(chunks) - 1)
            result = _load_json_object(
                await asyncio.to_thread(_run_ps, server, creds, script), "deny filter change"
            )
            added += int(result.get("added") or 0)
            removed += int(result.get("removed") or 0)
            errors += [str(e) for e in _as_list(result.get("errors"))]

        logger.info(
            "dhcp_mac_blocks_sync",
            server=str(getattr(server, "id", "")),
            added=added,
            removed=removed,
            enabled_deny_list=enable,
            removed_entries=[{"mac": m, "description": existing[m]} for m in to_remove],
            other_entries=len(others),
            # Written by an earlier release; each shows here once.
            adopted_entries=sorted(to_adopt),
        )
        outcome = MACSyncResult(
            added=added,
            removed=removed,
            deny_enabled=enabled or enable,
            enabled_now=enable,
            others=others,
            legacy_pending=tuple(
                row
                for mac, row in matched.items()
                if any(e.startswith((f"adopt {mac}:", f"remove {mac}:")) for e in errors)
            ),
        )
        if errors:
            more = f" (+{len(errors) - 1} more)" if len(errors) > 1 else ""
            raise MACSyncError(f"deny filter change refused: {errors[0]}{more}", outcome)
        return outcome

    # ── reads ──────────────────────────────────────────────────────────
    # (health_check continues below.)

    async def health_check(self, server: Any) -> tuple[bool, str]:
        """WinRM round-trip probe using ``Get-DhcpServerVersion``."""
        try:
            creds = _load_credentials(server)
            out = await asyncio.to_thread(
                _run_ps,
                server,
                creds,
                _PS_VERSION,
                connect_timeout_sec=PROBE_CONNECT_TIMEOUT_SEC,
            )
            return True, _reachable(out)
        except Exception as exc:  # noqa: BLE001 — surface any WinRM error
            return False, f"windows_dhcp health-check failed: {exc}"

    # ── Logs — Windows Event Log reads ────────────────────────────────

    def available_log_names(self) -> list[tuple[str, str]]:
        """Surface the event logs this driver knows about.

        Returns ``[(log_name, display)]``. The ``log_name`` is what
        ``Get-WinEvent -LogName`` takes; ``display`` is what the UI
        shows in the source picker. Both logs are cheap to expose:
        any missing log returns ``[]`` via the shared helper's
        try/catch around ``EventLogException``.
        """
        return [
            ("Microsoft-Windows-Dhcp-Server/Operational", "DHCP Server — Operational"),
            (
                "Microsoft-Windows-Dhcp-Server/FilterNotifications",
                "DHCP Server — Filter Notifications",
            ),
        ]

    async def get_events(
        self,
        server: Any,
        *,
        log_name: str,
        max_events: int = 100,
        level: int | None = None,
        since: Any = None,
        event_id: int | None = None,
    ) -> list[dict[str, Any]]:
        """Query a Windows Event Log over WinRM.

        Thin wrapper around :func:`app.drivers.windows_events.fetch_events`
        — exists so the Logs API can call the driver abstraction instead
        of importing the helper directly (CLAUDE.md non-negotiable #10).
        """
        from app.drivers.windows_events import fetch_events  # noqa: PLC0415

        creds = _load_credentials(server)
        return await fetch_events(
            server,
            creds,
            run_ps=_run_ps,
            log_name=log_name,
            max_events=max_events,
            level=level,
            since=since,
            event_id=event_id,
        )

    # ── DHCP audit log (per-lease events) ──────────────────────────────

    async def get_dhcp_audit_events(
        self,
        server: Any,
        *,
        day: str | None = None,
        max_events: int = 500,
    ) -> tuple[list[dict[str, Any]], bool]:
        """Read the Windows DHCP audit log for ``day``.

        The audit log (``C:\\Windows\\System32\\dhcp\\DhcpSrvLog-<Day>.log``)
        is the per-lease event trail — grants, renewals, releases,
        conflict detections, DNS update results. Different schema
        from the Windows Event Log (which only covers service-level
        events), so this is exposed as a separate endpoint. Returns
        ``(rows, truncated)``.
        """
        from app.drivers.windows_dhcp_audit import fetch_dhcp_audit_events  # noqa: PLC0415

        creds = _load_credentials(server)
        return await fetch_dhcp_audit_events(
            server,
            creds,
            run_ps=_run_ps,
            day=day,
            max_events=max_events,
        )

    def capabilities(self) -> dict[str, Any]:
        return {
            # No full-bundle config push (render_config / apply_config /
            # reload / restart stay unimplemented — those aren't how
            # Windows DHCP reconfigures). But individual scope / pool /
            # reservation writes ARE supported via direct WinRM cmdlets.
            "read_only": False,
            "bundle_config_push": False,
            "lease_monitoring": True,
            "scope_import": True,
            "scope_management": True,
            "reservation_management": True,
            # #1110 — failover relationships are read (and honoured by the
            # write-through) and, over a CredSSP transport, managed.
            "failover_read": True,
            "failover_management": True,
            "address_families": ["ipv4"],
            "transport": "winrm",
        }

    # ── whole-config push — not applicable to Windows ──────────────────

    def render_config(self, bundle: ConfigBundle) -> str:
        raise NotImplementedError("windows_dhcp takes no config push; it has no config to render")

    async def apply_config(self, server: Any, bundle: ConfigBundle) -> None:
        raise NotImplementedError("windows_dhcp takes no config push; apply_config does not apply")

    async def reload(self, server: Any) -> None:
        raise NotImplementedError("windows_dhcp takes no config push; reload does not apply")

    async def restart(self, server: Any) -> None:
        raise NotImplementedError("windows_dhcp takes no config push; restart does not apply")

    def validate_config(self, bundle: ConfigBundle) -> tuple[bool, list[str]]:
        return False, ["windows_dhcp takes no config push; validate_config does not apply"]


# ── helpers ───────────────────────────────────────────────────────────


def _load_credentials(server: Any) -> dict[str, Any]:
    """Decrypt and return the WinRM cred dict from ``server.credentials_encrypted``.

    Raises ``ValueError`` if the server has no credentials set — with a
    message the scheduled task can include in its error summary.
    """
    blob = getattr(server, "credentials_encrypted", None)
    if not blob:
        raise ValueError(
            f"DHCP server {server.name!r} has no Windows credentials set; "
            "configure username/password before enabling lease sync."
        )
    return decrypt_dict(blob)


def _run_ps(
    server: Any,
    creds: dict[str, Any],
    script: str,
    *,
    connect_timeout_sec: float | None = None,
) -> str:
    """Run a PowerShell script on the Windows DHCP server over WinRM.

    Thin wrapper over the shared :func:`app.drivers._winrm.run_ps`
    chokepoint (transport/TLS/timeout/size-budget). Blocking — call via
    ``asyncio.to_thread``. ``connect_timeout_sec`` bounds the connect for the
    unattended probes (#4775).

    A script too long for a command line goes over stdin, as on the DNS side:
    reading many reservations before a bulk delete, or putting ten back with
    their names and descriptions, does not fit one.
    """
    return _winrm_run_ps(
        getattr(server, "host", ""),
        creds,
        script,
        op_label="dhcp",
        connect_timeout_sec=connect_timeout_sec,
        stdin_if_too_long=True,
    )


def _parse_leases(raw: str) -> list[dict[str, Any]]:
    """Parse the ``ConvertTo-Json -Compress`` output from ``_PS_LIST_LEASES``.

    Windows returns an empty string for zero leases, a single object (not
    wrapped in an array) for exactly one lease, and an array for 2+. We
    normalise all three to a list, then filter and shape into neutral
    dicts.
    """
    text = (raw or "").strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        # #426: a garbled / truncated / warning-prefixed (but exit-0)
        # payload must NOT read as "zero leases" — that's indistinguishable
        # from an empty server and drives pull_leases' absence-delete to
        # purge every active lease + IPAM mirror (stamping the audit row
        # success). Re-raise so the reconcile aborts and leaves data intact.
        logger.warning("windows_dhcp_lease_parse_failed", raw=text[:400], error=str(exc))
        raise RuntimeError(f"Windows DHCP lease response was not valid JSON: {exc}") from exc
    items: list[dict[str, Any]] = parsed if isinstance(parsed, list) else [parsed]

    out: list[dict[str, Any]] = []
    for item in items:
        state = item.get("AddressState") or ""
        if state not in _ACTIVE_STATES:
            continue
        ip = item.get("IPAddress")
        client_id = item.get("ClientId") or ""
        if not ip or not client_id:
            continue
        # #6194 — every live lease, MAC or not: one left out here reads to the
        # reconciler as gone from the server, and its address as free.
        mac, duid, iaid = _client_identity(client_id)
        out.append(
            {
                "ip_address": str(ip),
                "mac_address": mac,
                "duid": duid,
                "iaid": iaid,
                # #6196 — Windows reports the full name; the zone is the subnet's.
                "hostname": host_of_fqdn(item.get("HostName")),
                # Over the column's 255 characters it is left out; ``duid``
                # still carries the identity.
                "client_id": client_id if len(client_id) <= 255 else None,
                "state": "active",
                "expires_at": _parse_iso(item.get("LeaseExpiryTime")),
            }
        )
    return out


def _parse_scopes(raw: str) -> list[dict[str, Any]]:
    """Shape PowerShell's scope + options + exclusions + reservations JSON
    into the neutral dicts the service layer expects.

    Computes the CIDR prefix length from the dotted-quad subnet mask here
    rather than in PowerShell (Python's ``ipaddress`` is much cleaner).
    Maps Windows option IDs to canonical SpatiumDDI option names via
    ``_OPTION_ID_TO_NAME``; unmapped IDs become ``opt-<id>`` so they're
    not silently dropped.
    """
    text = (raw or "").strip()
    if not text:
        return []
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        logger.warning("windows_dhcp_scope_parse_failed", raw=text[:400], error=str(exc))
        return []

    items: list[dict[str, Any]] = parsed if isinstance(parsed, list) else [parsed]

    out: list[dict[str, Any]] = []
    for item in items:
        scope_id = item.get("scope_id")
        mask = item.get("subnet_mask")
        if not scope_id or not mask:
            continue
        try:
            prefix = ipaddress.IPv4Network(f"{scope_id}/{mask}", strict=False).prefixlen
            cidr = f"{scope_id}/{prefix}"
        except (ValueError, TypeError):
            continue

        options = _translate_options(item.get("options") or {})

        pools: list[dict[str, Any]] = []
        start = item.get("start_range")
        end = item.get("end_range")
        # #7385 — a range that is excluded as a whole hands out nothing: it is
        # how a scope with no dynamic pool is written. Neither the range nor
        # that exclusion is a pool.
        serves_none = _excluded_whole(start, end, item.get("exclusions") or [])
        if start and end and not serves_none:
            pools.append({"start_ip": start, "end_ip": end, "pool_type": "dynamic"})
        for ex in [] if serves_none else item.get("exclusions") or []:
            if ex.get("start_ip") and ex.get("end_ip"):
                pools.append(
                    {
                        "start_ip": ex["start_ip"],
                        "end_ip": ex["end_ip"],
                        "pool_type": "excluded",
                    }
                )

        statics: list[dict[str, Any]] = []
        # Reservations SpatiumDDI cannot hold (it keys a DHCPv4 reservation on a
        # MAC), so the sync can name them instead of dropping them in silence.
        non_mac_statics: list[dict[str, str]] = []
        for r in item.get("reservations") or []:
            mac = _normalise_mac(r.get("client_id") or "")
            if not r.get("ip_address"):
                continue
            if mac is None:
                non_mac_statics.append(
                    {"ip_address": r["ip_address"], "client_id": str(r.get("client_id") or "")}
                )
                continue
            statics.append(
                {
                    "ip_address": r["ip_address"],
                    "mac_address": mac,
                    "hostname": r.get("name") or "",
                    "client_id": r.get("client_id"),
                    "description": r.get("description") or "",
                }
            )

        lease_seconds = int(item.get("lease_duration_seconds", 86400) or 0)
        unlimited = lease_seconds > _MAX_LEASE_SECONDS

        out.append(
            {
                "scope_id": scope_id,
                "subnet_cidr": cidr,
                "name": item.get("name") or "",
                "description": item.get("description") or "",
                # 0 = Windows has no lease time SpatiumDDI can hold: no
                # option 51 (#6178), or an unlimited lease. Passed through, so
                # the reconciler can keep the stored value instead of replacing
                # it with a default.
                "lease_time": 0 if unlimited else lease_seconds,
                "lease_unlimited": unlimited,
                "is_active": (item.get("state") or "").lower() == "active",
                "options": options,
                "pools": pools,
                "serves_none": serves_none,
                "statics": statics,
                "non_mac_statics": non_mac_statics,
                # Did the enumeration behind each list actually succeed? (#620)
                # The reconciler absence-deletes what the wire stops reporting,
                # so it must not read a blown-up enumeration's empty list as
                # "the operator removed everything". Absent ⇒ assume success,
                # so a driver that doesn't report the flag stays authoritative.
                "pools_ok": bool(item.get("exclusions_ok", True)),
                "statics_ok": bool(item.get("reservations_ok", True)),
            }
        )
    return out


def _excluded_whole(start: Any, end: Any, exclusions: list[dict[str, Any]]) -> bool:
    """Whether one exclusion covers the scope's whole range."""
    try:
        first, last = ipaddress.IPv4Address(start), ipaddress.IPv4Address(end)
        return any(
            ipaddress.IPv4Address(ex["start_ip"]) <= first
            and ipaddress.IPv4Address(ex["end_ip"]) >= last
            for ex in exclusions
        )
    except (ValueError, TypeError, KeyError):
        return False


def _as_list(value: Any) -> list[Any]:
    """Normalise a PowerShell-serialised collection to a list.

    ``ConvertTo-Json`` hands a collection back as ``null``, a bare scalar
    (one element, when the pipeline unrolled it), a list, or — on Windows
    PowerShell 5.1 with the legacy ``System.Array`` type data loaded — an
    ``{"value": [...], "Count": n}`` wrapper. All four mean the same thing.
    """
    if value is None:
        return []
    if isinstance(value, list):
        return value
    if isinstance(value, dict) and "value" in value and set(value) <= {"value", "Count"}:
        return _as_list(value["value"])
    return [value]


def _opt_str(value: Any) -> str | None:
    """``[string]$null`` serialises as ``""``; both mean "not reported"."""
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _opt_int(value: Any) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _opt_bool(value: Any) -> bool | None:
    return value if isinstance(value, bool) else None


def _canonical_scope_id(value: Any) -> str | None:
    try:
        return str(ipaddress.IPv4Address(str(value).strip()))
    except (ValueError, TypeError):
        return None


def _shape_relationship(raw: dict[str, Any]) -> dict[str, Any] | None:
    name = _opt_str(raw.get("name"))
    if name is None:
        return None
    scope_ids: list[str] = []
    for sid in _as_list(raw.get("scope_ids")):
        canon = _canonical_scope_id(sid)
        if canon is not None and canon not in scope_ids:
            scope_ids.append(canon)
    return {
        "name": name,
        "partner_server": _opt_str(raw.get("partner_server")) or "",
        "mode": _opt_str(raw.get("mode")),
        "server_role": _opt_str(raw.get("server_role")),
        "state": _opt_str(raw.get("state")),
        "load_balance_percent": _opt_int(raw.get("load_balance_percent")),
        "reserve_percent": _opt_int(raw.get("reserve_percent")),
        "max_client_lead_time_seconds": _opt_int(raw.get("max_client_lead_time_seconds")),
        "state_switch_interval_seconds": _opt_int(raw.get("state_switch_interval_seconds")),
        "auto_state_transition": _opt_bool(raw.get("auto_state_transition")),
        "enable_auth": _opt_bool(raw.get("enable_auth")),
        "scope_ids": scope_ids,
    }


def _shape_failover_block(block: Any) -> dict[str, Any]:
    """The ``$fo`` object from ``_PS_FAILOVER_SNIPPET`` → neutral dict."""
    if not isinstance(block, dict):
        raise RuntimeError("Windows DHCP failover response had no failover block")
    ok = block.get("ok") is True
    error = _opt_str(block.get("error"))
    if not ok and _opt_int(block.get("error_code")) in _FAILOVER_EMPTY_CODES:
        # "There are none" reported as an error — not a failure to read.
        return {"ok": True, "error": None, "relationships": []}
    if not ok:
        return {
            "ok": False,
            "error": error or "failover enumeration failed",
            "relationships": [],
        }
    rels: list[dict[str, Any]] = []
    seen: set[str] = set()
    for raw in _as_list(block.get("relationships")):
        if not isinstance(raw, dict):
            continue
        shaped = _shape_relationship(raw)
        if shaped is None or shaped["name"] in seen:
            continue
        seen.add(shaped["name"])
        rels.append(shaped)
    return {"ok": True, "error": None, "relationships": rels}


def _load_json_object(raw: str, what: str) -> dict[str, Any]:
    """Parse a PowerShell envelope that must be a JSON object.

    Empty or garbled output raises rather than defaulting: every caller of
    these reads would otherwise act on "no relationships" / "scope absent",
    and both of those are answers the write-through turns into decisions.
    """
    text = (raw or "").strip()
    if not text:
        raise RuntimeError(f"Windows DHCP {what} returned no output")
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        logger.warning("windows_dhcp_parse_failed", what=what, raw=text[:400], error=str(exc))
        raise RuntimeError(f"Windows DHCP {what} response was not valid JSON: {exc}") from exc
    if not isinstance(parsed, dict):
        raise RuntimeError(f"Windows DHCP {what} response was not a JSON object")
    return parsed


def _parse_failover(raw: str) -> dict[str, Any]:
    """Parse ``_PS_LIST_FAILOVER`` output."""
    return _shape_failover_block(_load_json_object(raw, "failover read"))


def _parse_probe(raw: str, scope_ids: Sequence[str]) -> dict[str, Any]:
    """Parse ``_ps_probe_scopes`` output into ``{"scopes", "failover"}``.

    Every requested id gets an entry. An id the response does not mention is
    an error, not "absent": the script emits one row per requested id, so a
    missing row means the output was truncated or mangled.
    """
    parsed = _load_json_object(raw, "scope probe")
    by_id: dict[str, dict[str, Any]] = {}
    for row in _as_list(parsed.get("scopes")):
        if not isinstance(row, dict):
            continue
        sid = _canonical_scope_id(row.get("scope_id"))
        if sid is None:
            continue
        present = row.get("present") is True
        exclusions: list[tuple[str, str]] = []
        for ex in _as_list(row.get("exclusions")):
            if isinstance(ex, dict) and ex.get("start_ip") and ex.get("end_ip"):
                exclusions.append((str(ex["start_ip"]), str(ex["end_ip"])))
        state = _opt_str(row.get("state"))
        by_id[sid] = {
            "present": present,
            "is_active": (state or "").lower() == "active" if present else None,
            "start_ip": _opt_str(row.get("start_range")) if present else None,
            "end_ip": _opt_str(row.get("end_range")) if present else None,
            "exclusions": exclusions if present else [],
        }
    scopes: dict[str, dict[str, Any]] = {}
    for requested in scope_ids:
        sid = _canonical_scope_id(requested)
        if sid is None or sid not in by_id:
            raise RuntimeError(f"Windows DHCP scope probe did not report scope {requested!r}")
        scopes[sid] = by_id[sid]
    return {"scopes": scopes, "failover": _shape_failover_block(parsed.get("failover"))}


def _parse_server_options(raw: str) -> dict[str, Any]:
    """Shape the JSON of ``_PS_LIST_SERVER_OPTIONS``. No usable output is a
    failed read, never a server without options."""
    parsed = json.loads((raw or "").strip() or "null")
    if not isinstance(parsed, dict) or "ok" not in parsed:
        raise RuntimeError("server option read returned no usable output")
    if not parsed["ok"]:
        error = str(parsed.get("error") or "server option read failed")
        return {"ok": False, "error": error, "options": {}}
    options = _translate_options(parsed.get("options") or {})
    # Option 81 at this level is the server's DNS dynamic-update setting.
    options.pop(f"opt-{_DNS_SETTINGS_OPTION_ID}", None)
    return {"ok": True, "error": None, "options": options}


def _translate_options(raw_options: dict[str, Any]) -> dict[str, Any]:
    """Windows option-id keyed dict → SpatiumDDI option-name keyed dict.

    Single-value options unwrap from the PS-always-emits-array form.
    Unmapped option IDs fall through as ``opt-<id>`` so they survive the
    round-trip; the UI can still show them as raw. Option 51 is left out: it
    is the scope's lease time, reported as ``lease_time`` (#6178).
    """
    result: dict[str, Any] = {}
    for key, payload in raw_options.items():
        try:
            opt_id = int(key)
        except (ValueError, TypeError):
            continue
        if opt_id == _LEASE_TIME_OPTION_ID:
            continue
        name = _OPTION_ID_TO_NAME.get(opt_id, f"opt-{opt_id}")
        value = payload.get("value") if isinstance(payload, dict) else payload
        # PS `@($o.Value)` always wraps to array. Unwrap when the value is
        # fundamentally scalar (domain-name, tftp-server-name, …).
        if isinstance(value, list):
            if name in {"domain-name", "tftp-server-name", "bootfile-name"} and len(value) == 1:
                value = value[0]
        result[name] = value
    return result


# Windows DHCP exposes ClientId in the format "aa-bb-cc-dd-ee-ff" (and
# occasionally prefixed with a "01-" hardware-type byte for some clients).
# Postgres MACADDR wants colon- or dash-separated 6-byte form.
_MAC_HEX_RE = re.compile(r"^([0-9a-f]{2})([-:]?([0-9a-f]{2})){5}$", re.IGNORECASE)


def _normalise_mac(client_id: str) -> str | None:
    raw = client_id.strip().lower()
    # Strip DHCP hardware-type prefix ("01-" = Ethernet) if we got 7 octets.
    parts = re.split(r"[-:]", raw)
    if len(parts) == 7 and parts[0] == "01":
        parts = parts[1:]
    if len(parts) != 6:
        return None
    if not all(re.fullmatch(r"[0-9a-f]{2}", p) for p in parts):
        return None
    return ":".join(parts)


# ``duid`` is ``String(400)``: 133 octets in colon form.
_MAX_IDENTITY_OCTETS = 133


def _client_identity(client_id: str) -> tuple[str | None, str | None, int | None]:
    """``(mac, duid, iaid)`` for a Windows ``ClientId`` (#6194).

    Windows shows option 61 (or the hardware address when a client sends none)
    as dash-separated hex of any length:

    * 6 octets, or 7 behind the ``01`` Ethernet type: the MAC.
    * ``ff`` + 4 octets of IAID + a DUID: the RFC 4361 form that
      systemd-networkd and others send. It carries no MAC.
    * anything else (a bare DUID, a text identifier, a short ID): kept whole.

    A lease with no MAC is keyed on ``duid``, so the last two forms put their
    identity there. All ``None`` when the value is not hex or is too long to
    store.
    """
    mac = _normalise_mac(client_id)
    if mac is not None:
        return mac, None, None
    parts = re.split(r"[-:]", client_id.strip().lower())
    if not all(re.fullmatch(r"[0-9a-f]{2}", p) for p in parts):
        return None, None, None
    iaid: int | None = None
    # 3 octets is the shortest DUID RFC 8415 allows.
    if parts[0] == "ff" and len(parts) >= 8:
        iaid, parts = int("".join(parts[1:5]), 16), parts[5:]
    if len(parts) > _MAX_IDENTITY_OCTETS:
        return None, None, None
    return None, ":".join(parts), iaid


def _parse_iso(value: Any) -> datetime | None:
    if not value:
        return None
    try:
        # PowerShell "o" format: 2026-04-17T21:12:00.0000000+00:00
        s = str(value)
        # Python's fromisoformat up to 3.12 handles "+00:00" but not the
        # 7-digit fractional; truncate to 6.
        if "." in s:
            head, dot, tail = s.partition(".")
            frac_and_tz = tail
            # Split tz off (may be +HH:MM, -HH:MM, or Z).
            tz_match = re.search(r"[+\-Z]", frac_and_tz)
            if tz_match:
                idx = tz_match.start()
                frac, tz = frac_and_tz[:idx], frac_and_tz[idx:]
            else:
                frac, tz = frac_and_tz, ""
            frac = frac[:6]
            s = f"{head}.{frac}{tz}"
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=UTC)
        return dt
    except (ValueError, TypeError):
        return None


def _ps_literal(value: str) -> str:
    """Return ``value`` quoted as a PowerShell single-quoted literal.

    Every quote character PowerShell recognises is doubled (see
    :func:`app.drivers._winrm.ps_single_quote_escape`). No backtick-based
    escaping, no variable expansion: whatever we pass survives intact.
    Use this for every user-controlled string that goes into a script.
    """
    return ps_single_quote(value)


# Option-name → Windows option ID. Inverse of _OPTION_ID_TO_NAME above.
_OPTION_NAME_TO_ID: dict[str, int] = {name: oid for oid, name in _OPTION_ID_TO_NAME.items()}


def _options_by_id(options: dict[str, Any]) -> dict[int, Any]:
    """Translate SpatiumDDI option-name dict to Windows option-ID dict.

    Names that don't map to a known ID are silently dropped — Windows
    DHCP only accepts registered option IDs, and ``opt-<id>`` keys from
    the import path carry the id in the suffix so they round-trip fine.
    ``opt-51`` rows stored by earlier imports are dropped: the lease time
    field sets that option (#6178).
    """
    out: dict[int, Any] = {}
    for name, value in (options or {}).items():
        if name in _OPTION_NAME_TO_ID:
            out[_OPTION_NAME_TO_ID[name]] = value
            continue
        # Handle ``opt-<id>`` passthrough emitted by the importer for
        # options we don't canonicalise.
        if name.startswith("opt-"):
            try:
                out[int(name[4:])] = value
            except ValueError:
                pass
    out.pop(_LEASE_TIME_OPTION_ID, None)
    return out


# ``Get-DhcpServerVersion`` returns an object whose ``ToString()`` is its type
# name (#6184); the numbers are in these two properties.
_PS_VERSION = '$v = Get-DhcpServerVersion; "$($v.MajorVersion).$($v.MinorVersion)"'


def _reachable(raw: str) -> str:
    """The health / Test Connection success message for ``_PS_VERSION`` output."""
    version = (raw or "").strip()
    if not re.fullmatch(r"\d+\.\d+", version):
        return "windows_dhcp reachable"
    return f"windows_dhcp reachable (version {version})"


async def test_winrm_credentials(host: str, credentials: dict[str, Any]) -> tuple[bool, str]:
    """Dry-run probe: can we reach ``host`` over WinRM with ``credentials``
    and run ``Get-DhcpServerVersion``? Used by the create/edit modal's
    "Test Connection" button so credential issues surface before save.

    Returns ``(ok, message)`` — message is either the DHCP server version
    on success, or the WinRM/PowerShell error on failure.
    """
    from types import SimpleNamespace  # noqa: PLC0415

    fake = SimpleNamespace(name="<test>", host=host)
    try:
        raw = await asyncio.to_thread(_run_ps, fake, credentials, _PS_VERSION)
        return True, _reachable(raw)
    except Exception as exc:  # noqa: BLE001 — surface any transport/PS error verbatim
        return False, str(exc)


# ── batch dispatch helpers ───────────────────────────────────────────
#
# Shared between apply_reservations / remove_reservations /
# apply_exclusions. #426: each call site passes a ``data_fn`` (item →
# small JSON-safe dict of FIELDS) and an ``op_body`` (a FIXED PowerShell
# snippet that operates on ``$op.<field>``). The dispatcher ships a
# data-only payload + ONE embedded copy of ``op_body`` per chunk and
# data-binds operator values through ConvertFrom-Json, so (a) the
# payload stays tiny and (b) nothing operator-controlled ever touches
# the PS parser. Chunks are packed under the encoded-command-line budget
# (see app/drivers/_winrm.py), not a fixed op count.

# apply_reservation — upsert keyed on ClientId (MAC with dashes).
_PS_BODY_APPLY_RESERVATION = """
$existing = Get-DhcpServerv4Reservation -ScopeId $op.scopeId -ErrorAction SilentlyContinue |
    Where-Object { $_.ClientId -eq $op.clientId }
$set = @{ Name = $op.name; Description = $op.desc }
if ($op.skip) {
    foreach ($k in $op.skip) { $set.Remove($k) }
    if ($existing) {
        if (@($op.skip) -contains 'Name') { $op.name = [string]$existing.Name }
        if (@($op.skip) -contains 'Description') { $op.desc = [string]$existing.Description }
    }
}
if ($existing -and [string]$existing.IPAddress -eq $op.ip) {
    if ($set.Count) { Set-DhcpServerv4Reservation -IPAddress $op.ip @set -ErrorAction Stop }
} else {
    if ($existing) {
        Remove-DhcpServerv4Reservation -IPAddress $existing.IPAddress -ErrorAction Stop
    }
    Add-DhcpServerv4Reservation -ScopeId $op.scopeId -IPAddress $op.ip `
        -ClientId $op.clientId -Name $op.name -Description $op.desc -ErrorAction Stop
}
""".strip()

_PS_BODY_REMOVE_RESERVATION = """
if (@(Get-DhcpServerv4Scope -ErrorAction Stop |
        Where-Object { $_.ScopeId.ToString() -eq $op.scopeId }).Count -and
    @(Get-DhcpServerv4Reservation -ScopeId $op.scopeId -ErrorAction Stop |
        Where-Object { $_.ClientId -eq $op.clientId }).Count) {
    Remove-DhcpServerv4Reservation -ScopeId $op.scopeId -ClientId $op.clientId -ErrorAction Stop
}
""".strip()

# apply_exclusion — #426: check-then-act on the (start, end) pair so a
# re-apply is idempotent on ANY locale (the old code matched the English
# substring 'already', which the localized overlap message lacks).
_PS_BODY_APPLY_EXCLUSION = """
$exists = Get-DhcpServerv4ExclusionRange -ScopeId $op.scopeId -ErrorAction SilentlyContinue |
    Where-Object { [string]$_.StartRange -eq $op.startRange -and [string]$_.EndRange -eq $op.endRange }
if (-not $exists) {
    Add-DhcpServerv4ExclusionRange -ScopeId $op.scopeId `
        -StartRange $op.startRange -EndRange $op.endRange -ErrorAction Stop
}
""".strip()


def _data_apply_reservation(item: ReservationItem) -> dict[str, Any]:
    data: dict[str, Any] = {
        "scopeId": item.scope_id,
        "ip": item.ip_address,
        "clientId": item.mac_address.lower().replace(":", "-"),
        "name": _readable(item.hostname),
        "desc": _readable(item.description),
    }
    skip = _damaged_fields(item.hostname, item.description)
    if skip:
        _warn_unreadable("reservation", item.ip_address, skip)
        data["skip"] = skip
    return data


def _data_remove_reservation(item: RemoveReservationItem) -> dict[str, Any]:
    return {
        "scopeId": item.scope_id,
        "clientId": item.mac_address.lower().replace(":", "-"),
    }


def _data_apply_exclusion(item: ExclusionItem) -> dict[str, Any]:
    return {
        "scopeId": item.scope_id,
        "startRange": item.start_ip,
        "endRange": item.end_ip,
    }


def _build_dhcp_batch_script(op_body: str, payload: list[dict[str, Any]]) -> str:
    """Wrap a data-only ``payload`` + a fixed ``op_body`` into one batch
    script. ``op_body`` reads ``$op.<field>`` (data-bound, never parsed)."""
    payload_b64 = base64.b64encode(json.dumps(payload).encode("utf-8")).decode("ascii")
    return f"""
$ErrorActionPreference = 'Continue'
$payload = [System.Text.Encoding]::UTF8.GetString(
    [System.Convert]::FromBase64String('{payload_b64}'))
$ops = $payload | ConvertFrom-Json
$results = @()
foreach ($op in $ops) {{
    $entry = [ordered]@{{ index = [int]$op.index; ok = $false; error = $null }}
    try {{
{op_body}
        $entry.ok = $true
    }} catch {{
        $entry.error = "$($_.Exception.Message)"
    }}
    $results += (New-Object PSObject -Property $entry)
}}
$results | ConvertTo-Json -Compress -Depth 3
""".strip()


def _pack_dhcp_chunks(
    items: Sequence[Any], data_fn: Any, op_body: str
) -> list[list[tuple[int, Any]]]:
    """Greedily pack ``items`` into chunks whose built script stays under
    the encoded-command budget (and the ``_WINRM_MAX_BATCH_OPS`` sanity
    cap). Each chunk is a list of ``(global_index, item)``. A single op
    that can't fit even alone ships as a one-op chunk, which _run_ps sends
    over stdin."""
    chunks: list[list[tuple[int, Any]]] = []
    current: list[tuple[int, Any]] = []

    def fits(candidate: list[tuple[int, Any]]) -> bool:
        payload = [{"index": i, **data_fn(it)} for i, (_, it) in enumerate(candidate)]
        return (
            encoded_command_len(_build_dhcp_batch_script(op_body, payload)) <= MAX_ENCODED_COMMAND
        )

    for gidx, item in enumerate(items):
        trial = current + [(gidx, item)]
        if current and (len(trial) > _WINRM_MAX_BATCH_OPS or not fits(trial)):
            chunks.append(current)
            current = [(gidx, item)]
        else:
            current = trial
    if current:
        chunks.append(current)
    return chunks


async def _dispatch_dhcp_batch(
    *,
    server: Any,
    creds: dict[str, Any],
    items: Sequence[Any],
    op_name: str,
    data_fn: Any,
    op_body: str,
    result_ctor: Any,
    chunk_log: str,
) -> list[Any]:
    """Pack ``items`` into encoded-budget-sized chunks, dispatch one
    data-only PowerShell script per chunk, and zip per-op results back.

    Each op gets a JSON record ``{index, ok, error}``; we parse those
    back and call ``result_ctor(ok, item, error)`` to build the
    driver-typed per-op result. Any item missing from the PS output becomes
    a failed result, so the returned list length always matches the input
    length.
    """
    chunks = _pack_dhcp_chunks(items, data_fn, op_body)
    total_chunks = len(chunks)
    all_results: list[Any] = []

    for chunk_index, chunk in enumerate(chunks):
        chunk_items = [it for _, it in chunk]
        payload = [{"index": idx, **data_fn(it)} for idx, (_, it) in enumerate(chunk)]
        script = _build_dhcp_batch_script(op_body, payload)

        raw = await asyncio.to_thread(_run_ps, server, creds, script)
        chunk_results = _parse_dhcp_batch_results(raw, chunk_items, result_ctor)

        ok_count = sum(1 for r in chunk_results if r.ok)
        failed_count = len(chunk_results) - ok_count
        logger.info(
            chunk_log,
            server=str(getattr(server, "id", "")),
            count=len(chunk_results),
            ok_count=ok_count,
            failed_count=failed_count,
            chunk_index=chunk_index,
            chunks=total_chunks,
            op=op_name,
        )
        all_results.extend(chunk_results)

    return all_results


def _parse_dhcp_batch_results(raw: str, chunk: Sequence[Any], result_ctor: Any) -> list[Any]:
    """Parse the ``ConvertTo-Json -Compress`` output from a batch script.

    Same normalisation as the DNS side (empty string → single object →
    array) and same index-keyed matching so duplicate items in the
    input list don't collide.
    """
    text = (raw or "").strip()
    if not text:
        return [result_ctor(False, item, "batch returned no output") for item in chunk]
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as exc:
        logger.warning("windows_dhcp_batch_parse_failed", raw=text[:400], error=str(exc))
        return [result_ctor(False, item, f"batch result parse failed: {exc}") for item in chunk]
    items_out: list[dict[str, Any]] = parsed if isinstance(parsed, list) else [parsed]

    by_index: dict[int, Any] = {}
    for out in items_out:
        raw_idx = out.get("index")
        if raw_idx is None:
            continue
        try:
            idx = int(raw_idx)
        except (TypeError, ValueError):
            continue
        if not (0 <= idx < len(chunk)):
            continue
        ok = bool(out.get("ok"))
        error_raw = out.get("error")
        by_index[idx] = result_ctor(
            ok,
            chunk[idx],
            None if ok or error_raw in (None, "") else str(error_raw),
        )

    return [
        by_index.get(i, result_ctor(False, chunk[i], "internal: no result returned for op"))
        for i in range(len(chunk))
    ]


__all__ = ["WindowsDHCPReadOnlyDriver", "test_winrm_credentials"]
