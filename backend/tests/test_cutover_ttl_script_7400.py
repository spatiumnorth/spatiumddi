"""The Windows-side TTL scripts of a cutover (#7400).

The script lowers TTLs on the Windows server, so what it does is checked by
running it: under ``pwsh`` with stand-ins for the two DnsServer cmdlets, which
skips where there is no ``pwsh``.
"""

from __future__ import annotations

import shutil
import subprocess
from pathlib import Path

import pytest

from app.services.cutover.preflight import (
    windows_ttl_powershell,
    windows_ttl_restore_powershell,
)

# ``Set-DnsServerResourceRecord`` is declared as Windows declares it: there is no
# ``-Force``, and ``[CmdletBinding()]`` refuses a parameter it does not have.
_HARNESS = r"""
$env:ProgramData = Join-Path $PSScriptRoot 'pd'
function TS($s) { [TimeSpan]::FromSeconds($s) }
function New-Data($h) {
    $o = [pscustomobject]@{}
    foreach ($k in $h.Keys) { $o | Add-Member NoteProperty $k $h[$k] }
    $props = @($h.Keys | Where-Object { $_ -notin 'MinimumTimeToLive', 'SerialNumber' } |
        ForEach-Object { [pscustomobject]@{ Name = $_; Value = $h[$_] } })
    $o | Add-Member NoteProperty CimInstanceProperties $props
    $o
}
function New-Rec($id, $name, $type, $ttl, $data) {
    $o = [pscustomobject]@{
        Id = $id; HostName = $name; RecordType = $type
        TimeToLive = (TS $ttl); RecordData = (New-Data $data)
    }
    $o | Add-Member ScriptMethod Clone {
        $h = @{}
        foreach ($p in $this.RecordData.PSObject.Properties) {
            if ($p.Name -ne 'CimInstanceProperties') { $h[$p.Name] = $p.Value }
        }
        New-Rec $this.Id $this.HostName $this.RecordType $this.TimeToLive.TotalSeconds $h
    }
    $o
}
$global:db = @{}
foreach ($r in @(
    (New-Rec 1 '@' 'SOA' 3600 @{ MinimumTimeToLive = (TS 3600); SerialNumber = 1 }),
    (New-Rec 2 'www' 'A' 3600 @{ IPv4Address = '192.0.2.1' }),
    (New-Rec 3 'www' 'A' 3600 @{ IPv4Address = '192.0.2.2' }),
    (New-Rec 4 'long' 'TXT' 86400 @{ DescriptiveText = 'Ab' }),
    (New-Rec 5 'long' 'TXT' 7200 @{ DescriptiveText = 'ab' }),
    (New-Rec 6 'short' 'A' 100 @{ IPv4Address = '192.0.2.3' })
)) { $global:db[$r.Id] = $r }
$global:failOn = 0
function Get-DnsServerResourceRecord {
    param($ComputerName, $ZoneName, $RRType)
    $global:db.Keys | Sort-Object | ForEach-Object { $global:db[$_] } |
        Where-Object { -not $RRType -or $_.RecordType -eq $RRType } | ForEach-Object { $_.Clone() }
}
function Set-DnsServerResourceRecord {
    [CmdletBinding()] param($ComputerName, $ZoneName, $OldInputObject, $NewInputObject)
    if ($NewInputObject.Id -eq $global:failOn) { throw 'the server went away' }
    $global:db[$NewInputObject.Id] = $NewInputObject.Clone()
}
function Step($label, $file, $failOn = 0) {
    $global:failOn = $failOn
    $said = try {
        & ([scriptblock]::Create((Get-Content -Raw (Join-Path $PSScriptRoot $file)))) 6>&1
    } catch { 'STOPPED' }
    $state = $global:db.Keys | Sort-Object | ForEach-Object {
        $r = $global:db[$_]
        if ($r.RecordType -eq 'SOA') {
            '{0}/{1}' -f $r.TimeToLive.TotalSeconds, $r.RecordData.MinimumTimeToLive.TotalSeconds
        } else { $r.TimeToLive.TotalSeconds }
    }
    Write-Output ('{0}|{1}|{2}' -f $label, ($state -join ' '), ($said -join ' '))
}
Step 'half' 'lower.ps1' 4
Step 'rerun' 'lower.ps1'
Step 'again' 'lower.ps1'
Step 'lower60' 'lower60.ps1'
Step 'half-back' 'restore.ps1' 5
Step 'back' 'restore.ps1'
Step 'back-again' 'restore.ps1'
"""

_ORIGINAL = "3600/3600 3600 3600 86400 7200 100"


@pytest.mark.skipif(shutil.which("pwsh") is None, reason="pwsh not installed")
def test_windows_ttls_come_back_exactly_after_runs_that_stopped(tmp_path: Path) -> None:
    # A classless reverse zone: the "/" must not end up in the file name.
    zone = "0/26.2.0.192.in-addr.arpa"
    scripts = {
        "lower.ps1": windows_ttl_powershell(zone, 300, computer_name="dc01"),
        "lower60.ps1": windows_ttl_powershell(zone, 60, computer_name="dc01"),
        "restore.ps1": windows_ttl_restore_powershell(zone, computer_name="dc01"),
        "harness.ps1": _HARNESS,
    }
    for name, text in scripts.items():
        (tmp_path / name).write_text(text)

    run = subprocess.run(
        ["pwsh", "-NoProfile", "-NonInteractive", "-File", str(tmp_path / "harness.ps1")],
        capture_output=True,
        text=True,
        timeout=180,
        cwd=tmp_path,
        check=True,
    )
    steps = {
        label: (state, said)
        for label, state, said in (
            line.split("|", 2) for line in run.stdout.splitlines() if line.count("|") >= 2
        )
    }

    lowered = "300/300 300 300 300 300 100"
    assert steps["half"] == ("300/300 300 300 86400 7200 100", "STOPPED")
    for label in ("rerun", "again"):
        assert steps[label][0] == lowered, run.stdout
        # The longest value Windows had, not the one the records have now.
        assert "Wait at least 86400 seconds" in steps[label][1]
    assert steps["lower60"][0] == "60/60 60 60 60 60 60"
    assert steps["half-back"][1] == "STOPPED"
    assert steps["back"][0] == _ORIGINAL, run.stdout
    assert steps["back-again"][0] == _ORIGINAL
    assert "Nothing to put back" in steps["back-again"][1]


def test_the_wait_is_not_read_from_spatiumddis_copy() -> None:
    script = windows_ttl_powershell("corp.example", 300)
    assert "CURRENT TTL" not in script
    assert "$rec -Force" not in script and "$new -Force" not in script
    assert "Import-Csv" in windows_ttl_restore_powershell("corp.example")
