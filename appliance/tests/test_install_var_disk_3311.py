"""#3311 — the installer can put /var on a separate disk.

The pure logic is EXECUTED against stubbed block devices, not grepped,
because the failure modes here are silent or destructive:

  * ``var_disk`` that quietly fell back to a single-disk install would put
    /var on the small OS disk the operator meant to keep it off;
  * a data disk that resolves to the OS disk would be wiped twice, in the
    middle of the install;
  * ``_split_var_disk_for`` names a disk that will be mounted as /var and
    NOT wiped on a reinstall, so a wrong answer is somebody's database.

What a boot is needed for (the real partitioning, the mount, a slot
upgrade and a rollback) is in the PR's walk cases, not faked here.

HOW TO RUN (from the repo root):
    python3 -m pytest appliance/tests/test_install_var_disk_3311.py -v
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from _installer_source import CODE, INSTALLER, PARSER, extract_fn

pytestmark = pytest.mark.skipif(shutil.which("bash") is None, reason="bash required")

_GIB = 1024**3
_BASE = """\
target_disk: /dev/sda
confirm_wipe: true
hostname: ddi1
role: control-plane
admin_user: admin
timezone: UTC
"""


def _parse(tmp_path: Path, body: str, fake: str) -> tuple[subprocess.CompletedProcess, dict]:
    ans = tmp_path / "answers.yaml"
    ans.write_text(body)
    env = dict(os.environ, SPATIUM_FAKE_DISK_BYTES=fake)
    r = subprocess.run(
        ["python3", str(PARSER), str(ans), str(tmp_path / "out.env"), str(tmp_path / "secret.env")],
        capture_output=True,
        text=True,
        timeout=30,
        env=env,
    )
    out: dict[str, str] = {}
    path = tmp_path / "out.env"
    if path.exists():
        for line in path.read_text().splitlines():
            if "=" in line and not line.startswith("#"):
                k, _, v = line.partition("=")
                out[k.strip()] = v.strip().strip("'\"")
    return r, out


def _sizes(sda: int, sdb: int) -> str:
    return f"/dev/sda={sda * _GIB},/dev/sdb={sdb * _GIB}"


# ── preseed: var_disk ────────────────────────────────────────────────


def test_preseed_accepts_a_small_os_disk_and_a_big_data_disk(tmp_path: Path) -> None:
    r, env = _parse(tmp_path, _BASE + "var_disk: /dev/sdb\n", _sizes(64, 1000))
    assert r.returncode == 0, r.stdout + r.stderr
    assert env.get("VAR_DISK") == "/dev/sdb"
    assert env.get("PRESEED_HAS_VAR_DISK") == "1"
    assert env.get("TARGET_DISK") == "/dev/sda"
    assert "MIRROR_MODE" not in env


def test_preseed_without_var_disk_is_single_disk(tmp_path: Path) -> None:
    """Opt-in: every existing answer file keeps working unchanged."""
    r, env = _parse(tmp_path, _BASE, _sizes(64, 1000))
    assert r.returncode == 0, r.stdout + r.stderr
    assert "VAR_DISK" not in env
    assert "PRESEED_HAS_VAR_DISK" not in env


def test_preseed_refuses_var_disk_equal_to_target(tmp_path: Path) -> None:
    r, env = _parse(tmp_path, _BASE + "var_disk: /dev/sda\n", _sizes(64, 1000))
    assert r.returncode != 0
    assert "same device" in r.stdout + r.stderr
    assert "VAR_DISK" not in env


def test_preseed_refuses_a_missing_var_disk(tmp_path: Path) -> None:
    """Falling back to single-disk would put /var on the OS disk."""
    r, _ = _parse(tmp_path, _BASE + "var_disk: /dev/nope\n", f"/dev/sda={64 * _GIB}")
    out = r.stdout + r.stderr
    assert r.returncode != 0, out
    assert "var_disk" in out
    assert "target_disk '/dev/nope'" not in out


def test_preseed_refuses_a_data_disk_below_the_floor(tmp_path: Path) -> None:
    r, env = _parse(tmp_path, _BASE + "var_disk: /dev/sdb\n", _sizes(64, 19))
    assert r.returncode != 0
    assert "20 GiB minimum" in r.stdout + r.stderr
    assert "VAR_DISK" not in env


def test_preseed_accepts_a_data_disk_exactly_at_the_floor(tmp_path: Path) -> None:
    r, env = _parse(tmp_path, _BASE + "var_disk: /dev/sdb\n", _sizes(64, 20))
    assert r.returncode == 0, r.stdout + r.stderr
    assert env.get("VAR_DISK") == "/dev/sdb"


def test_preseed_accepts_a_small_os_disk_only_with_a_data_disk(tmp_path: Path) -> None:
    """The issue's point: the OS disk of a split install holds ESP + STATE +
    both slots (~17 GiB), so 24 GiB is enough with var_disk and is still
    refused without it."""
    r, env = _parse(tmp_path, _BASE + "var_disk: /dev/sdb\n", _sizes(24, 100))
    assert r.returncode == 0, r.stdout + r.stderr
    assert env.get("TARGET_DISK") == "/dev/sda"
    assert env.get("VAR_DISK") == "/dev/sdb"
    alone = tmp_path / "alone"
    alone.mkdir()
    r, env = _parse(alone, _BASE, _sizes(24, 100))
    assert r.returncode != 0
    assert "32 GiB minimum for the A/B partition layout" in r.stdout + r.stderr
    assert "TARGET_DISK" not in env


def test_preseed_refuses_an_os_disk_below_the_split_floor(tmp_path: Path) -> None:
    r, env = _parse(tmp_path, _BASE + "var_disk: /dev/sdb\n", _sizes(19, 100))
    out = r.stdout + r.stderr
    assert r.returncode != 0
    assert "20 GiB minimum for the OS disk of a split install" in out
    assert "TARGET_DISK" not in env


def test_preseed_small_os_disk_with_an_unusable_var_disk_is_not_single_disk(
    tmp_path: Path,
) -> None:
    """The lower floor must never let a small disk through on its own."""
    r, env = _parse(tmp_path, _BASE + "var_disk: /dev/sda\n", _sizes(24, 100))
    assert r.returncode != 0
    assert "TARGET_DISK" not in env


def test_preseed_refuses_var_disk_together_with_mirror_disk(tmp_path: Path) -> None:
    body = _BASE + "mirror_disk: /dev/sdb\nvar_disk: /dev/sdc\n"
    r, _ = _parse(tmp_path, body, f"/dev/sda={64 * _GIB},/dev/sdb={64 * _GIB},/dev/sdc={500 * _GIB}")
    assert r.returncode != 0
    assert "cannot be combined" in r.stdout + r.stderr


# ── _split_var_disk_for: the reinstall's "where is /var" answer ──────


def _stub_box(tmp_path: Path, disks: dict[str, list[tuple[str, str]]]) -> Path:
    """lsblk stub. ``disks`` maps a disk to its (partition, fs label) rows."""
    d = tmp_path / "stub"
    d.mkdir()
    lines = ["#!/bin/sh", 'for a in "$@"; do last="$a"; done', 'case "$*" in']
    lines.append(
        "  *-dnrpo*NAME,TYPE*) "
        + "; ".join(f"echo /dev/{n} disk" for n in disks)
        + "; exit 0 ;;"
    )
    for disk, parts in disks.items():
        names = "; ".join(f"echo {disk}{i + 1}" for i in range(len(parts)))
        lines.append(f"  *-nro\\ NAME*/dev/{disk}) echo {disk}; {names}; exit 0 ;;")
    lines += ["esac", 'case "$last" in']
    for disk, parts in disks.items():
        lines.append(f"  /dev/{disk}) echo {disk}; " + "; ".join(f"echo {disk}{i + 1}" for i in range(len(parts))) + " ;;")
        for i, (_, label) in enumerate(parts):
            lines.append(f"  /dev/{disk}{i + 1}) echo '{label}' ;;")
    lines += ["esac"]
    (d / "lsblk").write_text("\n".join(lines) + "\n")
    (d / "lsblk").chmod(0o755)
    return d


def _run_split(tmp_path: Path, disks: dict, os_disk: str = "/dev/sda") -> str:
    stub = _stub_box(tmp_path, disks)
    script = tmp_path / "run.sh"
    script.write_text(
        "set -uo pipefail\n"
        + extract_fn("_labelled_device_on")
        + "\n"
        + extract_fn("_split_var_disk_for")
        + f'\n_split_var_disk_for {os_disk}\n'
    )
    r = subprocess.run(
        ["bash", str(script)],
        capture_output=True,
        text=True,
        timeout=30,
        env=dict(os.environ, PATH=f"{stub}:{os.environ['PATH']}"),
    )
    assert r.returncode == 0, r.stderr
    return r.stdout.strip()


def test_split_var_disk_found_when_exactly_one_other_disk_holds_var(tmp_path: Path) -> None:
    disks = {
        "sda": [("sda2", "ESP"), ("sda3", "state"), ("sda4", ""), ("sda5", "")],
        "sdb": [("sdb1", "var")],
    }
    assert _run_split(tmp_path, disks) == "/dev/sdb"


def test_split_var_disk_none_on_a_single_disk_install(tmp_path: Path) -> None:
    disks = {"sda": [("sda2", "ESP"), ("sda6", "var")], "sdb": [("sdb1", "")]}
    assert _run_split(tmp_path, disks) == ""


def test_split_var_disk_none_when_two_disks_claim_var(tmp_path: Path) -> None:
    """Two candidates is a guess about which holds the database; refuse."""
    disks = {
        "sda": [("sda2", "ESP")],
        "sdb": [("sdb1", "var")],
        "sdc": [("sdc1", "var")],
    }
    assert _run_split(tmp_path, disks) == ""


def test_split_var_disk_none_when_var_shares_its_disk(tmp_path: Path) -> None:
    """A `var` partition beside other partitions is not our data disk."""
    disks = {
        "sda": [("sda2", "ESP")],
        "sdb": [("sdb1", "var"), ("sdb2", "photos")],
    }
    assert _run_split(tmp_path, disks) == ""


# ── _assert_safe_wipe_target: the data disk has its own floor ────────


def _wipe_guard(
    tmp_path: Path, size_gib: int, floor: str, var_disk: str = "", floor_for: str = ""
) -> subprocess.CompletedProcess:
    stub = tmp_path / "stub"
    stub.mkdir()
    (stub / "blockdev").write_text(f"#!/bin/sh\necho {size_gib * _GIB}\n")
    (stub / "blockdev").chmod(0o755)
    fake_sys = tmp_path / "sys"
    (fake_sys / "block" / "vdb").mkdir(parents=True)
    script = tmp_path / "run.sh"
    script.write_text(
        "set -uo pipefail\n"
        'log() { echo "LOG: $*"; }\n'
        f"MIN_DISK_GIB=32; FULLY_UNATTENDED=1; TARGET_DISK=/dev/vda; VAR_DISK={var_disk}\n"
        '_live_boot_disks() { :; }\n_disk_hazard() { :; }\n'
        '_warn_control_plane_disk_size() { echo "WARNED $*"; }\n'
        'preseed_halt() { echo "HALT: $*"; exit 7; }\n'
        # a whole disk that exists, as far as the guard can tell
        'readlink() { echo "${@: -1}"; }\n'
        + extract_fn("_assert_safe_wipe_target").replace("[ ! -b \"$real\" ]", "false").replace(
            "[ ! -d \"/sys/block/$(basename \"$real\")\" ]", "false"
        )
        + f'\n_assert_safe_wipe_target /dev/vdb "Data disk" {floor} {floor_for!r}\n'
    )
    return subprocess.run(
        ["bash", str(script)],
        capture_output=True,
        text=True,
        timeout=30,
        env=dict(os.environ, PATH=f"{stub}:{os.environ['PATH']}"),
    )


def test_wipe_guard_accepts_a_data_disk_between_the_two_floors(tmp_path: Path) -> None:
    r = _wipe_guard(tmp_path, 24, "20", var_disk="/dev/vdb", floor_for="a separate /var disk")
    assert r.returncode == 0, r.stdout + r.stderr
    # On a split install the control-plane warning is about the data disk,
    # compared against the /var figure, not the whole-disk one.
    assert "WARNED /dev/vdb var" in r.stdout


def test_wipe_guard_does_not_warn_about_the_os_disk_of_a_split_install(tmp_path: Path) -> None:
    """The OS disk holds no /var, so a 24 GiB one is not a DiskPressure risk."""
    r = _wipe_guard(tmp_path, 24, "20", var_disk="/dev/vdc", floor_for="the OS disk")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "WARNED" not in r.stdout


def test_wipe_guard_still_warns_on_a_single_disk_install(tmp_path: Path) -> None:
    r = _wipe_guard(tmp_path, 34, "32")
    assert r.returncode == 0, r.stdout + r.stderr
    assert "WARNED /dev/vdb" in r.stdout
    assert "WARNED /dev/vdb var" not in r.stdout


def test_wipe_guard_refuses_a_data_disk_below_its_floor(tmp_path: Path) -> None:
    r = _wipe_guard(tmp_path, 10, "20", var_disk="/dev/vdb", floor_for="a separate /var disk")
    assert r.returncode == 7, r.stdout + r.stderr
    assert "20 GiB minimum for a separate /var disk" in r.stdout


def test_wipe_guard_refuses_a_split_os_disk_below_its_floor(tmp_path: Path) -> None:
    r = _wipe_guard(tmp_path, 18, "20", var_disk="/dev/vdc", floor_for="the OS disk of a split install")
    assert r.returncode == 7, r.stdout + r.stderr
    assert "20 GiB minimum for the OS disk of a split install" in r.stdout


def test_do_install_holds_a_split_os_disk_to_the_split_floor() -> None:
    body = extract_fn("do_install")
    assert '_assert_safe_wipe_target "$TARGET_DISK" "Target disk" "$SPLIT_OS_DISK_MIN_GIB"' in body


def test_wipe_guard_default_floor_is_unchanged_for_the_os_disk(tmp_path: Path) -> None:
    script_default = _wipe_guard(tmp_path, 24, "32")
    assert script_default.returncode == 7
    assert "32 GiB minimum for the A/B partition layout" in script_default.stdout


# ── the control-plane sizing gate looks at the disk /var is on ───────


def _sizing(tmp_path: Path, fn: str, size_gib: int, kind: str) -> str:
    script = tmp_path / f"{fn}.sh"
    script.write_text(
        "set -uo pipefail\n"
        'log() { echo "LOG: $*"; }\n'
        "ROLE=control-plane; REC_CP_DISK_GIB=40; REC_CP_VAR_DISK_GIB=24; REC_CP_RAM_GIB=8\n"
        "BACKTITLE=x\n"
        f"blockdev() {{ echo {size_gib * _GIB}; }}\n"
        # 16 GiB of RAM, so only the disk can trigger the screen
        "awk() { echo 16777216; }\n"
        'whiptail() { echo "ASKED"; return 1; }\n'
        + extract_fn(fn)
        + (
            f"\n{fn} {size_gib * _GIB} {kind}; echo rc=$?\n"
            if fn == "_control_plane_sizing_ok"
            else f"\n{fn} /dev/x {kind}; echo rc=$?\n"
        )
    )
    r = subprocess.run(["bash", str(script)], capture_output=True, text=True, timeout=30)
    return r.stdout + r.stderr


def test_interactive_sizing_gate_judges_a_data_disk_by_the_var_figure(tmp_path: Path) -> None:
    # 30 GiB of /var is more than a 40 GiB single disk leaves: no screen.
    out = _sizing(tmp_path, "_control_plane_sizing_ok", 30, "var")
    assert "ASKED" not in out and "rc=0" in out, out
    # ...the same 30 GiB as a whole single disk is under-spec.
    out = _sizing(tmp_path, "_control_plane_sizing_ok", 30, "")
    assert "ASKED" in out and "rc=1" in out, out
    # ...and a 20 GiB data disk is under the /var recommendation.
    out = _sizing(tmp_path, "_control_plane_sizing_ok", 20, "var")
    assert "ASKED" in out, out


def test_unattended_sizing_warning_judges_a_data_disk_by_the_var_figure(tmp_path: Path) -> None:
    out = _sizing(tmp_path, "_warn_control_plane_disk_size", 30, "var")
    assert "WARN" not in out, out
    out = _sizing(tmp_path, "_warn_control_plane_disk_size", 20, "var")
    assert "20 GiB /var disk" in out and "recommended 24 GiB" in out, out
    out = _sizing(tmp_path, "_warn_control_plane_disk_size", 30, "")
    assert "recommended 40 GiB" in out, out


def test_role_switch_sizing_on_confirm_checks_the_data_disk() -> None:
    body = extract_fn("_dep_role_sizing")
    assert 'blockdev --getsize64 "$VAR_DISK"' in body
    assert '_control_plane_sizing_ok "$bytes" $kind' in body


# ── pick_disk: a small OS disk needs a data disk ─────────────────────


def _pick(
    tmp_path: Path, sizes: dict[str, int], picks: list[str], var_pick: str, role: str = "appliance"
) -> tuple[subprocess.CompletedProcess, str]:
    """Run the real pick_disk against stubbed disks.

    ``picks`` are the Target Disk menu answers in order (then Back);
    ``var_pick`` is what the stubbed _ask_var_disk chooses ("" = none).
    """
    trace = tmp_path / "trace"
    q = tmp_path / "picks"
    q.write_text("\n".join(picks) + "\n")
    lsblk_rows = "\n".join(f"{d} {g}G model" for d, g in sizes.items())
    case = " ".join(f"/dev/{d}) echo {g * _GIB} ;;" for d, g in sizes.items())
    script = tmp_path / "pick.sh"
    script.write_text(
        "set -uo pipefail\n"
        f"TRACEF={trace}; Q={q}\n"
        'log() { echo "LOG: $*" >> "$TRACEF"; }\n'
        f"MIN_DISK_GIB=32; SPLIT_OS_DISK_MIN_GIB=20; VAR_DISK_MIN_GIB=20; ROLE={role}\n"
        'TARGET_DISK=""; TARGET_DISK_BY_ID=""; VAR_DISK=""; VAR_DISK_BY_ID=""\n'
        'MIRROR_MODE=no; TARGET_DISK2=""; KEEP_VAR=no; BACKTITLE=x\n'
        "_whiptail_width() { echo 88; }\n_ellipsis() { echo \"$1\"; }\n"
        "_live_boot_disks() { :; }\n_disk_wwn() { :; }\n_disk_hazard() { :; }\n"
        "_existing_install_version() { :; }\n_layout_is_on_md() { return 1; }\n"
        "_multipath_maps() { :; }\n_disk_by_id() { :; }\n"
        f"lsblk() {{ printf '%s\\n' '{lsblk_rows}'; }}\n"
        f'blockdev() {{ case "${{@: -1}}" in {case} *) echo 0 ;; esac; }}\n'
        '_ask_mirror_disk() { echo "S mirror" >> "$TRACEF"; return 0; }\n'
        f'_ask_var_disk() {{ echo "S var required=$1" >> "$TRACEF"; VAR_DISK="{var_pick}"; return 0; }}\n'
        '_control_plane_sizing_ok() { echo "S sizing $*" >> "$TRACEF"; return 0; }\n'
        "whiptail() {\n"
        '  local t="" a; for a in "$@"; do case "$prev" in --title) t="$a" ;; esac; prev="$a"; done\n'
        '  echo "W $t" >> "$TRACEF"\n'
        '  if [ "$t" = "Target Disk" ]; then\n'
        '    local p; p=$(head -n1 "$Q"); sed -i 1d "$Q"; [ -n "$p" ] || return 1\n'
        '    echo "$p" >&2; return 0\n'
        "  fi\n"
        "  return 0\n"
        "}\n"
        "prev=''\n"
        + extract_fn("pick_disk")
        + '\npick_disk; echo "rc=$? target=$TARGET_DISK var=$VAR_DISK mirror=$MIRROR_MODE"\n'
    )
    r = subprocess.run(["bash", str(script)], capture_output=True, text=True, timeout=30)
    return r, trace.read_text() if trace.exists() else ""


def test_picker_accepts_a_small_os_disk_with_a_data_disk(tmp_path: Path) -> None:
    r, trace = _pick(tmp_path, {"sda": 24, "sdb": 1000}, ["/dev/sda"], "/dev/sdb")
    assert "rc=0 target=/dev/sda var=/dev/sdb mirror=no" in r.stdout, (r.stdout, r.stderr, trace)
    # The data disk is required, not offered; and no mirror on a small disk.
    assert "S var required=1" in trace
    assert "S mirror" not in trace
    assert "W Disk too small" not in trace


def test_picker_refuses_a_small_os_disk_without_a_data_disk(tmp_path: Path) -> None:
    r, trace = _pick(tmp_path, {"sda": 24, "sdb": 10}, ["/dev/sda"], "")
    assert "W Disk too small" in trace, trace
    # back at the menu, then Back: nothing was chosen
    assert "rc=1" in r.stdout, r.stdout


def test_picker_refuses_an_os_disk_below_the_split_floor(tmp_path: Path) -> None:
    r, trace = _pick(tmp_path, {"sda": 18, "sdb": 1000}, ["/dev/sda"], "/dev/sdb")
    assert "W Disk too small" in trace
    assert "S var" not in trace


def test_picker_single_disk_flow_is_unchanged(tmp_path: Path) -> None:
    r, trace = _pick(tmp_path, {"sda": 64, "sdb": 1000}, ["/dev/sda"], "")
    assert "rc=0 target=/dev/sda var= mirror=no" in r.stdout, (r.stdout, trace)
    assert "S mirror" in trace and "S var required=0" in trace
    assert "S sizing 68719476736" in trace


def test_picker_sizing_gate_runs_against_the_data_disk(tmp_path: Path) -> None:
    r, trace = _pick(tmp_path, {"sda": 24, "sdb": 30}, ["/dev/sda"], "/dev/sdb", role="control-plane")
    assert f"S sizing {30 * _GIB} var" in trace, trace
    assert f"S sizing {24 * _GIB}" not in trace


# ── do_install: layout, mount, label ─────────────────────────────────


def test_os_disk_table_omits_p6_only_for_a_split_install() -> None:
    """The single-disk sgdisk call must be byte-for-byte what it was."""
    assert "_VAR_ARGS=(-n6:0:0 -t6:8310 -c6:var)" in CODE
    assert '[ -n "$VAR_DISK" ] && _VAR_ARGS=()' in CODE
    assert '"${_VAR_ARGS[@]}"' in CODE


def test_data_disk_gets_one_whole_disk_partition_named_var() -> None:
    assert re.search(r"sgdisk -n1:0:0 -t1:8310 \"-c1:\$INSTALL_INCOMPLETE_NAME\" \"\$VAR_DISK\"", CODE)
    assert 'VAR=$(partition_node 1 "$VAR_DISK")' in CODE


def test_fstab_still_mounts_var_by_label() -> None:
    """The image-baseline fstab is the SAME file on a split install: the
    data disk's filesystem is labelled `var`, nothing else changes, and
    every slot's baseline keeps matching."""
    assert "LABEL=var    /var " in INSTALLER.read_text()


def test_split_and_mirror_are_refused_together_at_the_wipe() -> None:
    body = extract_fn("do_install")
    assert 'MIRROR_MODE" = "yes"' in body
    assert "var_disk and mirror_disk cannot be combined" in body


def test_data_disk_is_released_and_checked_like_the_os_disk() -> None:
    body = extract_fn("do_install")
    assert '_assert_target_released "$VAR_DISK"' in body
    assert '_stop_arrays_on "$VAR_DISK"' in body
    assert '_assert_safe_wipe_target "$VAR_DISK" "Data disk" "$VAR_DISK_MIN_GIB"' in body
    assert "a separate /var disk" in body
    # ...and its labels are not "foreign" to the install that owns it.
    assert '"${VAR_DISK:-}"' in body


def test_reinstall_resolves_var_on_the_data_disk() -> None:
    body = extract_fn("do_install")
    assert '[ "$_name" = "var" ] && [ -n "$VAR_DISK" ] && _where="$VAR_DISK"' in body


def test_installer_is_valid_shell() -> None:
    r = subprocess.run(["bash", "-n", str(INSTALLER)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


def test_split_os_floor_covers_the_fixed_partitions() -> None:
    """SPLIT_OS_DISK_MIN_GIB is arithmetic on the sgdisk layout: an OS disk
    at the floor must hold BIOS boot + ESP + STATE + both slots with room for
    the GPT and alignment. Growing a slot without raising the floor fails
    here, not on a customer's 20 GiB disk."""
    from test_data_disk_sizing_doc import _fixed_gib

    m = re.search(r"^SPLIT_OS_DISK_MIN_GIB=(\d+)$", INSTALLER.read_text(), re.M)
    assert m
    floor = int(m.group(1))
    assert floor >= _fixed_gib() + 1, (floor, _fixed_gib())
    parser = re.search(r"^SPLIT_OS_DISK_MIN_GIB = (\d+)$", PARSER.read_text(), re.M)
    assert parser and int(parser.group(1)) == floor
