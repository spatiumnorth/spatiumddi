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


def test_preseed_does_not_apply_the_os_floor_to_the_data_disk(tmp_path: Path) -> None:
    """20 GiB is below the 32 GiB OS-disk floor and must still be accepted
    as a data disk; the OS disk keeps its own floor."""
    r, _ = _parse(tmp_path, _BASE + "var_disk: /dev/sdb\n", _sizes(31, 100))
    assert r.returncode != 0
    assert "target_disk" in r.stdout + r.stderr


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


def _wipe_guard(tmp_path: Path, size_gib: int, floor: str) -> subprocess.CompletedProcess:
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
        "MIN_DISK_GIB=32; FULLY_UNATTENDED=1; TARGET_DISK=/dev/vda\n"
        '_live_boot_disks() { :; }\n_disk_hazard() { :; }\n'
        '_warn_control_plane_disk_size() { echo WARNED; }\n'
        'preseed_halt() { echo "HALT: $*"; exit 7; }\n'
        # a whole disk that exists, as far as the guard can tell
        'readlink() { echo /dev/vdb; }\n'
        + extract_fn("_assert_safe_wipe_target").replace("[ ! -b \"$real\" ]", "false").replace(
            "[ ! -d \"/sys/block/$(basename \"$real\")\" ]", "false"
        )
        + f'\n_assert_safe_wipe_target /dev/vdb "Data disk" {floor}\n'
    )
    return subprocess.run(
        ["bash", str(script)],
        capture_output=True,
        text=True,
        timeout=30,
        env=dict(os.environ, PATH=f"{stub}:{os.environ['PATH']}"),
    )


def test_wipe_guard_accepts_a_data_disk_between_the_two_floors(tmp_path: Path) -> None:
    r = _wipe_guard(tmp_path, 24, "20")
    assert r.returncode == 0, r.stdout + r.stderr
    # The control-plane sizing warning is about the OS layout, not /var.
    assert "WARNED" not in r.stdout


def test_wipe_guard_refuses_a_data_disk_below_its_floor(tmp_path: Path) -> None:
    r = _wipe_guard(tmp_path, 10, "20")
    assert r.returncode == 7, r.stdout + r.stderr
    assert "20 GiB minimum for a separate /var disk" in r.stdout


def test_wipe_guard_default_floor_is_unchanged_for_the_os_disk(tmp_path: Path) -> None:
    script_default = _wipe_guard(tmp_path, 24, "32")
    assert script_default.returncode == 7
    assert "32 GiB minimum for the A/B partition layout" in script_default.stdout


# ── do_install: layout, mount, label ─────────────────────────────────


def test_os_disk_table_omits_p6_only_for_a_split_install() -> None:
    """The single-disk sgdisk call must be byte-for-byte what it was."""
    assert "_VAR_ARGS=(-n6:0:0 -t6:8310 -c6:var)" in CODE
    assert '[ -n "$VAR_DISK" ] && _VAR_ARGS=()' in CODE
    assert '"${_VAR_ARGS[@]}"' in CODE


def test_data_disk_gets_one_whole_disk_partition_named_var() -> None:
    assert re.search(r"sgdisk -n1:0:0 -t1:8310 -c1:var \"\$VAR_DISK\"", CODE)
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
    # ...and its labels are not "foreign" to the install that owns it.
    assert '"${VAR_DISK:-}"' in body


def test_reinstall_resolves_var_on_the_data_disk() -> None:
    body = extract_fn("do_install")
    assert '[ "$_name" = "var" ] && [ -n "$VAR_DISK" ] && _where="$VAR_DISK"' in body


def test_installer_is_valid_shell() -> None:
    r = subprocess.run(["bash", "-n", str(INSTALLER)], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
