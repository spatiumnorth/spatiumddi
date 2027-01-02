"""#6247 — an unattended install does not replace SpatiumDDI unasked.

An answer file with ``confirm_wipe: true`` is still there after the reboot
that ends the install, so a machine that boots the DVD first ran it again and
wiped the appliance it had just installed.

The detection is run for real, unprivileged: partition tables written with
``sfdisk`` into sparse files, filesystems with ``mkfs.ext4 -E offset=``, and
the installer's own ``partx`` / ``blkid`` / ``dd`` reading them back.
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from _installer_source import CODE, PARSER, SRC, extract_fn

PATH = os.environ["PATH"] + os.pathsep + "/usr/sbin" + os.pathsep + "/sbin"
TOOLS = ("sfdisk", "partx", "blkid", "mkfs.ext4")
pytestmark = pytest.mark.skipif(
    any(shutil.which(t, path=PATH) is None for t in TOOLS),
    reason="needs sfdisk, partx, blkid and mkfs.ext4",
)

MIB = 2048  # sectors

# GPT name, filesystem label (None: no filesystem), per release.
CURRENT = [("bios_boot", None), ("ESP", None), ("state", "state"),
           ("root_A", "root_a"), ("root_B", "root_b"), ("var", "var")]
NO_STATE = [("bios_boot", None), ("ESP", None), ("root_A", "root_a"),
            ("root_B", "root_b"), ("var", "var")]
FIRST_RELEASE = [("bios_boot", None), ("ESP", None), ("root", "root")]
ARM64 = [("ESP", None), ("state", "state"), ("root_A", "root_a"),
         ("root_B", "root_a"), ("var", "var")]
# Mirror member: our GPT names, md superblocks instead of filesystems.
MIRROR_MEMBER = [("bios_boot", None), ("ESP", None), ("state", None),
                 ("root_A", None), ("root_B", None), ("var", None)]
SPLIT_OS = CURRENT[:-1]
SPLIT_DATA = [("var", "var")]
# Freshly partitioned, install never finished.
HALF = [(("spatium-incomplete" if n == "ESP" else n), l) for n, l in CURRENT]
HALF_DATA = [("spatium-incomplete", "var")]
OTHER = [("EFI System Partition", None), ("root", "cloudimg-rootfs")]


def disk(tmp: Path, parts, name="disk.img") -> Path:
    img = tmp / name
    with open(img, "wb") as fh:
        fh.truncate((len(parts or []) + 2) * 4 * MIB * 512)
    if parts is None:
        return img
    script = "label: gpt\n" + "".join(
        f'start={(i * 4 + 1) * MIB}, size={4 * MIB}, name="{n}"\n'
        for i, (n, _) in enumerate(parts)
    )
    env = {**os.environ, "PATH": PATH}
    subprocess.run(["sfdisk", "-q", str(img)], input=script, text=True, check=True, env=env)
    for i, (_, label) in enumerate(parts):
        if label:
            subprocess.run(
                ["mkfs.ext4", "-q", "-F", "-L", label, "-E",
                 f"offset={(i * 4 + 1) * MIB * 512}", str(img), "4M"],
                check=True, env=env, capture_output=True,
            )
    return img


FNS = ("_spatiumddi_on_disk", "_target_disks_in_use", "_assert_replace_allowed",
       "_copy_to_serial_consoles", "_mark_install_complete")


def bash(tmp: Path, call: str, *, disk_path="", mirror="", var="", keep="no",
         unattended="1", replace="", extra=""):
    # Only what the source has, so the do_install test below still means
    # something against an installer without the check.
    fns = "\n".join(extract_fn(n) for n in FNS if f"\n{n}() {{" in SRC)
    marker = re.search(r"^INSTALL_INCOMPLETE_NAME=.*$", SRC, re.M)
    script = f"""set -uo pipefail
INSTALL_LOG={tmp}/log
{marker.group(0) if marker else ""}
FULLY_UNATTENDED={unattended}
PRESEED_REPLACE_EXISTING={replace!r}
PRESEED_SOURCE=test
TARGET_DISK={str(disk_path)!r}
TARGET_DISK2={str(mirror)!r}
MIRROR_MODE={"yes" if mirror else "no"}
VAR_DISK={str(var)!r}
KEEP_VAR={keep}
log() {{ echo "$*" >> "$INSTALL_LOG"; }}
clear() {{ :; }}
{fns}
{extra}
{call}
"""
    env = {
        **os.environ,
        "PATH": PATH,
        # Never the consoles of the machine running the tests.
        "SPATIUM_CONSOLE_ACTIVE_FILE": str(tmp / "active"),
        "SPATIUM_DEV_DIR": str(tmp),
    }
    return subprocess.run(["bash", "-c", script], capture_output=True, text=True, env=env)


# ── Detection ─────────────────────────────────────────────────────────


@pytest.mark.parametrize(
    "layout",
    [CURRENT, NO_STATE, FIRST_RELEASE, ARM64, MIRROR_MEMBER, SPLIT_OS, SPLIT_DATA],
    ids=["current", "no-state", "first-release", "arm64", "mirror", "split-os",
         "split-data"],
)
def test_every_layout_is_recognised(tmp_path, layout):
    r = bash(tmp_path, '_spatiumddi_on_disk "$TARGET_DISK"', disk_path=disk(tmp_path, layout))
    assert r.returncode == 0, r.stdout + r.stderr
    assert "SpatiumDDI install" in r.stdout


@pytest.mark.parametrize(
    "layout",
    [None, [], OTHER, HALF, HALF_DATA, [("var", "var"), ("home", "home")]],
    ids=["blank", "empty-table", "other-os", "unfinished", "unfinished-data",
         "var-among-others"],
)
def test_no_install_is_not_reported(tmp_path, layout):
    r = bash(tmp_path, '_spatiumddi_on_disk "$TARGET_DISK"', disk_path=disk(tmp_path, layout))
    assert r.returncode == 1, r.stdout + r.stderr


@pytest.mark.skipif(os.geteuid() == 0, reason="root reads a mode-0 file")
def test_an_unreadable_disk_is_not_an_empty_one(tmp_path):
    img = disk(tmp_path, None)
    img.chmod(0)
    r = bash(tmp_path, '_spatiumddi_on_disk "$TARGET_DISK"', disk_path=img)
    assert r.returncode == 2, r.stdout + r.stderr
    r = bash(tmp_path, "_assert_replace_allowed", disk_path=img)
    assert r.returncode == 1
    assert "could not be checked" in r.stdout


# ── The gate ──────────────────────────────────────────────────────────

# do_install up to the first thing after the new check; the other guards
# are stubbed out, and reaching the label check means the wipe was next.
DO_INSTALL = "\n".join(
    [f"{n}() {{ :; }}" for n in ("_assert_install_consistent", "_assert_arch_bootable",
                                 "_assert_safe_wipe_target")]
    + ["_assert_no_foreign_labels() { echo WOULD-WIPE; exit 42; }",
       "SPLIT_OS_DISK_MIN_GIB=20; VAR_DISK_MIN_GIB=20",
       # Cut before the partitioning: the whole function would really run it.
       SRC[SRC.index("\ndo_install() {") : SRC.index("    _assert_admin_user_available\n",
                                                   SRC.index("\ndo_install() {"))] + "}"]
)


def install(tmp: Path, img: Path, **kw):
    kw.setdefault("extra", DO_INSTALL)
    return bash(tmp, "do_install", disk_path=img, **kw)


def test_unattended_over_an_install_stops_and_writes_nothing(tmp_path):
    img = disk(tmp_path, CURRENT)
    before = img.read_bytes()
    r = install(tmp_path, img)
    assert "WOULD-WIPE" not in r.stdout, r.stdout
    assert r.returncode == 1
    assert "nothing written" in r.stdout
    assert str(img) in r.stdout
    assert "replace_existing: true" in r.stdout
    assert "refused" in (tmp_path / "log").read_text()
    assert img.read_bytes() == before


@pytest.mark.parametrize(
    "kw,layout",
    [({"replace": "1"}, CURRENT), ({"unattended": "0"}, CURRENT), ({}, None), ({}, HALF)],
    ids=["replace_existing", "attended", "blank-disk", "retry-after-failure"],
)
def test_the_install_goes_on(tmp_path, kw, layout):
    r = install(tmp_path, disk(tmp_path, layout), **kw)
    assert r.returncode == 42, r.stdout + r.stderr


@pytest.mark.parametrize("role", ["mirror", "var"])
def test_the_other_disks_of_the_answer_file_are_checked(tmp_path, role):
    blank = disk(tmp_path, None, "blank.img")
    held = disk(tmp_path, SPLIT_DATA if role == "var" else MIRROR_MEMBER, "held.img")
    r = install(tmp_path, blank, **{role: held})
    assert r.returncode == 1, r.stdout + r.stderr
    assert f"{held} holds" in r.stdout


def test_a_kept_data_disk_is_not_a_disk_being_written(tmp_path):
    r = bash(tmp_path, "_target_disks_in_use", disk_path=disk(tmp_path, None, "a.img"),
             var=disk(tmp_path, SPLIT_DATA, "b.img"), keep="yes")
    assert r.stdout == ""


def test_the_refusal_reaches_the_serial_console(tmp_path):
    """An unattended machine is often headless; the live medium has ttyS0 too."""
    (tmp_path / "active").write_text("tty0 ttyS0 ttyS9\n")
    for name in ("tty0", "ttyS0"):
        (tmp_path / name).touch()
    r = install(tmp_path, disk(tmp_path, CURRENT))
    assert r.returncode == 1
    serial = (tmp_path / "ttyS0").read_text()
    assert "nothing written" in serial
    assert "replace_existing: true" in serial
    # tty0 is the screen, which has it already; ttyS9 has no node.
    assert (tmp_path / "tty0").read_text() == ""
    assert not (tmp_path / "ttyS9").exists()


def test_the_refusal_stays_on_screen():
    """on_failure must leave before its log tails and log-saving warning."""
    fn = extract_fn("on_failure")
    assert fn.index("EXISTING_INSTALL_HALT") < fn.index("_save_install_logs")


# ── The unfinished-install marker ─────────────────────────────────────


def test_every_fresh_table_carries_the_marker():
    do_install = CODE[CODE.index("\ndo_install() {") :]
    assert not re.search(r"-c2:ESP|-c1:var", do_install)
    assert len(re.findall(r'"-c[12]:\$INSTALL_INCOMPLETE_NAME"', do_install)) == 3
    done = do_install.index('echo "XXX"; echo "100"')
    for call in ('"$TARGET_DISK" 2 ESP', '"$TARGET_DISK2" 2 ESP', '"$VAR_DISK" 1 var'):
        at = do_install.index(f"_mark_install_complete {call}")
        assert do_install.index('umount "$mp"') < at < done


# sgdisk is not on a CI runner; rename with sfdisk as `sgdisk -cN:name` does.
SGDISK = 'sgdisk() { local n="${1#-c}"; sfdisk -q --part-label "$2" "${n%%:*}" "${n#*:}"; }'


def test_finishing_makes_the_disk_count(tmp_path):
    img = disk(tmp_path, HALF)
    r = bash(tmp_path, '_mark_install_complete "$TARGET_DISK" 2 ESP && '
             '_spatiumddi_on_disk "$TARGET_DISK"', disk_path=img, extra=SGDISK)
    assert r.returncode == 0, r.stdout + r.stderr


@pytest.mark.parametrize("stub", ["sgdisk() { return 0; }", "partx() { return 1; }"],
                         ids=["rename-did-nothing", "cannot-read-back"])
def test_a_marker_that_stays_fails_the_install(tmp_path, stub):
    r = bash(tmp_path, '_mark_install_complete "$TARGET_DISK" 2 ESP',
             disk_path=disk(tmp_path, HALF), extra=stub)
    assert r.returncode == 1


# ── The answer-file key ───────────────────────────────────────────────


def parse(tmp: Path, body: str):
    f = tmp / "p.yaml"
    f.write_text("spatium_preseed:\n  role: control-plane\n" + body)
    r = subprocess.run([sys.executable, str(PARSER), str(f), str(tmp / "env"), str(tmp / "sec")],
                       capture_output=True, text=True)
    env = tmp / "env"
    return r, env.read_text() if env.exists() else ""


@pytest.mark.parametrize("value,set_", [("true", True), ("false", False)])
def test_replace_existing_is_parsed(tmp_path, value, set_):
    r, env = parse(tmp_path, f"  replace_existing: {value}\n")
    assert r.returncode == 0, r.stderr
    assert ("PRESEED_REPLACE_EXISTING=" in env) is set_


@pytest.mark.parametrize("value", ["maybe", "1", "", "[true]"])
def test_a_bad_replace_existing_is_refused(tmp_path, value):
    r, _ = parse(tmp_path, f"  replace_existing: {value}\n")
    assert r.returncode == 2
    assert "replace_existing must be a boolean" in r.stderr
