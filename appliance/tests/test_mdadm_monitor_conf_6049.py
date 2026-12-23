"""#6049 — the installer's mdadm.conf must be one ``mdadm --monitor`` accepts.

mdadm 4.4 (trixie) exits 1 with "No mail address or alert command - not
monitoring" on a conf with neither MAILADDR nor PROGRAM. That file reaches
mdmonitor.service from root_B's clone (read before etc.mount) and the daily
mdmonitor-oneshot.service from the overlay upper.

HOW TO RUN (from the repo root):
    python3 -m pytest appliance/tests/test_mdadm_monitor_conf_6049.py -v
"""

from __future__ import annotations

import importlib.machinery
import importlib.util
import os
import shutil
import subprocess
from pathlib import Path

import pytest

from _installer_source import INSTALLER

RECONCILE = Path(__file__).resolve().parents[1] / "mkosi.extra/usr/local/bin/spatium-etc-reconcile"

ARRAY = "ARRAY /dev/md/root_a metadata=1.2 UUID=1:2:3:4"
# What installers before #6049 wrote.
OLD_CONF = (
    "# Written by spatium-install (#999 Part C2).\n"
    "HOMEHOST <ignore>\n"
    "DEVICE partitions\n"
    f"{ARRAY}\n"
)


def _keywords(text: str) -> list[str]:
    return [line.split()[0] for line in text.splitlines() if line.split()]


@pytest.mark.skipif(shutil.which("bash") is None, reason="bash required")
def test_installer_conf_satisfies_the_monitor(tmp_path: Path) -> None:
    end = '} > "$MOUNT/etc/mdadm/mdadm.conf"'
    source = INSTALLER.read_text()
    stop = source.index(end) + len(end)
    block = source[source.rindex("{\n", 0, stop) : stop]
    (tmp_path / "etc/mdadm").mkdir(parents=True)
    script = f"MOUNT={tmp_path}\nmdadm() {{ echo '{ARRAY}'; }}\n{block}\n"
    subprocess.run(["bash", "-c", script], check=True, timeout=30)
    keywords = _keywords((tmp_path / "etc/mdadm/mdadm.conf").read_text())
    assert "MAILADDR" in keywords
    assert "ARRAY" in keywords


def _reconcile():
    loader = importlib.machinery.SourceFileLoader("spatium_etc_reconcile_6049", str(RECONCILE))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    return mod


def _conf(tmp_path: Path, text: str) -> Path:
    conf = tmp_path / "etc/mdadm/mdadm.conf"
    conf.parent.mkdir(parents=True)
    conf.write_text(text)
    return conf


def test_boot_repairs_an_installed_conf_once(tmp_path: Path, monkeypatch) -> None:
    mod = _reconcile()
    conf = _conf(tmp_path, OLD_CONF)
    lower, upper = tmp_path / "lower", tmp_path / "upper"
    lower.mkdir()
    upper.mkdir()
    monkeypatch.setattr(mod, "LOWER", lower)
    monkeypatch.setattr(mod, "UPPER", upper)
    monkeypatch.setattr(mod, "ETC", tmp_path / "etc")
    monkeypatch.setattr(mod, "LIVE_CONFIG_STATE", tmp_path / "live-config")

    assert mod.main([]) == 0
    assert mod.main([]) == 0
    assert conf.read_text() == OLD_CONF + "MAILADDR root\n"


@pytest.mark.parametrize(
    "text",
    [
        OLD_CONF + "MAILADDR ops@example.net\n",
        OLD_CONF + "PROGRAM /usr/local/bin/notify\n",
        "HOMEHOST <system>\n",
    ],
)
def test_boot_leaves_other_confs_alone(tmp_path: Path, text: str) -> None:
    conf = _conf(tmp_path, text)
    assert _reconcile().ensure_mdadm_mailaddr(tmp_path / "etc") is False
    assert conf.read_text() == text


def test_boot_without_a_mirror_creates_nothing(tmp_path: Path) -> None:
    assert _reconcile().ensure_mdadm_mailaddr(tmp_path) is False
    assert not os.path.lexists(tmp_path / "mdadm")
