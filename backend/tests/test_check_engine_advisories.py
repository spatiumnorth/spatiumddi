"""The daily check of the DNS and DHCP engines against their advisories.

Offline: the three sources are stand-ins. What matters most is that a source
that cannot be read is never taken for "nothing known".
"""

from __future__ import annotations

import importlib.util
import json
import pathlib
import sys
import types
from typing import Any

import pytest

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
_SCRIPT = _REPO_ROOT / "scripts" / "check_engine_advisories.py"

pytestmark = pytest.mark.skipif(
    not _SCRIPT.exists(), reason="scripts/ not present in this checkout"
)

_NOW = {"bind": "9.20.30-r0", "pdns": "5.0.10-r0", "dnsdist": "2.0.12-r0", "kea": "3.2.1-r1"}
_MANIFEST = {
    "components": {
        "alpine": {"version": "3.24"},
        "bind-ubi": {"version": "9.20.30"},
        "kea-ubi": {"version": "3.2.1"},
        **{name: {"version": version} for name, version in _NOW.items()},
    }
}
_SECDB = {
    "packages": [
        {"pkg": {"name": "bind", "secfixes": {"0": ["CVE-0"], "9.20.30-r0": ["CVE-1", "CVE-2"]}}},
        {"pkg": {"name": "pdns", "secfixes": {"4.0.5-r0": ["CVE-3"]}}},
        {"pkg": {"name": "dnsdist", "secfixes": {}}},
        {"pkg": {"name": "kea", "secfixes": {"3.0.3-r0": ["CVE-4"]}}},
    ]
}


@pytest.fixture(scope="module")
def chk() -> types.ModuleType:
    spec = importlib.util.spec_from_file_location("check_engine_advisories", _SCRIPT)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


def _check(chk: types.ModuleType, trivy: Any = (), **instead: Any) -> tuple[Any, int]:
    sources: dict[str, Any] = {
        "secpoll": lambda _name: '"1 OK"\n',
        "secdb": lambda _branch, _repository: _SECDB,
        "installed": lambda _image, package: _NOW[package],
    }
    result = chk.check(_MANIFEST, "latest", trivy, **(sources | instead))
    return result, chk.render(*result)[1]


def test_nothing_known(chk: types.ModuleType) -> None:
    (findings, unknown, checked), code = _check(chk)
    assert (findings, unknown, code) == ([], [], 0)
    assert len(checked) == 10  # six pins and four images


def test_an_image_from_before_the_fix_is_found_though_the_pin_is_right(
    chk: types.ModuleType,
) -> None:
    old = _NOW | {"bind": "9.20.29-r3"}
    (findings, _, _), code = _check(chk, installed=lambda _image, package: old[package])
    assert code == 1
    assert findings == [
        ("`ghcr.io/spatiumnorth/dns-bind9:latest` 9.20.29-r3", "CVE-1, CVE-2: fixed in 9.20.30-r0")
    ]


def test_the_status_powerdns_gives_a_version(chk: types.ModuleType) -> None:
    def secpoll(name: str) -> str:
        return '"3 Upgrade now, see https://x.test/a"' if name == "dnsdist-2.0.12" else '"1 OK"'

    (findings, _, _), code = _check(chk, secpoll=secpoll)
    assert code == 1
    assert {problem for _, problem in findings} == {"Upgrade now, see https://x.test/a"}
    assert len(findings) == 2  # the pin and the image


@pytest.mark.parametrize("answer", ["", '"0 Unknown"', "garbage"])
def test_no_status_is_not_ok(chk: types.ModuleType, answer: str) -> None:
    (findings, unknown, _), code = _check(chk, secpoll=lambda _name: answer)
    assert (findings, code) == ([], 3)
    assert len(unknown) == 4


@pytest.mark.parametrize("source", ["secpoll", "secdb", "installed"])
def test_a_source_that_cannot_be_read_is_never_clean(chk: types.ModuleType, source: str) -> None:
    def down(*_args: str) -> None:
        raise chk.Unknown("no answer")

    (findings, unknown, _), code = _check(chk, **{source: down})
    assert (findings, code) == ([], 3)
    assert unknown


def test_an_engine_missing_from_alpines_database_is_not_clean(chk: types.ModuleType) -> None:
    _, code = _check(chk, secdb=lambda _branch, _repository: {"packages": []})
    assert code == 3


def test_kea_is_looked_up_on_the_branch_it_is_installed_from(chk: types.ModuleType) -> None:
    asked = set()

    def secdb(branch: str, repository: str) -> Any:
        asked.add((branch, repository))
        return _SECDB

    _check(chk, secdb=secdb)
    assert asked == {("3.24", "main"), ("3.24", "community"), ("3.25", "main")}


def test_trivy_reports(chk: types.ModuleType, tmp_path: pathlib.Path) -> None:
    vulnerability = {
        "Severity": "HIGH",
        "VulnerabilityID": "CVE-9",
        "PkgName": "stdlib",
        "InstalledVersion": "1.0",
        "FixedVersion": "1.1",
    }
    good = tmp_path / "dhcp-kea.json"
    good.write_text(json.dumps({"Results": [{"Vulnerabilities": [vulnerability]}, {}]}))
    (findings, _, _), code = _check(chk, [good])
    assert code == 1
    assert findings == [
        ("`ghcr.io/spatiumnorth/dhcp-kea:latest`", "HIGH CVE-9 in stdlib 1.0: fixed in 1.1")
    ]

    for text in ("{}", "not json"):
        good.write_text(text)
        (findings, unknown, _), code = _check(chk, [good])
        assert (findings, len(unknown), code) == ([], 1, 3)


def test_package_releases_order_and_ubi_builds_ignore_them(chk: types.ModuleType) -> None:
    key = chk.version_key
    assert key("9.20.9-r5") < key("9.20.30-r0") < key("9.20.30-r1") < key("9.20.30")
    assert key("9.11.0_p5-r0") < key("9.20.30-r0")
    with pytest.raises(chk.Unknown):
        key("latest")


def test_every_engine_has_its_pins_and_its_image(chk: types.ModuleType) -> None:
    components = json.loads((_REPO_ROOT / "versions.json").read_text())["components"]
    images = {i["image"] for i in json.loads((_REPO_ROOT / ".github/images.json").read_text())}
    for engine in chk.ENGINES:
        assert set(engine.pins) <= components.keys()
        assert engine.image in images
