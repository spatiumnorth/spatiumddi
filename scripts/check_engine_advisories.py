#!/usr/bin/env python3
"""Does a DNS or DHCP engine we ship have a known, fixed security problem?

Two things are asked about, every day (.github/workflows/engine-advisories.yml):

* the pins in ``versions.json``: the lowest version a build may use;
* the images of the latest release, the ones people pull. An image that was
  built before a fix keeps the old package, whatever the pin says since.

Where the answer comes from:

* PowerDNS and dnsdist: the PowerDNS project's own status for each version,
  a TXT record under ``security-status.secpoll.powerdns.com`` (``1 OK``,
  ``2`` upgrade recommended, ``3 Upgrade now, see <advisory>``). It is the
  source PowerDNS itself asks at start-up, and it is right on the day of an
  advisory, when Alpine's database and the CVE feeds can still say nothing.
* every Alpine-packaged engine: Alpine's security database, which lists the
  package version each CVE was fixed in.
* everything in the released images: Trivy's reports, when given (``--trivy``).

Technitium publishes no list a program can read, so it is named as not checked
here; the weekly pin check still reports a newer release.

Exit codes:
  0  nothing known
  1  at least one finding (the list is printed)
  3  something could not be checked and nothing was found. Never 0: "could not
     tell" must not read as "clean" (#1030).

Stdlib only, plus ``dig`` and ``docker``. Nothing here runs in the product.
"""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys
import urllib.request
from collections.abc import Callable, Iterable
from typing import Any, NamedTuple

ROOT = pathlib.Path(__file__).resolve().parent.parent
REGISTRY = "ghcr.io/spatiumnorth"

EXIT_CLEAN, EXIT_AFFECTED, EXIT_UNKNOWN = 0, 1, 3


class Engine(NamedTuple):
    package: str  # the Alpine package, and its name in Alpine's database
    image: str  # the image that runs it
    repository: str  # the Alpine repository it is in
    pins: tuple[str, ...]  # its components in versions.json
    secpoll: str | None = None  # its name in PowerDNS's status zone
    branch: str | None = None  # the Alpine branch, where not that of the image


ENGINES = (
    Engine("bind", "dns-bind9", "main", ("bind", "bind-ubi")),
    Engine("pdns", "dns-powerdns", "community", ("pdns",), "auth"),
    Engine("dnsdist", "dns-dnsdist", "community", ("dnsdist",), "dnsdist"),
    # Installed from v3.25 on a 3.24 image: see the Kea Dockerfile.
    Engine("kea", "dhcp-kea", "main", ("kea", "kea-ubi"), None, "3.25"),
)


class Unknown(Exception):
    """A source could not be read, so it says nothing either way."""


def version_key(text: str) -> tuple[tuple[int, ...], int]:
    """``9.20.30-r1`` as ``((9, 20, 30), 1)``; without ``-rN`` (our own UBI
    builds) the package release is the highest, since Alpine's rebuilds of the
    same upstream version do not concern them."""
    match = re.match(r"(\d+(?:\.\d+)*)[^-]*(?:-r(\d+))?$", text.strip())
    if match is None:
        raise Unknown(f"{text!r} is not a version")
    release = int(match[2]) if match[2] is not None else sys.maxsize
    return tuple(int(part) for part in match[1].split(".")), release


def secpoll_finding(answer: str, name: str) -> str | None:
    """What PowerDNS says about this version, or None for OK."""
    match = re.match(r'"?([0-3])\s+(.*?)"?$', answer.strip())
    if match is None or match[1] == "0":
        raise Unknown(f"PowerDNS gave no status for {name} ({answer.strip() or 'no answer'})")
    return None if match[1] == "1" else match[2]


def secdb_findings(database: dict[str, Any], package: str, installed: str) -> list[str]:
    """The CVEs Alpine fixed in a later version of ``package`` than this one."""
    for entry in database.get("packages", []):
        if entry["pkg"]["name"] == package:
            have = version_key(installed)
            return [
                f"{', '.join(cves)}: fixed in {fixed}"
                for fixed, cves in entry["pkg"]["secfixes"].items()
                # "0" means that no version of the package was ever affected.
                if fixed != "0" and version_key(fixed) > have
            ]
    raise Unknown(f"{package} is not in Alpine's security database")


def trivy_findings(report: dict[str, Any]) -> list[str]:
    if "Results" not in report:
        raise Unknown("not a Trivy report")
    return sorted(
        {
            f"{v['Severity']} {v['VulnerabilityID']} in {v['PkgName']} "
            f"{v['InstalledVersion']}: fixed in {v.get('FixedVersion') or '-'}"
            for result in report["Results"] or []
            for v in result.get("Vulnerabilities") or []
        }
    )


# ── reading the sources ────────────────────────────────────────────────────────


def ask_secpoll(name: str) -> str:
    query = f"{name}.security-status.secpoll.powerdns.com"
    try:
        done = subprocess.run(  # noqa: S603 — fixed argv
            ["dig", "+short", "+time=5", "+tries=3", "TXT", query],  # noqa: S607
            capture_output=True,
            text=True,
            timeout=60,
            check=True,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise Unknown(f"cannot ask PowerDNS about {name}: {exc}") from exc
    return done.stdout


def read_secdb(branch: str, repository: str) -> dict[str, Any]:
    url = f"https://secdb.alpinelinux.org/v{branch}/{repository}.json"
    request = urllib.request.Request(url, headers={"User-Agent": "spatiumddi-engine-advisories"})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:  # noqa: S310 — https above
            return dict(json.load(response))
    except Exception as exc:  # noqa: BLE001 — every failure is "could not tell"
        raise Unknown(f"cannot read {url}: {type(exc).__name__}: {exc}") from exc


def installed_version(image: str, package: str) -> str:
    """The version in a published image, asked of the image itself."""
    try:
        done = subprocess.run(  # noqa: S603 — fixed argv
            ["docker", "run", "--rm", "--network", "none", "--entrypoint", "apk"]  # noqa: S607
            + [image, "list", "--installed", package],
            capture_output=True,
            text=True,
            timeout=600,
            check=True,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        detail = getattr(exc, "stderr", "") or str(exc)
        raise Unknown(f"cannot read {package} from {image}: {detail.strip()[-200:]}") from exc
    match = re.search(rf"^{re.escape(package)}-(\d\S*)", done.stdout, re.M)
    if match is None:
        raise Unknown(f"{image} has no package {package}")
    return match[1]


# ── the check ──────────────────────────────────────────────────────────────────


def check(
    manifest: dict[str, Any],
    tag: str | None,
    trivy: Iterable[pathlib.Path] = (),
    *,
    secpoll: Callable[[str], str] = ask_secpoll,
    secdb: Callable[[str, str], dict[str, Any]] = read_secdb,
    installed: Callable[[str, str], str] = installed_version,
) -> tuple[list[tuple[str, str]], list[str], list[str]]:
    """``(findings, unknown, checked)``; a finding is (what, which problem)."""
    components = manifest["components"]
    findings: list[tuple[str, str]] = []
    unknown: list[str] = []
    checked: list[str] = []

    for engine in ENGINES:
        subjects: list[tuple[str, str]] = []
        for pin in engine.pins:
            subjects.append((f"`versions.json`: {pin}", str(components[pin]["version"])))
        if tag is not None:
            image = f"{REGISTRY}/{engine.image}:{tag}"
            try:
                subjects.append((f"`{image}`", installed(image, engine.package)))
            except Unknown as exc:
                unknown.append(str(exc))
        for where, version in subjects:
            subject = f"{where} {version}"
            try:
                if engine.secpoll:
                    name = f"{engine.secpoll}-{version.partition('-r')[0]}"
                    if said := secpoll_finding(secpoll(name), name):
                        findings.append((subject, said))
                branch = engine.branch or str(components["alpine"]["version"])
                database = secdb(branch, engine.repository)
                for problem in secdb_findings(database, engine.package, version):
                    findings.append((subject, problem))
                checked.append(subject)
            except Unknown as exc:
                unknown.append(f"{subject}: {exc}")

    for path in trivy:
        try:
            for problem in trivy_findings(json.loads(path.read_text(encoding="utf-8"))):
                findings.append((f"`{REGISTRY}/{path.stem}:{tag}`", problem))
            checked.append(f"every package in `{path.stem}:{tag}`")
        except (OSError, ValueError, Unknown) as exc:
            unknown.append(f"{path.name}: {exc}")
    return findings, unknown, checked


def render(
    findings: list[tuple[str, str]], unknown: list[str], checked: list[str]
) -> tuple[str, int]:
    lines: list[str] = []
    if findings:
        lines += ["| Where | Problem |", "|---|---|"]
        lines += [f"| {where} | {problem} |" for where, problem in findings]
    else:
        lines.append("No known problem that has a fix.")
    lines.append("")
    if unknown:
        lines += ["**Could not be checked:**", "", *(f"- {u}" for u in unknown), ""]
    lines += ["Checked:", "", *(f"- {c}" for c in checked), ""]
    lines += ["Not checked here: Technitium publishes no list that a program can read.", ""]
    lines.append(f"RESULT affected={len(findings)} unknown={len(unknown)} checked={len(checked)}")
    code = EXIT_AFFECTED if findings else EXIT_UNKNOWN if unknown else EXIT_CLEAN
    return "\n".join(lines), code


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=(__doc__ or "").splitlines()[0], allow_abbrev=False
    )
    parser.add_argument("--manifest", type=pathlib.Path, default=ROOT / "versions.json")
    parser.add_argument("--tag", help="also look inside the published images of this tag")
    parser.add_argument(
        "--trivy", type=pathlib.Path, nargs="*", default=[], help="Trivy JSON, <image>.json each"
    )
    args = parser.parse_args(argv)
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    text, code = render(*check(manifest, args.tag, args.trivy))
    print(text)
    return code


if __name__ == "__main__":
    sys.exit(main())
