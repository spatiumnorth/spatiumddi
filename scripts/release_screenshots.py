#!/usr/bin/env python3
"""Release-note screenshots (#5623): the marker, the CI check, the id list.

Every new UI feature in the release notes carries a screenshot, captured from
a seeded demo instance by ``make release-screenshots`` and committed under
``docs/assets/screenshots/releases/<version>/<id>.png``. A changelog bullet
says which one with a marker line, indented under the bullet::

    - **Subnet holds (#4492).** A CIDR can be held for a future project.
      Screenshot: ipam-holds

or, when a bullet has no screen to show (an API, a metric, a form reached by
three clicks), says so and why::

      Screenshot: none — REST and copilot only

``<id>`` is a ``name`` in ``scripts/screenshots/routes.mjs``. ``none`` needs a
reason after a dash. ``make changelog`` folds the line into CHANGELOG.md as an
HTML comment (``<!-- screenshot: ipam-holds -->``), which GitHub does not
render, and ``format_release_notes.py`` turns it into an image in the release
body when the PNG exists at the tag.

Subcommands::

    release_screenshots.py ids VERSION       # route ids the release names, comma-separated
    release_screenshots.py check-pr BASE HEAD  # CI: a UI PR's Added bullets need a marker

``ids`` reads ``changelog.d/`` (release prep not yet run) or the ``## VERSION``
section of CHANGELOG.md (after it). Stdlib only; pinned by
``backend/tests/test_release_screenshots.py``.
"""

from __future__ import annotations

import os
import pathlib
import re
import subprocess
import sys
from typing import NamedTuple

ROOT = pathlib.Path(__file__).resolve().parents[1]
ROUTES = ROOT / "scripts" / "screenshots" / "routes.mjs"

NONE = "none"

_ID = re.compile(r"^[a-z0-9]+(?:-[a-z0-9]+)*$")
# Any line that is meant as a marker, in either spelling: the fragment's
# ``  Screenshot: x`` or the folded ``<!-- screenshot: x -->``.
_TEXT = re.compile(r"^(\s*)screenshot:\s*(.*?)\s*$", re.IGNORECASE)
_COMMENT = re.compile(r"^\s*<!--\s*screenshot:\s*(.*?)\s*-->\s*$", re.IGNORECASE)
_NONE_REASON = re.compile(r"^none\s+[—–-]+\s+(\S.*)$", re.IGNORECASE)
_BULLET = re.compile(r"^- ")
_HEADING = re.compile(r"^###\s+(.+?)\s*$")


class Marker(NamedTuple):
    id: str  # a route id, or NONE
    reason: str  # why there is none; "" for an id


def route_ids(path: pathlib.Path = ROUTES) -> list[str]:
    """Every route ``name`` in routes.mjs: the ids a marker may use.

    A route's ``name`` is the first key of its entry (``  { name: "x", ...`` or
    ``    name: "x",``). The step targets inside ``steps`` also carry a ``name:``
    (an accessible name, ``{ role: "tab", name: "Options" }``) and are not ids.
    """
    return re.findall(
        r"""^(?: {2}\{ | {4})name:\s*["']([^"']+)["']""",
        path.read_text(encoding="utf-8"),
        flags=re.MULTILINE,
    )


def parse_marker(line: str) -> Marker | None:
    """The marker on LINE, None when it is not a marker line.

    Raises ValueError for a marker line that is malformed. A fragment's
    marker must be indented (it belongs to the bullet above); a folded one is
    an HTML comment.
    """
    m = _COMMENT.match(line)
    if m:
        value = m.group(1)
    else:
        t = _TEXT.match(line)
        if not t:
            return None
        if not t.group(1):
            raise ValueError("'Screenshot:' must be indented under its bullet")
        value = t.group(2)
    if value.lower().startswith(NONE):
        r = _NONE_REASON.match(value)
        if not r:
            raise ValueError("'Screenshot: none' needs a reason: 'none — <why>'")
        if "--" in r.group(1) or "-->" in r.group(1):
            raise ValueError("the reason must not contain '--'")
        return Marker(NONE, r.group(1).strip())
    if not _ID.match(value):
        raise ValueError(
            f"{value!r} is not a route id (lower-case words joined by hyphens) " "or 'none — <why>'"
        )
    return Marker(value, "")


def validate(name: str, section_lines: dict[str, list[str]], known: list[str]) -> list[str]:
    """Errors for every marker in a fragment's SECTION_LINES, as ``name:section: ...``.

    A marker must sit inside a bullet, at most one per bullet, and name a
    known route id (or ``none — why``).
    """
    errors: list[str] = []
    for section, lines in section_lines.items():
        in_bullet = False
        seen = False
        for line in lines:
            if _BULLET.match(line):
                in_bullet, seen = True, False
                continue
            try:
                marker = parse_marker(line)
            except ValueError as exc:
                errors.append(f"{name}: '### {section}': {exc}")
                continue
            if marker is None:
                continue
            if not in_bullet:
                errors.append(f"{name}: '### {section}': a Screenshot marker outside a bullet")
            elif seen:
                errors.append(f"{name}: '### {section}': two Screenshot markers on one bullet")
            seen = True
            if marker.id != NONE and marker.id not in known:
                errors.append(
                    f"{name}: '### {section}': unknown screenshot id '{marker.id}'; add it to "
                    f"scripts/screenshots/routes.mjs (known: {', '.join(known)})"
                )
    return errors


def to_comment(line: str) -> str:
    """A fragment's marker line as the HTML comment CHANGELOG.md carries."""
    marker = parse_marker(line)
    if marker is None or _COMMENT.match(line):
        return line
    indent = line[: len(line) - len(line.lstrip())]
    value = marker.id if marker.id != NONE else f"{NONE} — {marker.reason}"
    return f"{indent}<!-- screenshot: {value} -->"


def bullets(lines: list[str]) -> list[list[str]]:
    """Split a section's lines into its bullets (a bullet starts at column 0)."""
    out: list[list[str]] = []
    for line in lines:
        if _BULLET.match(line):
            out.append([line])
        elif out:
            out[-1].append(line)
    return out


def _sections(text: str) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    current: str | None = None
    fenced = False
    for line in text.splitlines():
        if line.lstrip().startswith(("```", "~~~")):
            fenced = not fenced
        m = None if fenced else _HEADING.match(line)
        if m:
            current = m.group(1)
            out.setdefault(current, [])
        elif current is not None:
            out[current].append(line.rstrip())
    return out


def unmarked_added(text: str) -> list[str]:
    """The first line of each ``### Added`` bullet in TEXT with no marker."""
    missing: list[str] = []
    for bullet in bullets(_sections(text).get("Added", [])):
        if not any(_safe_marker(line) for line in bullet[1:]):
            missing.append(bullet[0])
    return missing


def _safe_marker(line: str) -> Marker | None:
    try:
        return parse_marker(line)
    except ValueError:
        return None


def ids_in(text: str) -> list[str]:
    """Route ids named by markers in TEXT (a fragment or a CHANGELOG section), in order."""
    found: list[str] = []
    for line in text.splitlines():
        marker = _safe_marker(line)
        if marker and marker.id != NONE and marker.id not in found:
            found.append(marker.id)
    return found


def release_ids(version: str, root: pathlib.Path = ROOT) -> list[str]:
    """Ids for VERSION: unfolded fragments first, then the CHANGELOG.md section."""
    found: list[str] = []
    frag_dir = root / "changelog.d"
    if frag_dir.is_dir():
        for p in sorted(frag_dir.glob("*.md")):
            if p.name != "README.md":
                found += [i for i in ids_in(p.read_text(encoding="utf-8")) if i not in found]
    changelog = root / "CHANGELOG.md"
    if changelog.is_file():
        # Reuse the release workflow's own section finder (exact match, SemVer-aware).
        sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
        import release_version

        section = release_version.changelog_section(version, changelog.read_text(encoding="utf-8"))
        found += [i for i in ids_in(section) if i not in found]
    return found


# ── The PR check ─────────────────────────────────────────────────────────────

_FRAGMENT = re.compile(r"^changelog\.d/[0-9]+-[a-z0-9]+(?:-[a-z0-9]+)*\.md$")


def touches_ui(name_status: list[str]) -> bool:
    """Does the diff change a page, or add a component? Tests do not count."""
    for row in name_status:
        status, _, path = row.partition("\t")
        if ".test." in path or not path.startswith("frontend/src/"):
            continue
        if path.startswith("frontend/src/pages/"):
            return True
        if path.startswith("frontend/src/components/") and status.startswith("A"):
            return True
    return False


def _key(bullet_line: str) -> str:
    """What identifies a bullet across an edit: its bold title when it has
    one (the fragments' convention), else its first words, lower-cased."""
    line = re.sub(r"\s+", " ", bullet_line).strip().lower()
    title = re.match(r"- \*\*(.+?)\*\*", line)
    return title.group(0) if title else line[:60]


def pr_problems(name_status: list[str], read, read_base=lambda path: "") -> list[str]:
    """Problems for a PR whose ``git diff --name-status`` is NAME_STATUS.

    READ(path) returns a fragment's text at the PR head, READ_BASE(path) at
    its base ("" when it did not exist). Empty unless the PR touches the UI
    and adds or changes a fragment with ``### Added`` bullets that carry no
    marker AND are the PR's own: a bullet already in the base (a typo fixed
    elsewhere in the fragment, a forward-merge bringing older fragments in)
    is not asked for a marker it never had. A PR with no fragment is out of
    scope.
    """
    if not touches_ui(name_status):
        return []
    problems: list[str] = []
    for row in name_status:
        status, _, path = row.partition("\t")
        if status[:1] not in ("A", "M") or not _FRAGMENT.match(path):
            continue
        already = {_key(b) for b in unmarked_added(read_base(path))}
        for bullet in unmarked_added(read(path)):
            if _key(bullet) in already:
                continue
            problems.append(
                f"{path}: this PR changes the UI, and this '### Added' bullet has no screenshot "
                f"marker: {bullet[:90]}"
            )
    return problems


HELP = (
    "Fix: under each such bullet add an indented line\n"
    "    Screenshot: <route-id>\n"
    "where <route-id> is a name in scripts/screenshots/routes.mjs (add a route there if the "
    "page has none; it may declare modules: [...] to switch on), or, when there is no screen "
    "to show,\n"
    "    Screenshot: none — <why>\n"
    "See changelog.d/README.md. The PNG is captured at release prep, not in this PR."
)


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[1] == "ids":
        print(",".join(release_ids(argv[2])))
        return 0
    if len(argv) == 4 and argv[1] == "check-pr":
        base, head = argv[2], argv[3]
        # A release branch carried into main (or into the next release branch)
        # brings every fragment of that release along; each was checked in its
        # own PR, so this one has nothing of its own to ask.
        head_ref = os.environ.get("PR_HEAD_REF", "")
        if head_ref.startswith("release/"):
            print(f"{head_ref} is a release branch: its fragments were checked in their own PRs")
            return 0
        diff = subprocess.run(
            ["git", "diff", "--no-renames", "--name-status", f"{base}...{head}"],
            check=True,
            capture_output=True,
            text=True,
            cwd=ROOT,
        ).stdout.splitlines()

        def read(path: str) -> str:
            return subprocess.run(
                ["git", "show", f"{head}:{path}"],
                check=True,
                capture_output=True,
                text=True,
                cwd=ROOT,
            ).stdout

        def read_base(path: str) -> str:
            shown = subprocess.run(
                ["git", "show", f"{base}:{path}"],
                capture_output=True,
                text=True,
                cwd=ROOT,
            )
            return shown.stdout if shown.returncode == 0 else ""

        problems = pr_problems(diff, read, read_base)
        for p in problems:
            print(f"::error file={p.split(':', 1)[0]}::{p}")
        if problems:
            print(HELP, file=sys.stderr)
            return 1
        print("release-note screenshot markers OK")
        return 0
    print(__doc__, file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv))
