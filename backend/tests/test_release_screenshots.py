"""Release-note screenshots (#5623): the marker, the PR check, the notes.

A changelog bullet cites a screenshot with an indented ``Screenshot: <id>``
line. What matters here: the marker parses (an id, or ``none — why``), a bad
one is refused by ``changelog_assemble.py --check``'s parser, the fold turns
it into an HTML comment, CI's PR check wants a marker on every ``### Added``
bullet of a PR that changes the UI (and only then), the id list for
``make release-screenshots`` comes from fragments or the folded section, and
the release body shows an image when the PNG exists and drops the marker
silently otherwise.
"""

from __future__ import annotations

import importlib.util
import pathlib

import pytest

_REPO_ROOT = pathlib.Path(__file__).resolve().parents[2]
_SCRIPTS = _REPO_ROOT / "scripts"

# The dev container copies only ``backend/`` into the image, so this skips
# there and runs for real in CI, which tests from a full checkout.
pytestmark = pytest.mark.skipif(
    not (_SCRIPTS / "release_screenshots.py").exists(), reason="scripts/ not in this checkout"
)


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name, _SCRIPTS / f"{name}.py")
    assert spec and spec.loader
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


rs = _load("release_screenshots") if (_SCRIPTS / "release_screenshots.py").exists() else None
ca = _load("changelog_assemble") if (_SCRIPTS / "changelog_assemble.py").exists() else None
fmt = _load("format_release_notes") if (_SCRIPTS / "format_release_notes.py").exists() else None

KNOWN = ["dashboard", "e911", "logs"]


# ── The marker ───────────────────────────────────────────────────────────────


def test_marker_forms() -> None:
    assert rs.parse_marker("  Screenshot: e911") == rs.Marker("e911", "")
    assert rs.parse_marker("  <!-- screenshot: e911 -->") == rs.Marker("e911", "")
    assert rs.parse_marker("  Screenshot: none — REST only") == rs.Marker("none", "REST only")
    assert rs.parse_marker("  <!-- screenshot: none — REST only -->") == rs.Marker(
        "none", "REST only"
    )
    assert rs.parse_marker("  Screenshot: none - ascii dash works") is not None
    assert rs.parse_marker("  Body text that is not a marker.") is None


@pytest.mark.parametrize(
    "line",
    [
        "Screenshot: e911",  # not indented: it is not under a bullet
        "  Screenshot: none",  # no reason
        "  Screenshot: none —",  # empty reason
        "  Screenshot: E911 page",  # not an id
        "  Screenshot:",  # empty
        "  Screenshot: none — a --> b",  # would close the HTML comment early
    ],
)
def test_malformed_marker_is_refused(line: str) -> None:
    with pytest.raises(ValueError):
        rs.parse_marker(line)


def test_routes_mjs_ids_are_listed() -> None:
    ids = rs.route_ids()
    assert "dashboard" in ids and "e911" in ids
    assert len(ids) == len(set(ids)), "duplicate route names overwrite each other's PNG"
    # Step targets carry ``name:`` too (an accessible name); they are not ids.
    assert "Options" not in ids and "Data" not in ids
    assert "dns-zone-apply-template" in ids and "ipam-block-holds" in ids


# ── The fragment check ───────────────────────────────────────────────────────


def _frag(body: str) -> str:
    return f"### Added\n\n{body}\n"


def test_check_accepts_known_id_and_none() -> None:
    ca.parse_fragment("1-a.md", _frag("- **A (#1).** x\n  Screenshot: logs"))
    ca.parse_fragment("2-a.md", _frag("- **A (#2).** x\n  Screenshot: none — API only"))


def test_check_names_an_unknown_id() -> None:
    with pytest.raises(ca.FragmentError, match="unknown screenshot id 'nope'"):
        ca.parse_fragment("1-a.md", _frag("- **A (#1).** x\n  Screenshot: nope"))


def test_check_refuses_two_markers_on_one_bullet() -> None:
    with pytest.raises(ca.FragmentError, match="two Screenshot markers"):
        ca.parse_fragment("1-a.md", _frag("- **A.** x\n  Screenshot: logs\n  Screenshot: e911"))


def test_check_refuses_a_marker_outside_a_bullet() -> None:
    with pytest.raises(ca.FragmentError, match="outside a bullet"):
        ca.parse_fragment("1-a.md", _frag("  Screenshot: logs"))


def test_the_fold_writes_an_html_comment() -> None:
    changelog = "# Changelog\n\n## Unreleased\n\n### Added\n\n- old\n\n## 1.0.0\n"
    frag = _frag("- **A (#1).** x\n  Screenshot: logs\n- **B (#2).** y\n  Screenshot: none — API")
    out = ca.assemble(changelog, [("1-a.md", frag)])
    assert "  <!-- screenshot: logs -->" in out
    assert "  <!-- screenshot: none — API -->" in out
    assert "Screenshot: " not in out
    # The folded form reads back as the same markers.
    assert rs.ids_in(out) == ["logs"]


def test_every_checked_in_fragment_passes() -> None:
    assert ca.main(["--check"]) == 0


# ── The PR check ─────────────────────────────────────────────────────────────

PAGE = "M\tfrontend/src/pages/LogsPage.tsx"
FRAG = "A\tchangelog.d/9-new.md"


def _problems(rows: list[str], text: str) -> list[str]:
    return rs.pr_problems(rows, lambda path: text)


def test_ui_change_with_unmarked_added_bullet_fails_naming_the_fragment() -> None:
    probs = _problems([PAGE, FRAG], _frag("- **New thing (#9).** x\n  more"))
    assert len(probs) == 1
    assert "changelog.d/9-new.md" in probs[0] and "New thing" in probs[0]


def test_each_added_bullet_needs_its_own_marker() -> None:
    text = _frag("- **A.** x\n  Screenshot: logs\n\n- **B.** y")
    probs = _problems([PAGE, FRAG], text)
    assert len(probs) == 1 and "**B.**" in probs[0]


def test_marked_bullets_pass_including_none() -> None:
    text = _frag("- **A.** x\n  Screenshot: logs\n- **B.** y\n  Screenshot: none — API")
    assert _problems([PAGE, FRAG], text) == []


def test_only_added_bullets_are_checked() -> None:
    text = "### Fixed\n\n- **Fix (#9).** x\n"
    assert _problems([PAGE, FRAG], text) == []


def test_pr_without_a_fragment_is_out_of_scope() -> None:
    assert _problems([PAGE], _frag("- **A.** x")) == []


def test_pr_that_does_not_touch_the_ui_is_out_of_scope() -> None:
    rows = ["M\tbackend/app/main.py", FRAG, "M\tfrontend/src/pages/Logs.test.tsx"]
    assert _problems(rows, _frag("- **A.** x")) == []


def test_a_new_component_counts_as_ui_but_an_edited_one_does_not() -> None:
    assert rs.touches_ui(["A\tfrontend/src/components/Foo.tsx"])
    assert not rs.touches_ui(["M\tfrontend/src/components/Foo.tsx"])


def test_a_bullet_the_base_already_had_is_not_asked_for_a_marker() -> None:
    # A typo fixed elsewhere in the fragment, or a forward-merge bringing an
    # older fragment in: the bullet was unmarked before this PR and still is.
    base = _frag("- **Old thing (#9).** the original wording")
    head = _frag("- **Old thing (#9).** the original wording, typo fixed")
    rows = [PAGE, "M\tchangelog.d/9-new.md"]
    assert rs.pr_problems(rows, lambda path: head, lambda path: base) == []


def test_a_new_bullet_in_an_edited_fragment_is_still_asked() -> None:
    base = _frag("- **Old thing (#9).** x")
    head = _frag("- **Old thing (#9).** x\n- **Brand new (#9).** y")
    rows = [PAGE, "M\tchangelog.d/9-new.md"]
    probs = rs.pr_problems(rows, lambda path: head, lambda path: base)
    assert len(probs) == 1 and "Brand new" in probs[0]


def test_a_release_branch_head_is_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    # release/X carried into main: no git needed, nothing of its own to check.
    monkeypatch.setenv("PR_HEAD_REF", "release/1.1.0")
    assert rs.main(["release_screenshots.py", "check-pr", "nope", "nope"]) == 0


def test_a_deleted_fragment_is_ignored() -> None:
    assert _problems([PAGE, "D\tchangelog.d/9-new.md"], _frag("- **A.** x")) == []


# ── make release-screenshots: the ids ────────────────────────────────────────


def test_release_ids_from_fragments(tmp_path: pathlib.Path) -> None:
    d = tmp_path / "changelog.d"
    d.mkdir()
    (d / "README.md").write_text("Screenshot: ignored\n")
    (d / "1-a.md").write_text(_frag("- **A.** x\n  Screenshot: logs"))
    (d / "2-b.md").write_text(
        _frag("- **B.** x\n  Screenshot: e911\n- **C.** y\n  Screenshot: none — API")
    )
    (d / "3-c.md").write_text(_frag("- **D.** x\n  Screenshot: logs"))
    assert rs.release_ids("1.1.0", tmp_path) == ["logs", "e911"]


def test_release_ids_from_the_folded_section(tmp_path: pathlib.Path) -> None:
    (tmp_path / "CHANGELOG.md").write_text(
        "# Changelog\n\n## 1.1.0 — 2026-12-18\n\n### Added\n\n- **A.** x\n"
        "  <!-- screenshot: e911 -->\n\n## 1.0.0 — 2026-11-20\n\n### Added\n\n- **B.** y\n"
        "  <!-- screenshot: logs -->\n"
    )
    assert rs.release_ids("1.1.0", tmp_path) == ["e911"]


# ── The release body ─────────────────────────────────────────────────────────

NOTES = (
    "### Added\n\n- **Subnet holds (#4492).** A CIDR can\n  be held.\n"
    "  <!-- screenshot: dashboard -->\n- **Other (#1).** Body.\n  Screenshot: none — API\n"
    "- **Missing (#2).** Body\n  Screenshot: logs\n"
)


def _tree(tmp_path: pathlib.Path, version: str, *ids: str) -> pathlib.Path:
    d = tmp_path / "docs" / "assets" / "screenshots" / "releases" / version
    d.mkdir(parents=True)
    for i in ids:
        (d / f"{i}.png").write_bytes(b"png")
    return tmp_path


def test_marker_becomes_an_image_when_the_png_exists(
    tmp_path: pathlib.Path, capsys: pytest.CaptureFixture[str]
) -> None:
    image = fmt.screenshot_images("1.1.0", "o/r", _tree(tmp_path, "1.1.0", "dashboard"))
    out = fmt.transform(NOTES, image)
    assert (
        "![Subnet holds (#4492)](https://raw.githubusercontent.com/o/r/1.1.0/"
        "docs/assets/screenshots/releases/1.1.0/dashboard.png)"
    ) in out
    assert "- **Subnet holds (#4492).** A CIDR can be held.\n" in out
    # ``none`` is dropped silently; a missing PNG is dropped with a warning.
    assert out.count("![") == 1
    assert "screenshot" not in out.lower().replace("screenshots/releases", "")
    err = capsys.readouterr().err
    assert err.count("::warning::") == 1 and "'logs'" in err


def test_a_prerelease_tag_finds_the_release_directory(tmp_path: pathlib.Path) -> None:
    image = fmt.screenshot_images("1.1.0-rc.2", "o/r", _tree(tmp_path, "1.1.0", "dashboard"))
    out = fmt.transform(NOTES, image)
    assert "/1.1.0-rc.2/docs/assets/screenshots/releases/1.1.0/dashboard.png" in out


def test_markers_are_dropped_without_a_screenshots_tag() -> None:
    out = fmt.transform(NOTES)
    assert "![" not in out and "screenshot" not in out.lower()
    assert "- **Missing (#2).** Body\n" in out


def test_the_marker_never_leaks_into_a_condensed_body() -> None:
    out = fmt.condense(fmt.transform(NOTES), 60)
    assert "screenshot" not in out.lower()
