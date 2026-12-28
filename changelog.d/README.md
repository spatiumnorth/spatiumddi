# Changelog fragments

Do not edit `CHANGELOG.md` in a pull request. Add one file here instead.
Every PR used to insert its entry at the same spot under `## Unreleased`,
so any two open PRs conflicted, and the merge queue removes a PR that
conflicts with the one ahead of it.

Name the file `<issue>-<slug>.md`: the issue number, then a few
lower-case words joined by hyphens, for example
`2431-merge-queue-fragments.md`. Write it exactly as the entry would read
under `## Unreleased`, starting with a `### <Section>` heading:

```markdown
### Fixed

- **One-line summary (#2431).** Body, hard-wrapped at ~70 characters
  like the rest of CHANGELOG.md.

### Migrations

- `abcdef012345` — #2431, what the migration does.
```

Sections: `Highlights`, `Added`, `Changed`, `Deprecated`, `Removed`, `Fixed`,
`Security`, `Migrations`, `Breaking`. One fragment may use several.
Indent wrapped lines as in CHANGELOG.md: a line starting with `#` in
column 0 is refused, because the release-notes formatter reads it as a
heading. Lines inside a fenced code block are left alone.

**Highlights.** Every release opens with `### Highlights`: the three to
eight changes a reader should not miss, such as a search that got 30 times
faster or a wait that is gone. When your change is one of them, add the
section to your fragment, next to its normal entry:

```markdown
### Highlights

- **Searching IP addresses is about 30 times faster on a large install
  (#6821).** With 300,000 addresses a full host name took about 1.5
  seconds and now takes about 0.05, on a virtual test machine.
```

Say what the reader notices, in plain words, and give figures only when
they were measured, with what they were measured on. Release prep picks,
orders and trims the list, and `release.yml` refuses a final release
without one.

**Screenshots (#5623).** Every new UI feature in the release notes has a
screenshot. Under each `### Added` bullet, add an indented line naming the
route that shows it:

```markdown
- **Subnet holds (#4492).** A CIDR can be held for a future project.
  Screenshot: ipam-block-holds
```

`<route-id>` is a `name` in `scripts/screenshots/routes.mjs`; add a route
there when the page has none (it may declare `modules: [...]`, the
feature modules the capture switches on, `steps` that click to a tab or
dialog, and `crop` or `highlight` so the picture shows the feature, not the
whole GUI). A feature with nothing to show, or only a live system could
fill (an API, a metric, a paired appliance), says so instead:
`Screenshot: none — <why>`. The check refuses an unknown id and a `none`
with no reason. CI requires the line on every `### Added` bullet of a
fragment that a PR changing `frontend/src/pages/` (or adding a component)
adds (a bullet the fragment already had is not asked again); a PR with no fragment or no UI change is not asked. You do
not capture the image: release prep does (`make release-screenshots`),
and `make changelog` folds the line into CHANGELOG.md as an HTML comment
that GitHub does not render.

Nothing else belongs in this directory: a subdirectory, a dotfile or a
file not named `<issue>-<slug>.md` fails the check, the fold and the
release gate rather than being skipped.

CI validates every fragment (`scripts/changelog_assemble.py --check`).
At release prep, `make changelog` folds them into `## Unreleased`, at
the top of each section with the newest issue first (as CHANGELOG.md
already reads), and deletes them; `release.yml` refuses a tag whose
tree still has any. See `docs/DEVELOPMENT.md`, "Changelog fragments".
