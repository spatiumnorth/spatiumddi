### Added

- **Release notes carry a screenshot for each new UI feature
  (#5623).** A changelog bullet cites a route from
  `scripts/screenshots/routes.mjs` with an indented `Screenshot: <id>`
  line (or `Screenshot: none — <why>`); `make release-screenshots
  VERSION=X` captures the routes a release names from a seeded demo
  stack into `docs/assets/screenshots/releases/X/`, the release body
  shows each as an image, and CI asks for the line on any PR that
  changes the UI and adds an `### Added` entry.
  Screenshot: none — tooling
