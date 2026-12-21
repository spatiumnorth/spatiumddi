### Changed

- Raised the declared minimum versions of `dnspython` (2.9.2) and `Jinja2` (3.1.6) in the backend, DNS agent and perf tool so no allowed version predates their security fixes, pinned the frontend lint toolchain's nested `semver` to 7.8.6 (GHSA-rfgr-cjwv-66j6), and scoped the `nightly-trigger` and `prune-release-assets` workflows' write permissions to their single job instead of the whole workflow, with a comment on each remaining job-level write permission naming the step that needs it.
