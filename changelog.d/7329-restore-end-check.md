### Fixed

- **A restore that fails part way says "nothing was applied" only when that could be checked.** When the replay of an archive printed output that hides whether its transaction ended early, or the replay was stopped before it could report, the answer and the audit log now say so, and point to the pre-restore safety dump.
