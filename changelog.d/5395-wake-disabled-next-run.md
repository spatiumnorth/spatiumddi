### Fixed

- Wake Schedules no longer shows a "Next run" time for a disabled schedule: the API and the Copilot tool now return `next_run_at` as null while a schedule is disabled, and the table and detail view show "—" (#5395).
