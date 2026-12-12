### Fixed

- Wake Schedules no longer shows a "Next run" time for a disabled schedule: the schedule API, the saved-schedule target preview and the Copilot's Wake-on-LAN tools and proposals now return `next_run_at` as null while a schedule is disabled, the Copilot preview reports `would_fire: false` for it, and the table and detail view show "—" (#5395).
