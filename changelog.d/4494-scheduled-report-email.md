### Added

- **Scheduled report email (#4494).** Reports → Scheduled delivery
  mails a Top-N report (subnet utilization, owners by IP count,
  most-modified resources, noisiest DNS clients) weekly or monthly, at
  an hour in UTC, to the recipients you list, as a CSV attachment plus
  the table in the mail. It sends through an SMTP target you already
  configured under Settings, renders with its owner's permissions at
  each run, and has a Send now button and a last-run status. A new
  `report_schedule` permission governs it; nothing is sent until you
  create a schedule.

### Migrations

- `a6d3e9b2f4c7` — #4494, adds the `report_schedule` table.
