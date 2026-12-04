### Fixed

- Per-disk SMART and wear readings from appliances are now exported on `/metrics` as `spatiumddi_appliance_disk_*` gauges (SMART verdict, percentage used, temperature, power-on hours, sector and media-error counts, spare capacity), readable with the `appliance` read permission; stale readings and revoked nodes drop out of the scrape (#4731).
