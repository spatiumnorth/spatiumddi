### Fixed

- A backup made with "exclude secrets" now also masks a login or token typed inside an address or a header: blocklist feed URLs, the APT proxy and sources, webhook and calendar URLs, `https_put` backup destinations and other server URLs. The host stays readable, and after a restore those addresses have to be entered again: nothing is fetched from or posted to a masked one. The Wake Scheduler's audit rows now show a calendar's address as scheme and host only, older rows included when they are read or forwarded.
