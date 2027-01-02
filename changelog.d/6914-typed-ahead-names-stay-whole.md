### Fixed

- **Names typed one after the other into an add box keep all their letters** (#6914). The answer to one add emptied the box, with whatever had been typed since, so `mail` could be stored as the alias `ail`. The box is now emptied when the add is sent, and gets its value back if the add is refused. This covers blocked and allowed domains, DNS aliases, trust anchors, the new-device allowlist, pinned addresses, multicast ports, saved view names and group mappings. The DNS server group options and Settings are switched off while their own Save runs.
