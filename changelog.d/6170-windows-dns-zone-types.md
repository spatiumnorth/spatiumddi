### Fixed

- **A forward, stub or secondary zone is no longer created as an empty primary zone on Windows DNS** ([#6170](https://github.com/spatiumnorth/spatiumddi/issues/6170)). It is now refused, including when a zone is moved to a Windows group. One already in a Windows group is reported as a push error by Sync with Servers. Primary zones can also be created on a DNS server that is not a domain controller (they are file-backed there). If an earlier version created such a zone on a domain controller, delete it in DNS Manager: it answers "no such name" for names that should be forwarded.
