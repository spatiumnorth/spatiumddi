### Fixed

- Permanently deleting a forward, stub or secondary zone no longer deletes a primary zone of that name with records on a Windows DNS server of the group. The zone is left there, and the answer and the audit log say so ([#7388](https://github.com/spatiumnorth/spatiumddi/issues/7388)).
