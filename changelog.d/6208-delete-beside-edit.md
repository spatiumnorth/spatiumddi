### Fixed

- **A permanent bulk delete of addresses is no longer lost when one of them is edited at the same moment** ([#6208](https://github.com/spatiumnorth/spatiumddi/issues/6208)). The delete and the edit could deadlock, and one of them answered 500. The bulk delete and the orphan purge now take all their address rows first. An edit, a delete or a new alias that loses the race answers 404, and a bulk edit reports the address as not found. A new DHCP reservation on the address waits for the delete, and a Windows DHCP pull running beside it no longer deadlocks with it.
