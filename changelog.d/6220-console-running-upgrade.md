### Fixed

- **The appliance console now shows a running OS upgrade on every node.** A control-plane node's Slot box never showed "Upgrading B" with its step and download percentage, so during the write it read only "B incomplete write", like a failure. It now reads "B being written" while the upgrade runs, and the console's Reboot and Power off say that an upgrade is running and will not finish. Fleet's **Reboot host** question warns as well. ([#6220](https://github.com/spatiumnorth/spatiumddi/issues/6220))
