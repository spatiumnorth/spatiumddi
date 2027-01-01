### Fixed

- Resizing or merging subnets no longer silently drops a DHCP scope from a server. If the new range would overlap an active scope of another subnet in the same DHCP server group, in any IP space, the preview shows a conflict and the change is refused; an integration sync leaves such a subnet as it is and says why ([#7270](https://github.com/spatiumnorth/spatiumddi/issues/7270)).
