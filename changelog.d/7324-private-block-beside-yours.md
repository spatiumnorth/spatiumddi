### Fixed

- **A block "Private 10.0.0.0/8" from an integration no longer stops Resize in
  the blocks you made yourself (#7324).** The Docker, Kubernetes, OPNsense,
  Proxmox and UniFi integrations added such a block, or the same for another
  private range, also when one of your blocks had the network already, and left
  your blocks beside it. From then on every resize in them was refused with "New
  CIDR overlaps existing block 10.0.0.0/8", and so was the sync's own when a
  network grew at its source. Restoring such a block from the Trash was refused
  too. Now a private block comes only when no block has the network, and your
  blocks inside its range move under it, those in the Trash too, as with New
  Block. The next sync puts a space right that is in this state already.
  Deleting a private block takes the blocks in it to the Trash as well. A person
  who may read only some blocks still sees each of them in the console, at the top
  of the tree when the block around it is not one of them.
