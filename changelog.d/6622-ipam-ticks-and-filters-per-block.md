### Fixed

- **IPAM no longer carries ticked rows and typed filters from one block or IP space to the next** (#6622). Opening another block or space from the tree now starts with nothing ticked and no filter, so Delete, Bulk Edit and Merge cannot act on the subnets of the one you left. The bulk delete dialog also names the first five networks it is about to move to the Trash.
