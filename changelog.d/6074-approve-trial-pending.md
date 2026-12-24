### Fixed

- **Approve trial no longer looks done when the node could not commit it** (#6074). Fleet and the console show the node's reason and say the approval is pending until it is committed. The approval now applies only to the trial boot it was given for, and is dropped when that trial ends.
