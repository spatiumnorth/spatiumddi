### Fixed
- A DDI mirror pull that runs longer than the 30 s beat tick is no longer started again by the next sweep or by "Sync now": each target now holds a short, self-expiring run lock, a sweep re-checks that a target is still due after taking it, and a crashed run cannot leave a target locked.
