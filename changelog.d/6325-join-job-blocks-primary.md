### Fixed

- **A multi-node appliance's database no longer stays down behind a half-made replica.** CloudNativePG creates no pod while a `join` Job is unfinished, so when the primary's pod was evicted during one, each waited for the other until someone deleted the Job by hand. The appliance supervisor now does it: once the primary has had no pod for five minutes and the join cannot finish without it (it cannot start, or it runs and waits for that primary), the supervisor deletes the Job and the joining instance's unfinished volume claim. It does nothing while the primary has a pod (#6325).
