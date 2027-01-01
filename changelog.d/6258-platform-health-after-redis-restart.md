### Fixed

- **Platform Health no longer reports an "inspect error" for Workers on the first look after a Redis restart or failover.** The worker ping now tries once more when its connection turns out to have been closed, so a running worker shows as alive instead of turning the platform "degraded". A worker that is gone, or a Redis that stays away, is still reported.
