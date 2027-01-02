### Fixed

- The BIND agent now starts `named` with one worker thread per CPU of its container CPU limit (rounded up, at least one) instead of one per host CPU. A DNS pod limited to 500m on a 64-CPU node no longer runs 64 event loops on half a CPU. Without a CPU limit nothing changes (#5975).
