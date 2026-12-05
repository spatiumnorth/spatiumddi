### Fixed

- DNS pools: Edit pool's Save now applies the pool's fields and every member change in one request, all or nothing. A refused member (for example a duplicate address) leaves the pool exactly as it was, and fixing the row and saving again works instead of failing on a member the first try had removed (#5262).
