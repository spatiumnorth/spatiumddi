### Fixed

- CI: the backend shards, the docs diagram job and the appliance build drop the runner image's `packages.microsoft.com` apt source before `apt-get update`, so a 403 from it no longer fails a shard or drops a PR from the merge queue (#5969).
