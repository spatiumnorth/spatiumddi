### Fixed

- **The appliance console asks the API only for the two metrics it shows** ([#7327](https://github.com/spatiumnorth/spatiumddi/issues/7327)). Every 5 seconds each dashboard read all of `/metrics`, which grows to several megabytes once most routes have been used. `/metrics` now also takes `name[]=` to answer with the named samples only, with the same token as before.
