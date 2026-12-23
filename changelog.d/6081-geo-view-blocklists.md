### Fixed

- A server group's blocking lists now apply to clients in a geo view or its catch-all when the group also has split-horizon views. Before, if every operator view had a list zone of its own, the views made by geo-steering pools filtered nothing ([#6081](https://github.com/spatiumnorth/spatiumddi/issues/6081)). Each of those views loads its own copy of the group's lists, so check the group's DNS memory warning after upgrading. A list scoped to one view still applies only in that view, not to its clients inside a pool member's range.
