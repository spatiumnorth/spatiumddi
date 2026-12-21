### Fixed

- A control-plane member whose leave was refused is treated as the member it still is: it keeps the `spatium.io/role-control-plane` node label, so its Postgres instance and the other control-plane pods can be placed on it again. Before, the node lost the label for good, and a Postgres instance that had to be re-created there stayed Pending, with the database one replica short, until the node was demoted and promoted again. A node already in that state recovers by itself once it runs this release (#5632).
