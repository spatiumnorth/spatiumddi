### Fixed

- **A node that leaves the control plane and joins again no longer fills
  `/var` with old copies of the database (#6564).** Each time a node was
  demoted and promoted, or replaced and promoted, its old copy of the
  database stayed on its disk beside the new one, and nothing ever freed
  it. The same went for its old Redis data, and for the slot-image mirror
  when that was on the node. Every appliance now looks every ten minutes,
  keeps the newest old folder of each kind and deletes the older ones, so
  a node that holds several from before loses them after this upgrade. A
  folder that a volume of the cluster names is never touched. Nothing is
  deleted while a join, a leave or a restore is under way, while the
  cluster does not answer, or before the database is healthy with a copy
  on that node.
