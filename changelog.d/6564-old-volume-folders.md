### Fixed

- **A node that leaves the control plane and joins again no longer fills
  `/var` with old copies of the database (#6564).** Each time a node was
  demoted and promoted, or replaced and promoted, its old copy of the
  database stayed on its disk beside the new one, and nothing ever freed
  it. The same went for its old Redis data, and for the slot-image mirror
  when that was on the node. Every appliance now looks every ten minutes,
  keeps the newest old folder of each kind, and deletes an older one once
  it has been left over for 14 days. The days count from the first look
  that finds it, also for folders from before this upgrade. **If data is
  missing on your install, for example after #6609, look at the old
  copies before those 14 days are over.** “Appliance `/var` fills with old
  copies of the database” in the troubleshooting guide says where they
  are, how to keep one for longer, and how to delete them at once when you
  need the space. A folder that a volume of the cluster names is never
  touched. Nothing is deleted while a join, a leave or a restore is under
  way, while the cluster does not answer, or before the database is
  healthy with a copy on that node.
