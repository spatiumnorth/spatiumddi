### Fixed

- **A live node no longer gets a second copy of the database (#6609).**
  After a Replace, a control-plane node that rebooted before the
  replacement had its copy got one more beside its own. It runs only one of
  them, and after further reboots that could be the older one: the database
  was then back at the day that copy was made, and everything written since
  was gone. The new copy now waits until a node without one is there, and a
  node that reboots gets its own copy back. Where a node has two copies
  already, the one that waits is no longer started. It is not deleted
  either, because it may be the newer one: the database row on Cluster →
  Overview names it, and an alert says so at once. Look at the audit log
  before you delete anything. **Before the upgrade to this version** that row
  has to read 3 of 3. With 2 of 3 while every node is Ready, follow “A node
  has two copies of the database” in the troubleshooting guide first: the
  upgrade reboots every node, and the old data can come back at the last one.
