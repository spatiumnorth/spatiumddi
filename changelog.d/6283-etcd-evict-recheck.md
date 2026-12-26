### Fixed

- **Appliance: `spatiumddi-etcd-evict.service` no longer stays failed after a Replace that worked** (#6283). The seed keeps checking a replaced node for a few minutes, and one of those checks could fall while k3s was restarting. Such a check now leaves the earlier result in place and is asked again, and the unit does not fail. An eviction that etcd never confirmed still fails the unit and shows its reason in Fleet.
