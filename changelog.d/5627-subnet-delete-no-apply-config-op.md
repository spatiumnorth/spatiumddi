### Fixed

- A permanent subnet delete (and a subnet resize, split or merge) no longer queues a DHCP `apply_config` op on top of the config change; the Kea agent used to re-write and re-apply the unchanged config about once a second until the op was acked at its next periodic report, up to 23 s (#5627).
