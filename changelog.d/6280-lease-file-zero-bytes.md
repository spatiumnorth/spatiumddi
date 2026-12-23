### Fixed

- **Zero bytes a power cut leaves in Kea's lease file no longer stop good leases from being reported.** They ended up in the address the DHCP agent sent, and the control plane refused the whole batch of up to 100 leases. The agent now drops the zero bytes and any row whose address or MAC does not parse, and the control plane skips an unreadable lease, with a count and a warning, instead of refusing the batch it arrived in ([#6280](https://github.com/spatiumnorth/spatiumddi/issues/6280)).
