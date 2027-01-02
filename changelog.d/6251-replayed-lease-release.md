### Fixed

- After a DHCP agent restart, a release still in Kea's lease file is no longer applied again. The device's DNS record stays in place instead of going and coming back, its IPAM address and MAC history are kept, the new-device watch does not report it as new, and a device that is off no longer reads as present. A release is no longer counted as a sighting, also when it is reported after a control-plane outage (#6251).
