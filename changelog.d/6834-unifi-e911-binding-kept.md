### Fixed

- **The UniFi integration no longer deletes E911 location bindings** (#6834) — a network that was switched off on the controller for one sync took the binding on its VLAN with it, and so did deleting the controller. The sync now keeps a VLAN that has a binding, and deleting the controller is refused with a message that names the binding, as deleting the VLAN by hand is.
