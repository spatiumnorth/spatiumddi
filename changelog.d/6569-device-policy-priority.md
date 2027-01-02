### Fixed

- **DHCP Device Policies show and set the priority (#6569).** When two policies match a device and set the same option, the lower priority number wins, then the name. The page neither showed nor set that number, so every policy made there had 100 and the names decided. The New and Edit dialogs now have a Priority box, and the list has a Priority column in the order that decides.
