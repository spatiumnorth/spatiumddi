### Fixed

- **A Kea import with Overwrite no longer switches DDNS off on a scope when the file does not mention it** (#6723). A file that states `ddns-send-updates`, globally or on the subnet, is followed as before; a new scope still starts with DDNS off.
