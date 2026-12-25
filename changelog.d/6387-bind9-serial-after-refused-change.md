### Fixed

- **A BIND9 zone no longer reads as drift after one record change was refused** ([#6387](https://github.com/spatiumnorth/spatiumddi/issues/6387)). The agent took any refusal for "the serial may not be written here" and stopped sending the zone's serial with later changes, so the server stayed behind the zone's serial although it served every record. It now does that only when the change is accepted without the serial.
