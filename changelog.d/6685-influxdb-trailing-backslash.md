### Fixed

- **A name ending in a backslash no longer stops the InfluxDB export** ([#6685](https://github.com/spatiumnorth/spatiumddi/issues/6685)). One such IP space, DHCP scope, group or server name made InfluxDB refuse every whole push. The trailing backslash is now left off the tag sent to InfluxDB.
