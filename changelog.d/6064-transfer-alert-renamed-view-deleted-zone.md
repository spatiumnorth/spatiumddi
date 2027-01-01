### Fixed

- **The "unexpected client" zone transfer alert no longer opens for expected transfers after an edit** (#6064). Renaming or deleting a view no longer flags SpatiumDDI's own drift report and Sync with servers transfers made under the old name, moving a DNS server to another group no longer flags those made under the old group's key, and deleting a zone for good no longer flags hosts that only that zone's allow-transfer list named. Alerts already open for such transfers resolve on the next evaluation.
