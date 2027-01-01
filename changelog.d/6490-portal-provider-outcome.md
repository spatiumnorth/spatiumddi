### Fixed

- **An approved DNS record request says when the zone's DNS provider did not take the record** ([#6490](https://github.com/spatiumnorth/spatiumddi/issues/6490)). It read "provisioned" with no word of a refusal. The approver and the requester now read it (the provider's own words go to those who may read DNS server groups). A request also refuses, when submitted and again when approved, a TTL, value or record type that the group's provider cannot carry, as Add Record does.
