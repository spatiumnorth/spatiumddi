### Fixed

- A DHCP reservation for an address that IPAM holds for another host is no longer taken without a word: the create (and a move to such an address) asks first, scripts confirm with `"force": true`, and a request says it to the requester and the approver before the approval. An address another server group reserves for a different device is asked about the same way. Deleting the reservation now gives back the row it took over, also after a second group reserved the address or an import overwrote the scope (#6488).
