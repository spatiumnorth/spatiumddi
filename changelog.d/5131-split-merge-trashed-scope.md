### Fixed

- Split and Merge no longer delete a DHCP scope that is in the Trash on the subnet they replace, with its pools and reservations. They now refuse with a 409 naming the scope and saying to restore it or delete it permanently first (#5131).
