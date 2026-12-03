### Fixed

- DNS: Edit view, Edit Zone, Edit DNS Server and the group's Options tab no longer put back another client's change to a list (match clients and destinations, forwarders, masters, roles, the allow-recursion / allow-query / allow-transfer and RRL exempt lists). A Save that changes a list re-reads the row first; when that list moved since the dialog opened it sends nothing and says to reopen the dialog, instead of storing the whole old list and dropping the other client's entry (#5179).
