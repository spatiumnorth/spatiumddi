### Fixed

- A Delete of a block, space, subnet or scope, or of several addresses, that a Windows DHCP server or a FortiGate refuses half way now puts back the scopes and reservations it had already removed there. A scope that cannot be put back is stored switched off and named in the answer, and a delete that can be seen not to go is refused before anything is removed (#7575).
