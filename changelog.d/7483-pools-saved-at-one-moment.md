### Fixed

- Two DHCP pools saved at the same moment could both be accepted although they overlap, and a pool saved while its subnet was being split could end up outside its scope. Kea then refused the whole server group's configuration. The second save now waits and gets the same 409 or 422 it would get a second later (#7483).
