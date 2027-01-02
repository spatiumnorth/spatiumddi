### Fixed

- Windows cutover: when Windows did not switch a DHCP scope (access denied, service stopped, host away), the answer was a bare 500, and after a refused way back the plan said `rolled_back` while SpatiumDDI still served the subnet. The answer now says what Windows said and which side serves, the plan keeps the stage it had, and the timeline and audit log hold the failed attempt. A second switch of a scope is refused while one is still running ([#7001](https://github.com/spatiumnorth/spatiumddi/issues/7001)).
