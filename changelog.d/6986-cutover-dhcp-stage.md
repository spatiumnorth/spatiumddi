### Fixed

- Windows cutover: after a DHCP scope was switched, the plan kept the stage from before, **Roll back** stayed grey and the timeline had no entry of the switch or of the way back. All of it is stored now. A scope already switched on 1.1.0 or 1.1.1 is recorded by running the parity check again and then **Cut over**; do not deactivate the SpatiumDDI scope, as the old refusal advised ([#6986](https://github.com/spatiumnorth/spatiumddi/issues/6986)).
