### Fixed

- Appliance firewall: the "Direct kubeapi access" editor and the API docs no longer claim an empty list keeps 6443 on 127.0.0.1. On a single control-plane node or an agent appliance the bootstrap rule keeps 6443 open to the LAN and the list has no effect until the second control-plane member joins; the text now says so, and a test covers that switch (#5482).
