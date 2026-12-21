### Fixed

- Appliance OS upgrade: the `file:///absolute/path` image address the manual documents now works on the node (it was refused), and an early refusal of an upgrade Fleet asked for now shows as failed on the Fleet page with its reason instead of leaving the appliance at "ready" with nothing following (a refused rollback trigger is recorded as failed on the node, which Fleet does not read yet); the API refuses a `file://` address with a host part up front (#5724).
