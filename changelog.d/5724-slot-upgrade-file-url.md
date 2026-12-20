### Fixed

- Appliance OS upgrade: the `file:///absolute/path` image address the manual documents now works on the node (it was refused), and every early refusal of the node's upgrade or rollback runner now shows as failed on the Fleet page with its reason instead of leaving the appliance at "ready" with nothing following; the API refuses a `file://` address with a host part up front (#5724).
