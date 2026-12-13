### Fixed

- Helm / appliance: the looking-glass agent key now reaches the api through a `secretKeyRef`, like the DNS and DHCP keys, instead of a literal `LG_AGENT_KEY` value in the api Deployment. A new `lookingGlass.agentKey.value` / `.existingSecret` chart value feeds it (the chart renders the Secret from `value`); the appliance sets it at first boot and drops its old `api.env` entry. An `LG_AGENT_KEY` an operator already lists in `api.env` keeps working. The api pod template changes once. Builds on #5619.
