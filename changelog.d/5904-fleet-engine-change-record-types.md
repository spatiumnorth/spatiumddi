### Fixed

- Changing an appliance's DNS engine to BIND9 or Technitium on the Fleet page (or through the Copilot) is now refused while its DNS group holds ALIAS or LUA records the new engine cannot serve, with the same message as the other ways into that state. An agent that registers with such an engine is still accepted, but the register is logged and audited as `dns.agent.register_unservable_records` so the unserved records are visible, and the DNS group shows them as a scope warning. (#5904, extends #5827)
