### Fixed

- Editing a DHCP pool through the API now holds `pool_type` to the same rule as creating one: a type outside dynamic / excluded / reserved / pd is refused with a 422 naming the field, and the wrong case ("Dynamic") is accepted as the type it names on both. Before, the edit stored it and the pool silently left the Kea config (or was pushed to Windows as an exclusion, or dropped on a FortiGate). A migration folds already-stored mis-cased or empty types back, and Windows refuses to push a pool of an unknown type (#5526).
