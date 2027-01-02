### Fixed

- **DNS: Dynamic updates saves an entry turned from TSIG key to Source IP/CIDR** ([#6768](https://github.com/spatiumnorth/spatiumddi/issues/6768)). With deny, a name scope or record types chosen before, Save ACL stayed off and asked to remove fields the row no longer showed. A name left behind by a scope change is no longer stored either.
