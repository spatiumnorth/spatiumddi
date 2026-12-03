### Fixed

- Conformity: editing a policy with no classification filter now shows "Any (no filter)" instead of "PCI scope", and saving without changes no longer narrows it to PCI-scope subnets or drops a `subnet_role` filter. A custom policy saved from the Edit dialog on an earlier release may already have been narrowed this way; check its target filter ([#5221](https://github.com/spatiumnorth/spatiumddi/issues/5221)).
