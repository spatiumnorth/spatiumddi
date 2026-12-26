### Fixed

- **The Windows cutover's lease handover reads only the item's scope** (#6193). The preview listed every lease on the Windows server, so a scope's own rows were lost among the other scopes'. It now asks Windows for that one scope, a lease that falls outside the managed subnet is warned about on both preview and commit, a scope that cannot be read says why instead of failing with a server error, and a scope with no active lease can have its empty handover committed.
