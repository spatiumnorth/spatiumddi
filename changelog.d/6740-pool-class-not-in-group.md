### Fixed

- **Edit Pool says when a pool's client class does not exist.** A pool restricted to a name the server group has no class for, as an import can leave it, read "built-in or generated class", while Kea gave nobody an address from it. The dialog now says the group has no such class. The pool list API carries a new `class_missing` field ([#6740](https://github.com/spatiumnorth/spatiumddi/issues/6740)).
