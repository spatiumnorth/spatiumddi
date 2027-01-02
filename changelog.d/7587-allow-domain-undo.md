### Fixed

- **Undo after Allow domain puts back everything that Allow removed (#7587).**
  Also when it took more than one press, and when the dialog was closed after
  a press that failed half way. An Undo that one list refuses still restores
  the others and can be pressed again.
