### Fixed

- Conformity: built-in policies can now actually be cloned. A new `POST /conformity/policies/{id}/clone` and a Clone button on each policy row make an editable, disabled copy and open it for editing; the "clone first" advice in the Edit dialog and the API refusals no longer points at a control that did not exist.
