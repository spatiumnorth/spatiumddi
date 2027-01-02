### Fixed

- **A zone that was never made at the provider no longer keeps another zone there** ([#7237](https://github.com/spatiumnorth/spatiumddi/issues/7237)): with an older zone of the name in the Trash, made while the server was off, deleting a later zone left it at the provider, still answering. A zone that was waiting to be made and was then brought in with Import and Overwrite counts as using the copy it was read from, so deleting an older zone of the name leaves that copy.
