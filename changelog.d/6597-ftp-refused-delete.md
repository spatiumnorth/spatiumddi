### Fixed

- **A delete an FTP backup destination refuses is no longer reported as done** ([#6597](https://github.com/spatiumnorth/spatiumddi/issues/6597)). An account that may write but not delete got "success" from Delete, and retention counted every archive as pruned while they piled up. SpatiumDDI now looks whether the file is still there, and shows the server's own refusal when it is.
