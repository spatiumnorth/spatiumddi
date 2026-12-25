### Fixed

- **A bulk allocate or a bulk delete that marks orphans no longer stops everyone else's changes and logins** ([#6334](https://github.com/spatiumnorth/spatiumddi/issues/6334)). Both now work on the whole set at once and write their audit entries last, so about a thousand addresses take seconds. Editing, deleting, resizing, splitting or merging that subnet during a bulk allocate, or moving its block, waits for it to finish. If the web server still gives up first, the dialog says that the work goes on and reads the list again instead of reporting a failure.
