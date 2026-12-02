### Fixed

- The `README.txt` inside every backup archive no longer tells the operator to copy the recovered `SECRET_KEY` into the destination after a cross-install restore. The restore already re-encrypts stored credentials under the destination's own keys, and following the old note made them unreadable. It also names the correct dump member (`database.dump`).
