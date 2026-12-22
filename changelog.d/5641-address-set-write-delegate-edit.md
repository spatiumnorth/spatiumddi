### Fixed

- A user holding only `write` or `delete` (not `admin`) on an address set is now answered that set by `GET /address-sets` (and `GET /address-sets/{id}`), still behind a read of the parent subnet and limited to the sets it holds that grant on. The subnet page, which draws its Edit, row checkbox, Bulk edit, inline edits and delete from that list, now offers them on the addresses inside the set and on no others; before, the list was refused and every row was drawn closed although the server accepted the edit.
