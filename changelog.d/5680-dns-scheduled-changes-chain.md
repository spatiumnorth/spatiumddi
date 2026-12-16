### Fixed

- DNS scheduled changes: of several changes scheduled for one record only the first ran, because the earlier scheduled change counted as an edit to the record and the later ones failed. They now run in order, each picking up from the record the one before left; an edit by a person in between still stops them (#5680).
