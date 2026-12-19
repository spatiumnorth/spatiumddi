### Fixed

- DNS blocklists: the API now refuses (422) a redirect entry with no target, or with a target that is neither an IP address nor a valid host name, on the single add, the bulk add and the update; before, such an entry was stored and then answered as a plain block, or not blocked at all (#5828).
