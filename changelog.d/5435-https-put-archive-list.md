### Fixed

- An HTTPS PUT backup destination's expanded archive list no longer says "No archives at this destination yet." after runs have written archives there; the archives route answers 409 for a kind that cannot list, and the row says SpatiumDDI cannot list the receiver and names the last archive it wrote. (#5435)
