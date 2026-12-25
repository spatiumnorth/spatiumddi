### Fixed

- **An additional zone added while a CNAME holds an address's name now gets the address's record** (#6230). The address's published records still stay on the old name, but a zone that had none takes the new one, at once and from Sync DNS, unless a CNAME holds the name there too.
