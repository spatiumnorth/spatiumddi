### Fixed

- **A double click on a remove button takes one row, not the next one too** (#6912). The next row moved under the pointer and the second press removed it: DNS aliases in Edit address, the domains and exceptions of a blocking list, DNSSEC trust anchors, Resolve on the Alerts page, and Add turning into Remove in a tenant's IP spaces. A second press within 0.6 seconds now does nothing.
