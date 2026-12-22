### Fixed

- **A DNS zone with a pool member limited to client networks no longer reads `behind` for good** (#6024). The drift report and **Sync with servers** now compare each view's copy of a zone with the records that view is meant to serve, and read the other views for the rest, so such a member (or a record scoped to another DNS view) is no longer reported missing or pushed again on every sync, while a record really missing from a view still shows. A pool member scoped to a site with no subnets is no longer pushed by Sync.
