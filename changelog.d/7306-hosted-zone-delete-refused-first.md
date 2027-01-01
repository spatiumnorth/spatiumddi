### Fixed

- **A refused zone delete at Route 53 or Google Cloud DNS no longer removes your records** — SpatiumDDI took its own records out of the zone before the provider refused to delete it, so those names stopped answering while the message said nothing had changed. It now checks first and names the records in the way, and if the delete fails later for another reason it says that the records are gone and to use Sync with Servers ([#7306](https://github.com/spatiumnorth/spatiumddi/issues/7306)).
