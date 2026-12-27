### Fixed

- **DNS import: the preview now names each zone that is signed at the source** ([#6670](https://github.com/spatiumnorth/spatiumddi/issues/6670)), including BIND zones signed by `dnssec-policy`, `inline-signing` or `auto-dnssec`, and zones signed at Cloudflare, Route 53, Azure DNS or Google Cloud DNS. Where a provider cannot be asked, the preview says which zones it could not tell for.
