### Fixed

- **Bulk Add Domains blocks each domain and its subdomains, as Add does** (#6753). It stored the name alone, so `www.` under a listed domain was still answered. The dialog now has a box for this, ticked as it opens, and the API's `is_wildcard` on the bulk add defaults to true. Domains pasted before this keep the name alone: pasting them again skips them, so tick their Subdomains box or delete and add them again.
