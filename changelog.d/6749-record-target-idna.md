### Fixed

- **A record that points at a name with a letter outside ASCII is served as that name** ([#6749](https://github.com/spatiumnorth/spatiumddi/issues/6749)). The target of a CNAME or DNAME typed as `www.münchen.example.` was stored as typed, and BIND served its raw bytes, a name nobody has. It is now stored in its `xn--` form, as are ALIAS, PTR, NAPTR, SVCB and HTTPS targets (and MX, SRV and NS targets, which were refused before). Records saved earlier are served right once the DNS agent is upgraded, and Export and Drift show the `xn--` form.
