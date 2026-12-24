### Fixed

- Domains under a top-level domain whose registry runs no RDAP service (`.edu`, `.io`, `.co`, `.us`, `.de` and others) no longer show WHOIS state **unreachable**. They show **n/a** with the reason, the API returns it as `whois_na_reason`, and registration data already recorded is kept. A failure to load IANA's RDAP registry still shows **unreachable**, also when the reply is not the registry. An internationalised top-level domain typed in its own script now finds its registry. (#6189)
