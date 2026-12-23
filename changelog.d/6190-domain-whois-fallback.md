### Added

- Domain tracking asks WHOIS (TCP 43) where a top-level domain has no RDAP service, so `.edu`, `.io`, `.co`, `.us` and `.me` domains get a registrar (where the registry publishes one), an expiry date and expiry alerts, and `.de` domains get their name servers and last change date. The domain's page, the API (`data_source`, `data_fetched_at`) and the Copilot tools say whether the data came from RDAP or WHOIS and when. A failed lookup keeps the last good values and says why. It follows the Domains feature switch and needs outbound TCP 43. (#6190)
  Screenshot: none — the domain page needs live registry data, which the screenshot install does not have
