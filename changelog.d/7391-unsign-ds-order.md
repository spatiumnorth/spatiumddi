### Fixed

- **DNSSEC: Unsign asks first, and every text that says "unsign the zone" says the safe order** (#7391): remove the DS record at the parent and wait out its TTL before unsigning, or validating resolvers answer SERVFAIL. The console shows the zone's DS records in the question and keeps them on the unsigned zone's DNSSEC card; the API acts as before.
