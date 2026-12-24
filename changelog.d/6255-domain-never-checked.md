### Fixed

- A domain that no registry has answered for no longer reads DNSSEC **Unsigned**. The Domains list and the domain's page say **Not checked**, the dashboard card does not count it as healthy, and the API and Copilot report `dnssec_status` as `unknown` (`dnssec_signed` stays a boolean, so API clients should read `dnssec_status`). The first answer is no longer reported by the **DNSSEC status changed** alert rule, including for rules that had already recorded "unsigned" for such a domain. (#6255)
