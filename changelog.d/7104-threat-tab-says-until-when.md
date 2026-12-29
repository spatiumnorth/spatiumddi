### Fixed

- **DNS threat analytics no longer gives an all-clear for hours that nobody
  has scored (#7104).** One scored hour in the chosen window was enough for a
  green shield and "Nothing scoring above the threshold" on the DNS Threat
  tab. It stayed so for hours when the scoring stood still or query logging
  had been switched off. The tab now always names the newest scored hour.
  When that hour began more than two hours ago, the shield is gone and the
  tab says that nothing newer has been scored, above a list of findings too.
  The DNS tunneling card on the Dashboard and the Copilot say the same.
  `GET /api/v1/dns-threat/summary` has two new fields for it, `scored_until`
  and `up_to_date`.
