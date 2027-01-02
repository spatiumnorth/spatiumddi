### Fixed

- **DNS threat analytics finishes the hours that were scored only in part
  (#7148).** When the scoring stopped for more than an hour, the hour in
  which it stopped kept the score of its first minutes. A tunnel, a beacon or
  generated names that came after the last run were never found, although the
  queries were in the query log. Now the first run of each hour compares the
  query log of the last 24 hours with what was counted and scores the hours
  again that have more. Queries that a DNS agent could deliver only hours
  later are scored too.
