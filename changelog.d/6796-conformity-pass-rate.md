### Fixed

- **A conformity pass rate no longer counts "not applicable" as not passed
  (#6796).** The Dashboard, the Conformity page and Platform Insights
  divided the passes by every result, and a policy on all addresses answers
  "not applicable" for each one it has nothing to say about. A framework
  with one pass, no warning and no failure could read 1%. The rate is now
  the passes out of pass, warn and fail, so it goes up on many installs
  after the upgrade although nothing was evaluated anew. Where nothing was
  judged there is a dash and not 0%, and 100% is shown only when everything
  passed. The Dashboard and Platform Insights now also show how many results
  were "not applicable", as the Conformity page does.
