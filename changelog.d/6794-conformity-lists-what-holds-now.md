### Fixed

- **Conformity's lists of results show what holds now (#6794).** "Latest
  results" on the Conformity page and the Dashboard's failing results were
  drawn from every evaluation ever made. A subnet that was put right stayed
  listed as failing, one that still fails was listed once per evaluation,
  and a failure that stood was left out once there were 500 newer results.
  Both now list the most recent evaluation of each enabled policy, as the
  cards and the PDF do, the failures first, and say how many a cut list
  leaves out. "Every evaluation" on the Conformity page shows the history.
  The Copilot's `find_conformity_results` answers with what holds now as
  well, and with the history when it is asked for it. In the API,
  `GET /conformity/results?current=true` is new; without `current` the
  answer is the history, as before.
