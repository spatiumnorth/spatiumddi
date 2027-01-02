### Fixed

- **A long chat with the Copilot is answered to the end (#7003).** Of a
  chat with more than 40 messages only the newest go to the model. The
  cut could fall between a tool call and its result, and then the
  provider refused the question with a 400, from the eleventh question
  on when each one used a tool. The older messages are now left out by
  whole questions.
