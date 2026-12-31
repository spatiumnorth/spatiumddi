### Fixed

- **Approval messages** (#7250): a request about the approval controls now says
  what is asked ("Remove the require-approval-to-disable lock") and not only the
  object's name. An approval that changed nothing because the lock had been
  lifted first now says the change was not made, and why, instead of "nothing
  left to change".
