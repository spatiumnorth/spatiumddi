### Fixed

- A refused **Bulk Add Domains** on a blocking list now says why inside the dialog, instead of leaving it open with nothing said. The message clears when the dialog is reopened and when you retry. The list's **Add**, **Add** exception, **Remove**, subdomain toggle and **Refresh from feed** also say why when refused.
- **Bulk Add Domains** now skips a name longer than 512 characters as an invalid entry, as the dialog says, instead of refusing the whole batch with "A supplied value cannot be stored as sent."
- **Bulk Add Domains** on a blocking list now leaves a line beside the control saying how many names were added and how many were skipped, until your next action. A refused **Remove**, subdomain toggle or **Remove exception** is drawn in its own row, labelled, instead of at the top of the box. A name over 512 characters is refused with a message that says it is too long (maximum 512) instead of "cannot be stored as sent".
