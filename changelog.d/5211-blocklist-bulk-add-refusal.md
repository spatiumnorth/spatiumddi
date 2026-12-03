### Fixed

- A refused **Bulk Add Domains** on a blocking list now says why inside the dialog, instead of leaving it open with nothing said. The message clears when the dialog is reopened and when you retry. The list's **Add**, **Add** exception, **Remove**, subdomain toggle and **Refresh from feed** also say why when refused.
- **Bulk Add Domains** now skips a name longer than 512 characters as an invalid entry, as the dialog says, instead of refusing the whole batch with "A supplied value cannot be stored as sent."
